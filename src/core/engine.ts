/**
 * Scan orchestration: discover → run rules → score → persist.
 *
 * `ee/` may extend behaviour by injecting a richer engine or extra rules
 * at startup, but `src/` never imports from `ee/` — dependency injection only.
 */
import { statSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";
import { desc, eq } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "../db/index.js";
import { findings as findingsTable, scans, type ScanRow } from "../db/schema.js";
import {
  discover,
  discoverFromJson,
  discoverFromText,
  excludePatternSchema,
  MAX_EXCLUDE_PATTERNS,
  type DiscoveredInventory,
} from "./discovery.js";
import { applySeverityOverrides, enabledRules, type RuleOverride } from "./policy-config.js";
import { localOriginNotes, RULES, runRules, type Finding, type Rule, type ScanNote } from "./rules.js";
import { applySuppressions, type Suppression } from "./suppressions.js";
import { score, type Grade, type SeverityCounts } from "./scorer.js";

/**
 * What to scan: a filesystem path (directory or file), or an inline MCP
 * config / tool-definition payload (e.g. a live `tools/list` response).
 */
export const scanInputSchema = z.union([
  z
    .object({
      path: z.string().min(1, "path must not be empty"),
      recursive: z.boolean().optional(),
      maxDepth: z.number().int().min(0).max(64).optional(),
      exclude: z.array(excludePatternSchema).max(MAX_EXCLUDE_PATTERNS).optional(),
    })
    .strict(),
  z
    .object({
      config: z.unknown().refine((v) => v !== undefined && v !== null, "config is required"),
      name: z.string().min(1).max(200).optional(),
    })
    .strict(),
]);
export type ScanInput = z.infer<typeof scanInputSchema>;

export interface ScanOptions {
  /** Persist the scan to SQLite (default: true when a database is attached). */
  persist?: boolean;
  /**
   * Per-rule policy overrides (from `toolsentry.config.json`, resolved by the
   * caller): `enabled: false` skips a rule, `severity` re-labels its findings.
   */
  rules?: Readonly<Record<string, RuleOverride>>;
  /**
   * Accepted findings (from `toolsentry.config.json`): matched findings are
   * kept with `suppressed: true` but not scored; expired or unused entries
   * become POLICY-01 findings.
   */
  suppressions?: readonly Suppression[];
  /** Policy file the suppressions came from, reported on POLICY-01 findings. */
  policySource?: string;
  /** Clock for suppression expiry (default: now). */
  now?: Date;
}

/** Directory that suppression `path` globs are relative to: the target, or a target file's directory. */
function scanRoot(target: string): string {
  if (!isAbsolute(target)) return target;
  try {
    return statSync(target).isDirectory() ? target : dirname(target);
  } catch {
    return target;
  }
}

export interface ScanResult {
  /** Database id, when the scan was persisted. */
  readonly id?: number;
  readonly target: string;
  readonly score: number;
  readonly grade: Grade;
  readonly counts: SeverityCounts;
  readonly findings: Finding[];
  /** Informational only: not scored, gated or stored. */
  readonly notes: ScanNote[];
  readonly inventory: {
    readonly sources: string[];
    readonly serverCount: number;
    readonly toolCount: number;
    /** Claude Code settings and VS Code task files assessed. */
    readonly agentConfigCount: number;
    /** Skills, their companion files and instruction files assessed. */
    readonly instructionFileCount: number;
    /** GitHub Actions workflows that run an AI agent. */
    readonly workflowCount: number;
    readonly servers: Array<{ name: string; transport: string; source: string; toolCount: number }>;
    readonly errors: DiscoveredInventory["errors"];
  };
  readonly createdAt: string;
}

export interface ScanSummary {
  readonly id: number;
  readonly target: string;
  readonly score: number;
  readonly grade: string;
  readonly counts: SeverityCounts;
  readonly createdAt: string;
}

export interface HealthStatus {
  readonly healthy: boolean;
  readonly checkedAt: string;
}

export class Engine {
  constructor(
    private readonly database?: Database,
    private readonly rules: readonly Rule[] = RULES,
  ) {}

  healthCheck(): HealthStatus {
    return { healthy: true, checkedAt: new Date().toISOString() };
  }

  /** Scans a path (string) or inline payload and returns the scored result. */
  async scan(input: string | ScanInput, options: ScanOptions = {}): Promise<ScanResult> {
    const parsed = scanInputSchema.parse(typeof input === "string" ? { path: input } : input);
    const inventory =
      "path" in parsed
        ? discover(parsed.path, {
            ...(parsed.recursive !== undefined ? { recursive: parsed.recursive } : {}),
            ...(parsed.maxDepth !== undefined ? { maxDepth: parsed.maxDepth } : {}),
            ...(parsed.exclude !== undefined ? { exclude: parsed.exclude } : {}),
          })
        : typeof parsed.config === "string"
          ? // Raw file contents (JSON / JSONC): a syntax error is a blocking error.
            discoverFromText(parsed.config, parsed.name ?? "inline")
          : discoverFromJson(parsed.config, parsed.name ?? "inline");
    return this.evaluate(inventory, options);
  }

  /** Runs rules + scoring over an already-discovered inventory. */
  async evaluate(inventory: DiscoveredInventory, options: ScanOptions = {}): Promise<ScanResult> {
    const overrides = options.rules ?? {};
    const activeRules = enabledRules(this.rules, overrides);
    let findings = applySeverityOverrides(runRules(inventory, activeRules), overrides);
    const assessed = inventory.servers.length > 0 || inventory.agentConfigs.length > 0 || inventory.instructionFiles.length > 0 || inventory.workflows.length > 0;
    // With no servers, agent configs, instruction files or workflows nothing was assessed, so "matched nothing" would be noise.
    if (options.suppressions && options.suppressions.length > 0 && assessed) {
      findings = applySuppressions(findings, options.suppressions, {
        root: scanRoot(inventory.target),
        now: options.now ?? new Date(),
        source: options.policySource ?? "toolsentry.config.json",
      });
    }
    const scored = score(findings);
    const result: ScanResult = {
      target: inventory.target,
      score: scored.score,
      grade: scored.grade,
      counts: scored.counts,
      findings,
      notes: activeRules.some((r) => r.id === "MCP-09") ? localOriginNotes(inventory) : [],
      inventory: {
        sources: inventory.sources,
        serverCount: inventory.servers.length,
        toolCount: inventory.servers.reduce((n, s) => n + s.tools.length, 0),
        agentConfigCount: inventory.agentConfigs.length,
        instructionFileCount: inventory.instructionFiles.length,
        workflowCount: inventory.workflows.length,
        servers: inventory.servers.map((s) => ({
          name: s.name,
          transport: s.transport,
          source: s.source,
          toolCount: s.tools.length,
        })),
        errors: inventory.errors,
      },
      createdAt: new Date().toISOString(),
    };

    // A scan that found no servers, agent configs, instruction files or workflows has nothing to grade; recording it as
    // 100/A in history would read as a clean pass.
    if (!this.database || options.persist === false || !assessed) return result;
    const id = await this.persist(result);
    return { ...result, id };
  }

  private async persist(result: ScanResult): Promise<number> {
    const { db } = this.database!;
    const [row] = await db
      .insert(scans)
      .values({
        target: result.target,
        score: result.score,
        grade: result.grade,
        criticalCount: result.counts.critical,
        highCount: result.counts.high,
        mediumCount: result.counts.medium,
        lowCount: result.counts.low,
        createdAt: result.createdAt,
      })
      .returning({ id: scans.id });
    const scanId = row!.id;

    // History holds what was scored: suppressed findings are left out.
    const scoredFindings = result.findings.filter((f) => !f.suppressed);
    if (scoredFindings.length > 0) {
      try {
        await db.insert(findingsTable).values(
          scoredFindings.map((f) => ({
            scanId,
            ruleId: f.ruleId,
            severity: f.severity,
            serverName: f.serverName,
            title: f.title,
            detail: f.detail,
            remediation: f.remediation,
          })),
        );
      } catch (err) {
        await db.delete(scans).where(eq(scans.id, scanId));
        throw err;
      }
    }
    return scanId;
  }

  /** Most recent scans first. Returns `[]` when no database is attached. */
  async listScans(limit = 20): Promise<ScanSummary[]> {
    if (!this.database) return [];
    const rows = await this.database.db
      .select()
      .from(scans)
      .orderBy(desc(scans.createdAt), desc(scans.id))
      .limit(limit);
    return rows.map(toSummary);
  }

  /** Findings stored for a persisted scan. */
  async getFindings(scanId: number) {
    if (!this.database) return [];
    return this.database.db.select().from(findingsTable).where(eq(findingsTable.scanId, scanId));
  }
}

function toSummary(row: ScanRow): ScanSummary {
  return {
    id: row.id,
    target: row.target,
    score: row.score,
    grade: row.grade,
    counts: { critical: row.criticalCount, high: row.highCount, medium: row.mediumCount, low: row.lowCount },
    createdAt: row.createdAt,
  };
}
