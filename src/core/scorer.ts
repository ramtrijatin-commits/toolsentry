/**
 * Security score (0–100), letter grade, and SARIF 2.1.0 export.
 *
 * Scoring starts at 100 and deducts per finding:
 *   critical −25 · high −15 · medium −8 · low −3   (floored at 0)
 * Grades: A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F < 60
 * Suppressed findings (`suppressed: true`) are not counted.
 */
import { createHash } from "node:crypto";
import { relative, sep } from "node:path";
import type { DiscoveryError } from "./discovery.js";
import { owaspIds, owaspLabels } from "./owasp.js";
import { RULES, SEVERITY_RANK, type Finding, type Rule, type Severity } from "./rules.js";
import { POLICY_RULE } from "./suppressions.js";

/** Every rule a result can reference: the detection rules plus the policy audit rule. */
const SARIF_RULES: readonly Rule[] = [...RULES, POLICY_RULE];

export const SEVERITY_PENALTY: Record<Severity, number> = { critical: 25, high: 15, medium: 8, low: 3 };

export type Grade = "A" | "B" | "C" | "D" | "F";

export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface ScoreResult {
  readonly score: number;
  readonly grade: Grade;
  readonly counts: SeverityCounts;
}

export function countBySeverity(findings: readonly Finding[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const finding of findings) if (!finding.suppressed) counts[finding.severity]++;
  return counts;
}

export function gradeFor(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

export function score(findings: readonly Finding[]): ScoreResult {
  const counts = countBySeverity(findings);
  const penalty = (Object.keys(counts) as Severity[]).reduce(
    (sum, severity) => sum + counts[severity] * SEVERITY_PENALTY[severity],
    0,
  );
  const value = Math.max(0, 100 - penalty);
  return { score: value, grade: gradeFor(value), counts };
}

/** True when any unsuppressed finding is at or above `threshold`. */
export function exceedsThreshold(findings: readonly Finding[], threshold: Severity): boolean {
  return findings.some((f) => !f.suppressed && SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]);
}

// --------------------------------------------------------------------------
// SARIF 2.1.0
// --------------------------------------------------------------------------

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** GitHub Code Scanning maps this 0–10 score onto its own severity scale. */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "3.0",
};

export interface SarifOptions {
  /** Tool version reported in the log. */
  version?: string;
  /** Paths in the log are made relative to this directory (default: cwd). */
  baseDir?: string;
  /**
   * Discovery errors and warnings. When given, the run gets an `invocations`
   * entry: blocking errors set `executionSuccessful: false` and every item
   * becomes a `toolExecutionNotification`, so an unreadable config is visible
   * in Code Scanning instead of looking like a clean run.
   */
  errors?: readonly DiscoveryError[];
}

function sarifInvocation(errors: readonly DiscoveryError[], baseDir: string) {
  return {
    executionSuccessful: !errors.some((e) => e.kind === "error"),
    toolExecutionNotifications: errors.map((e) => ({
      level: e.kind === "error" ? ("error" as const) : ("warning" as const),
      message: { text: e.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: toUri(e.source, baseDir) },
            ...(e.line !== undefined
              ? { region: { startLine: e.line, ...(e.column !== undefined ? { startColumn: e.column } : {}) } }
              : {}),
          },
        },
      ],
    })),
  };
}

function toUri(source: string, baseDir: string): string {
  if (source === "inline" || source === "stdin") return source;
  const rel = relative(baseDir, source);
  return (rel.startsWith("..") ? source : rel).split(sep).join("/");
}

/** Shown by SARIF viewers (GitHub code scanning "Show more") for rules without a page of their own. */
export const RULE_HELP_URI = "https://github.com/ramtrijatin-commits/toolsentry/blob/main/README.md#2-assess";

function sarifRule(rule: Rule) {
  return {
    id: rule.id,
    name: rule.title.replace(/[^A-Za-z0-9]+(.)?/g, (_m, c: string | undefined) => (c ? c.toUpperCase() : "")),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    help: {
      text: `${rule.description}\n\nRemediation: ${rule.remediation}`,
      markdown: `${rule.description}\n\n**Remediation:** ${rule.remediation}\n\n_Mappings:_ ${[...owaspLabels(rule.owasp), rule.cwe].join(", ")}`,
    },
    helpUri: rule.helpUri ?? RULE_HELP_URI,
    defaultConfiguration: { level: SARIF_LEVEL[rule.severity] },
    properties: {
      "security-severity": SECURITY_SEVERITY[rule.severity],
      precision: "high",
      tags: ["security", "mcp", rule.cwe, ...owaspIds(rule.owasp)],
    },
  };
}

export function toSarif(findings: readonly Finding[], options: SarifOptions = {}) {
  const baseDir = options.baseDir ?? process.cwd();
  const ruleIndex = new Map(SARIF_RULES.map((rule, i) => [rule.id, i]));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0" as const,
    runs: [
      {
        tool: {
          driver: {
            name: "toolsentry",
            version: options.version ?? "0.0.0",
            informationUri: "https://github.com/ramtrijatin-commits/toolsentry",
            rules: SARIF_RULES.map(sarifRule),
          },
        },
        ...(options.errors !== undefined ? { invocations: [sarifInvocation(options.errors, baseDir)] } : {}),
        results: findings.map((finding) => ({
          ruleId: finding.ruleId,
          ruleIndex: ruleIndex.get(finding.ruleId) ?? -1,
          level: SARIF_LEVEL[finding.severity],
          message: { text: `[${finding.serverName}] ${finding.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: toUri(finding.source, baseDir) },
                region: { startLine: finding.line ?? 1 },
              },
              logicalLocations: [
                {
                  name: finding.toolName ?? finding.serverName,
                  fullyQualifiedName: finding.toolName
                    ? `${finding.serverName}/${finding.toolName}`
                    : finding.serverName,
                  kind: finding.toolName ? "function" : "module",
                },
              ],
            },
          ],
          partialFingerprints: {
            toolsentryFindingV1: createHash("sha256")
              .update([finding.ruleId, finding.serverName, finding.toolName ?? "", finding.detail].join("\u0000"))
              .digest("hex"),
          },
          ...(finding.suppression
            ? { suppressions: [{ kind: "external" as const, justification: finding.suppression.reason }] }
            : {}),
          properties: { severity: finding.severity },
        })),
      },
    ],
  };
}

export type SarifLog = ReturnType<typeof toSarif>;
