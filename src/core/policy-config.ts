/**
 * Policy-as-Code: `toolsentry.config.json`.
 *
 * A strict, Zod-validated JSON file that versions CI behaviour with the repo:
 *
 *   {
 *     "exclude": ["tests/fixtures/**"],
 *     "failOn": "high",
 *     "rules": { "MCP-08": { "enabled": false }, "MCP-07": { "severity": "low" } }
 *   }
 *
 * Precedence: CLI flags > config file > built-in defaults. Unknown keys and
 * unknown rule IDs are errors, never silently ignored.
 *
 * Loading is a local-CLI concern only. The engine receives an already-resolved
 * policy, and the HTTP API never loads a config file (no new file-read surface).
 */
import { lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { z } from "zod";
import { excludePatternSchema, MAX_EXCLUDE_PATTERNS } from "./discovery.js";
import { RULES, SEVERITY_RANK, severitySchema, type Finding, type Rule, type Severity } from "./rules.js";

export const CONFIG_FILENAME = "toolsentry.config.json";
/** Config files are small; anything larger is almost certainly not one. */
export const MAX_CONFIG_BYTES = 256 * 1024;

export const ruleOverrideSchema = z
  .object({
    enabled: z.boolean().optional(),
    severity: severitySchema.optional(),
  })
  .strict();
export type RuleOverride = z.infer<typeof ruleOverrideSchema>;

const FORBIDDEN_KEYS = ["__proto__", "constructor", "prototype"] as const;
const knownRuleIds = new Set(RULES.map((rule) => rule.id));

export const policyConfigSchema = z
  .object({
    /** Editor hint (JSON Schema URL); accepted and ignored. */
    $schema: z.string().max(2048).optional(),
    exclude: z.array(excludePatternSchema).max(MAX_EXCLUDE_PATTERNS).optional(),
    failOn: severitySchema.optional(),
    rules: z
      .unknown()
      // JSON.parse keeps "__proto__" as an own key, but z.record drops it before
      // any refinement sees it; reject it (and its relatives) on the raw object.
      .refine(
        (raw) =>
          typeof raw !== "object" || raw === null || !FORBIDDEN_KEYS.some((key) => Object.hasOwn(raw, key)),
        'rules must not contain "__proto__", "constructor" or "prototype" keys',
      )
      .pipe(z.record(z.string().max(64), ruleOverrideSchema))
      .superRefine((rules, ctx) => {
        for (const id of Object.keys(rules)) {
          if (!knownRuleIds.has(id)) {
            ctx.addIssue({
              code: "custom",
              path: [id],
              message: `unknown rule "${id}" (known: ${[...knownRuleIds].join(", ")})`,
            });
          }
        }
      })
      .optional(),
  })
  .strict();
export type PolicyConfig = z.infer<typeof policyConfigSchema>;

export class PolicyConfigError extends Error {
  override readonly name = "PolicyConfigError";
}

export interface LoadedPolicyConfig {
  readonly path: string;
  readonly config: PolicyConfig;
}

/** Formats Zod issues as `<file>: <dotted.path>: <message>; …`. */
function formatIssues(file: string, error: z.ZodError): string {
  const issues = error.issues.map((issue) => {
    const where = issue.path.map(String).join(".");
    return where ? `${where}: ${issue.message}` : issue.message;
  });
  return `${file}: ${issues.join("; ")}`;
}

/** Validates an already-parsed config object; throws a path-qualified PolicyConfigError. */
export function parsePolicyConfig(raw: unknown, file = CONFIG_FILENAME): PolicyConfig {
  const parsed = policyConfigSchema.safeParse(raw);
  if (!parsed.success) throw new PolicyConfigError(formatIssues(file, parsed.error));
  return parsed.data;
}

function readConfigFile(path: string): PolicyConfig {
  let size: number;
  try {
    const stat = statSync(path);
    if (!stat.isFile()) throw new PolicyConfigError(`${path}: config is not a regular file`);
    size = stat.size;
  } catch (err) {
    if (err instanceof PolicyConfigError) throw err;
    throw new PolicyConfigError(`${path}: config file not found or unreadable`);
  }
  if (size > MAX_CONFIG_BYTES) {
    throw new PolicyConfigError(`${path}: config file is too large (max ${MAX_CONFIG_BYTES} bytes)`);
  }

  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    // Deliberately no parser message: Node's JSON errors quote file content.
    throw new PolicyConfigError(`${path}: config file is not valid JSON`);
  }
  return parsePolicyConfig(raw, path);
}

/**
 * Loads the policy config for a scan.
 *
 * - `explicitPath` (CLI `--config`): read as given; a missing file is an error.
 * - otherwise `toolsentry.config.json` in the scan root (the target directory,
 *   or the directory containing a target file) is loaded if present. An
 *   auto-discovered config that is a symlink resolving outside the scan root is
 *   refused, so a scanned repo can't point the scanner at arbitrary files.
 *
 * Returns `undefined` when no explicit path is given and no file exists.
 */
export function loadPolicyConfig(target: string | undefined, explicitPath?: string): LoadedPolicyConfig | undefined {
  if (explicitPath !== undefined) {
    const path = resolve(explicitPath);
    return { path, config: readConfigFile(path) };
  }
  if (target === undefined) return undefined;

  let root: string;
  try {
    const abs = resolve(target);
    root = statSync(abs).isDirectory() ? abs : dirname(abs);
  } catch {
    return undefined; // the scan itself reports a missing target
  }
  const candidate = join(root, CONFIG_FILENAME);
  try {
    lstatSync(candidate);
  } catch {
    return undefined;
  }

  let real: string;
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
    real = realpathSync(candidate);
  } catch {
    throw new PolicyConfigError(`${candidate}: config file is a broken symlink`);
  }
  const rel = relative(realRoot, real);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    throw new PolicyConfigError(`${candidate}: config symlink points outside the scan root; pass --config explicitly`);
  }
  return { path: candidate, config: readConfigFile(real) };
}

/** CLI values that can override the file. `undefined` = flag not given. */
export interface PolicyCliOverrides {
  readonly exclude?: readonly string[] | undefined;
  readonly failOn?: Severity | undefined;
}

export interface EffectivePolicy {
  readonly exclude?: readonly string[];
  readonly failOn?: Severity;
  readonly rules: Readonly<Record<string, RuleOverride>>;
}

/**
 * Merges CLI flags over the config file over defaults. A CLI `--exclude`
 * replaces the file's `exclude` list rather than extending it.
 */
export function resolvePolicy(file: PolicyConfig | undefined, cli: PolicyCliOverrides = {}): EffectivePolicy {
  const exclude = cli.exclude ?? file?.exclude;
  const failOn = cli.failOn ?? file?.failOn;
  return {
    ...(exclude !== undefined ? { exclude } : {}),
    ...(failOn !== undefined ? { failOn } : {}),
    rules: file?.rules ?? {},
  };
}

/** Rules that stay enabled under the overrides. */
export function enabledRules(rules: readonly Rule[], overrides: Readonly<Record<string, RuleOverride>>): Rule[] {
  return rules.filter((rule) => overrides[rule.id]?.enabled !== false);
}

/** Re-labels findings whose rule has a severity override; keeps most-severe-first order. */
export function applySeverityOverrides(
  findings: readonly Finding[],
  overrides: Readonly<Record<string, RuleOverride>>,
): Finding[] {
  return findings
    .map((finding) => {
      const severity = overrides[finding.ruleId]?.severity;
      return severity && severity !== finding.severity ? { ...finding, severity } : finding;
    })
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId));
}

/** Human-readable warnings for overrides that weaken a Critical rule. */
export function policyWarnings(
  overrides: Readonly<Record<string, RuleOverride>>,
  rules: readonly Rule[] = RULES,
): string[] {
  const warnings: string[] = [];
  for (const rule of rules) {
    const override = overrides[rule.id];
    if (!override || rule.severity !== "critical") continue;
    if (override.enabled === false) {
      warnings.push(`policy disables Critical rule ${rule.id} (${rule.title})`);
    } else if (override.severity && override.severity !== "critical") {
      warnings.push(`policy downgrades Critical rule ${rule.id} (${rule.title}) to ${override.severity}`);
    }
  }
  return warnings;
}
