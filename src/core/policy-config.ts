/**
 * Policy-as-Code: `toolsentry.config.json`.
 *
 * A strict, Zod-validated JSON file that versions CI behaviour with the repo:
 *
 *   {
 *     "exclude": ["tests/fixtures/**"],
 *     "failOn": "high",
 *     "rules": { "MCP-08": { "enabled": false }, "MCP-07": { "severity": "low" } },
 *     "suppressions": [{ "rule": "MCP-07", "server": "local", "reason": "pinned by lockfile", "until": "2027-03-31" }]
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
import { excludePatternSchema, locateJsonSyntaxError, MAX_EXCLUDE_PATTERNS } from "./discovery.js";
import type { Suppression } from "./suppressions.js";
import { RULES, SEVERITY_RANK, severitySchema, type Finding, type Rule, type Severity } from "./rules.js";

export const CONFIG_FILENAME = "toolsentry.config.json";
/** Config files are small; anything larger is almost certainly not one. */
export const MAX_CONFIG_BYTES = 256 * 1024;

/** Quotes a value the user typed for an error message, shortened so a huge value can't flood stderr. */
export function quoteInput(value: unknown): string {
  const text = typeof value === "string" ? value : JSON.stringify(value) ?? String(value);
  return JSON.stringify(text.length > 80 ? `${text.slice(0, 77)}...` : text);
}

/**
 * A severity as people type it: any case, surrounding spaces ignored (`HIGH`,
 * ` High ` → `high`). Anything else is one plain-language message that lists
 * the valid values, quotes the value as typed, and suggests a fix: the nearest
 * severity for a typo, else `example`.
 */
export function severityInputSchema(example: string) {
  return z.unknown().transform((value, ctx): Severity => {
    const parsed = severitySchema.safeParse(typeof value === "string" ? value.trim().toLowerCase() : value);
    if (parsed.success) return parsed.data;
    const nearest = typeof value === "string" ? nearestKey(value.trim(), severitySchema.options) : undefined;
    const fix = nearest ? `Did you mean "${nearest}"?` : `For example: ${example}`;
    ctx.addIssue({
      code: "custom",
      message: `must be one of: ${severitySchema.options.join(", ")} (got ${quoteInput(value)}). ${fix}`,
    });
    return z.NEVER;
  });
}

export const ruleOverrideSchema = z
  .object({
    enabled: z.boolean({ error: "must be true or false" }).optional(),
    severity: severityInputSchema('"severity": "low"').optional(),
  })
  .strict();
export type RuleOverride = z.infer<typeof ruleOverrideSchema>;

const knownRuleIds = new Set(RULES.map((rule) => rule.id));

export const MAX_SUPPRESSIONS = 200;

/** A real calendar date written as `YYYY-MM-DD`. */
const isoDateSchema = z
  .string({ error: 'must be a date written as "YYYY-MM-DD", for example "2027-03-31"' })
  .refine((value) => {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const date = new Date(`${value}T00:00:00Z`);
    return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
  }, { error: (issue) => `must be a date written as "YYYY-MM-DD", for example "2027-03-31" (got ${quoteInput(issue.input)})` });

/** Control and bidi-override characters could rewrite or disguise terminal output when a reason or name is printed. */
const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const noControlChars = (value: string) => !CONTROL_CHARS.test(value);
const CONTROL_MESSAGE = "must not contain control characters (such as newlines or escape codes)";

const nameSchema = z
  .string({ error: "must be a string" })
  .min(1, "must not be empty")
  .max(200, "is too long (max 200 characters)")
  .refine(noControlChars, CONTROL_MESSAGE);

export const suppressionSchema = z
  .object({
    rule: z.string({ error: "must be a rule ID, for example \"MCP-07\"" }).max(64).refine((id) => knownRuleIds.has(id), {
      error: (issue) => `unknown rule ${quoteInput(issue.input)} (known: ${[...knownRuleIds].join(", ")})`,
    }),
    path: excludePatternSchema.optional(),
    server: nameSchema.optional(),
    tool: nameSchema.optional(),
    reason: z
      .string({ error: "is required: say why this finding is accepted (at least 10 characters)" })
      .trim()
      .min(10, "must say why this finding is accepted (at least 10 characters)")
      .max(500, "is too long (max 500 characters)")
      .refine(noControlChars, CONTROL_MESSAGE),
    until: isoDateSchema.optional(),
  }, { error: 'must be an object such as {"rule": "MCP-07", "reason": "..."}' })
  .strict();

const FORBIDDEN_KEYS = ["__proto__", "constructor", "prototype"] as const;

export const policyConfigSchema = z
  .object({
    /** Editor hint (JSON Schema URL); accepted and ignored. */
    $schema: z.string({ error: "must be a string (a JSON Schema URL)" }).max(2048).optional(),
    exclude: z
      .array(excludePatternSchema, { error: 'must be a list of glob patterns, for example ["tests/fixtures/**"]' })
      .max(MAX_EXCLUDE_PATTERNS, `must have at most ${MAX_EXCLUDE_PATTERNS} patterns`)
      .optional(),
    failOn: severityInputSchema('"failOn": "high"').optional(),
    rules: z
      .unknown()
      // JSON.parse keeps "__proto__" as an own key, but z.record drops it before
      // any refinement sees it; reject it (and its relatives) on the raw object.
      .refine(
        (raw) =>
          typeof raw !== "object" || raw === null || !FORBIDDEN_KEYS.some((key) => Object.hasOwn(raw, key)),
        'rules must not contain "__proto__", "constructor" or "prototype" keys',
      )
      .pipe(
        z.record(z.string().max(64), ruleOverrideSchema, {
          error: 'must be an object of rule IDs, for example {"MCP-07": {"enabled": false}}',
        }),
      )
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
    suppressions: z
      .array(suppressionSchema, { error: 'must be a list of suppressions, for example [{"rule": "MCP-07", "reason": "..."}]' })
      .max(MAX_SUPPRESSIONS, `must have at most ${MAX_SUPPRESSIONS} entries`)
      .optional(),
  }, { error: 'must contain a JSON object, for example {"failOn": "high"}' })
  .strict();
export type PolicyConfig = z.infer<typeof policyConfigSchema>;

export class PolicyConfigError extends Error {
  override readonly name = "PolicyConfigError";
}

export interface LoadedPolicyConfig {
  readonly path: string;
  readonly config: PolicyConfig;
}

/** Keys each object in the file accepts, by its location; used to suggest a fix for a typo. */
const TOP_LEVEL_KEYS = ["$schema", "exclude", "failOn", "rules", "suppressions"] as const;
const RULE_OVERRIDE_KEYS = ["enabled", "severity"] as const;
const SUPPRESSION_KEYS = ["rule", "path", "server", "tool", "reason", "until"] as const;
/** Longer keys are not worth comparing: no real key is near them. */
const MAX_SUGGEST_LENGTH = 64;
/** A file full of junk keys gets a short message, not one line per key. */
const MAX_REPORTED_KEYS = 5;

/** Levenshtein distance, cut off early once it exceeds `limit`. Inputs are short (≤ 64). */
function editDistance(a: string, b: string, limit: number): number {
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      const value = Math.min(previous[j]! + 1, current[j - 1]! + 1, previous[j - 1]! + cost);
      current.push(value);
      rowMin = Math.min(rowMin, value);
    }
    if (rowMin > limit) return limit + 1;
    previous = current;
  }
  return previous[b.length]!;
}

/**
 * The known key closest to `key`: an exact match ignoring case and `-`/`_`
 * (so `failon`, `fail_on` and `fail-on` all suggest `failOn`), else the nearest
 * within two edits. `undefined` when nothing is close.
 */
export function nearestKey(key: string, known: readonly string[]): string | undefined {
  if (key.length > MAX_SUGGEST_LENGTH) return undefined;
  const fold = (s: string) => s.toLowerCase().replace(/[-_]/g, "");
  const folded = known.find((candidate) => fold(candidate) === fold(key));
  if (folded) return folded;
  let best: string | undefined;
  let bestDistance = 3;
  for (const candidate of known) {
    const distance = editDistance(key.toLowerCase(), candidate.toLowerCase(), 2);
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
    }
  }
  return best;
}

function describeUnknownKeys(issue: z.core.$ZodIssue): string | undefined {
  if (issue.code !== "unrecognized_keys") return undefined;
  const section = issue.path[0];
  const known =
    issue.path.length === 0
      ? TOP_LEVEL_KEYS
      : section === "rules"
        ? RULE_OVERRIDE_KEYS
        : section === "suppressions"
          ? SUPPRESSION_KEYS
          : undefined;
  if (!known) return undefined;
  const shownKeys = issue.keys.slice(0, MAX_REPORTED_KEYS).map((key) => {
      const shown = JSON.stringify(key.length > MAX_SUGGEST_LENGTH ? `${key.slice(0, MAX_SUGGEST_LENGTH)}...` : key);
      const suggestion = nearestKey(key, known);
      return suggestion
        ? `unknown key ${shown} (did you mean "${suggestion}"?)`
        : `unknown key ${shown} (allowed: ${known.join(", ")})`;
  });
  const more = issue.keys.length - shownKeys.length;
  return more > 0 ? `${shownKeys.join("; ")}; and ${more} more unknown keys` : shownKeys.join("; ");
}

/** Formats Zod issues as `<file>: <dotted.path>: <message>; …`. */
function formatIssues(file: string, error: z.ZodError): string {
  const issues = error.issues.map((issue) => {
    const where = issue.path.map(String).join(".");
    const message = describeUnknownKeys(issue) ?? issue.message;
    return where ? `${where}: ${message}` : message;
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
    if (!stat.isFile()) throw new PolicyConfigError(`${path}: config is not a regular file; pass the path to a JSON file`);
    size = stat.size;
  } catch (err) {
    if (err instanceof PolicyConfigError) throw err;
    throw new PolicyConfigError(`${path}: config file not found or unreadable; check the path (and --config, if you passed it)`);
  }
  if (size > MAX_CONFIG_BYTES) {
    throw new PolicyConfigError(`${path}: config file is too large (max ${MAX_CONFIG_BYTES} bytes)`);
  }

  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    throw new PolicyConfigError(`${path}: config file not found or unreadable; check the path (and --config, if you passed it)`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    // Deliberately no parser message: Node's JSON errors quote file content.
    // Report the position and a generic reason instead, like config files.
    const syntax = locateJsonSyntaxError(text.charCodeAt(0) === 0xfeff ? ` ${text.slice(1)}` : text);
    throw new PolicyConfigError(
      syntax
        ? `${path}:${syntax.line}:${syntax.column}: config file is not valid JSON: ${syntax.reason}`
        : `${path}: config file is not valid JSON`,
    );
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
  readonly suppressions: readonly Suppression[];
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
    suppressions: file?.suppressions ?? [],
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

/** Warnings for suppressions that hide findings of a Critical rule: worth a second look in review. */
export function suppressionWarnings(suppressions: readonly Suppression[], rules: readonly Rule[] = RULES): string[] {
  const critical = new Map(rules.filter((rule) => rule.severity === "critical").map((rule) => [rule.id, rule]));
  return suppressions.flatMap((s, index) => {
    const rule = critical.get(s.rule);
    return rule ? [`policy suppresses Critical rule ${rule.id} (${rule.title}) in suppressions[${index}]`] : [];
  });
}
