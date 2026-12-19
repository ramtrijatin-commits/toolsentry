/**
 * Suppressions: accepted findings, each with a written justification and an
 * optional expiry date (`suppressions[]` in `toolsentry.config.json`).
 *
 * A suppressed finding is kept in JSON (`suppressed: true`) and SARIF
 * (`suppressions[].justification`) but leaves the score, the counts and
 * `--fail-on`. Suppressions stay auditable rather than silent: one that has
 * expired, or that matched nothing, is itself reported as a Low POLICY-01
 * finding. POLICY-01 can't be suppressed or disabled.
 */
import { isAbsolute } from "node:path";
import { createExcluder } from "./discovery.js";
import { SEVERITY_RANK, type Finding, type Rule } from "./rules.js";

export interface Suppression {
  readonly rule: string;
  readonly path?: string | undefined;
  readonly server?: string | undefined;
  readonly tool?: string | undefined;
  readonly reason: string;
  /** Last day (UTC, `YYYY-MM-DD`) on which the suppression applies. */
  readonly until?: string | undefined;
}

export const POLICY_RULE: Rule = {
  id: "POLICY-01",
  severity: "low",
  title: "Expired or unused suppression",
  description:
    "A suppression in the policy file has passed its `until` date, so the finding it covered counts again, or it matches no finding, so it no longer documents an accepted risk.",
  remediation: "Remove the suppression, fix the finding, or renew `until` with a current justification.",
  // Audits the policy file, not an agent risk: no ASI entry fits, so it maps
  // only to the MCP Top 10 audit entry. Detection rules (RULES) all map to ASI.
  owasp: { mcp: ["MCP08:2025"], asi: [] },
  cwe: "CWE-710",
  check: () => [],
};

export interface SuppressionContext {
  /** Directory that `path` globs are relative to (the scan root). */
  readonly root: string;
  /** Today, for expiry; injectable for tests. */
  readonly now: Date;
  /** Where the suppressions came from, for POLICY-01 findings. */
  readonly source: string;
}

const MAX_SHOWN = 60;
const show = (value: string) => JSON.stringify(value.length > MAX_SHOWN ? `${value.slice(0, MAX_SHOWN - 3)}...` : value);

function describe(s: Suppression, index: number): string {
  const scope = [
    s.server !== undefined ? `server ${show(s.server)}` : undefined,
    s.tool !== undefined ? `tool ${show(s.tool)}` : undefined,
    s.path !== undefined ? `path ${show(s.path)}` : undefined,
  ].filter(Boolean);
  return `suppressions[${index}] (${s.rule}${scope.length > 0 ? `, ${scope.join(", ")}` : ""})`;
}

/**
 * Marks findings covered by an active suppression and appends a POLICY-01
 * finding for every expired or unused suppression. Returns a new array in
 * most-severe-first order; the input is not modified.
 */
export function applySuppressions(
  findings: readonly Finding[],
  suppressions: readonly Suppression[],
  context: SuppressionContext,
): Finding[] {
  if (suppressions.length === 0) return [...findings];
  const today = context.now.toISOString().slice(0, 10);
  const entries = suppressions.map((s) => ({
    s,
    expired: s.until !== undefined && s.until < today,
    used: false,
    inPath: s.path === undefined ? undefined : createExcluder(context.root, [s.path]),
  }));

  const matches = (entry: (typeof entries)[number], f: Finding) =>
    entry.s.rule === f.ruleId &&
    (entry.s.server === undefined || entry.s.server === f.serverName) &&
    (entry.s.tool === undefined || entry.s.tool === f.toolName) &&
    (entry.inPath === undefined || (isAbsolute(f.source) && entry.inPath(f.source)));

  const out: Finding[] = findings.map((finding) => {
    let first: Suppression | undefined;
    for (const entry of entries) {
      if (entry.expired || !matches(entry, finding)) continue;
      entry.used = true;
      first ??= entry.s;
    }
    if (!first) return finding;
    return {
      ...finding,
      suppressed: true,
      suppression: { reason: first.reason, ...(first.until !== undefined ? { until: first.until } : {}) },
    };
  });

  entries.forEach((entry, index) => {
    if (!entry.expired && entry.used) return;
    const what = describe(entry.s, index);
    out.push({
      ruleId: POLICY_RULE.id,
      severity: POLICY_RULE.severity,
      serverName: "policy",
      title: entry.expired ? "Expired suppression" : "Unused suppression",
      detail: entry.expired
        ? `${what} expired after ${entry.s.until}, so the findings it covered count again`
        : `${what} matches no finding in this scan`,
      remediation: POLICY_RULE.remediation,
      source: context.source,
    });
  });

  return out.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId),
  );
}
