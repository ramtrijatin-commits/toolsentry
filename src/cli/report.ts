/**
 * Human-readable terminal output. Colors come from `node:util` styleText,
 * which automatically drops them when stdout isn't a TTY or NO_COLOR is set.
 */
import { relative } from "node:path";
import { styleText } from "node:util";
import type { ScanResult, ScanSummary } from "../core/engine.js";
import type { Severity } from "../core/rules.js";

type Style = Parameters<typeof styleText>[0];

const SEVERITY_STYLE: Record<Severity, Style> = {
  critical: ["bold", "white", "bgRed"],
  high: ["bold", "red"],
  medium: ["yellow"],
  low: ["cyan"],
};

const GRADE_STYLE: Record<string, Style> = {
  A: ["bold", "green"],
  B: ["bold", "green"],
  C: ["bold", "yellow"],
  D: ["bold", "red"],
  F: ["bold", "white", "bgRed"],
};

const paint = (style: Style, text: string) => styleText(style, text);
const dim = (text: string) => paint("dim", text);

function truncate(text: string, width: number): string {
  if (width <= 1) return "";
  return text.length <= width ? text : `${text.slice(0, width - 1)}…`;
}

export function displayPath(path: string): string {
  if (path === "inline" || path === "stdin") return path;
  const rel = relative(process.cwd(), path);
  return rel === "" ? "." : rel.startsWith("..") ? path : rel;
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

/** What the scan covered, e.g. "2 sources · 5 servers · 3 tools". */
export function inventorySummary(inventory: ScanResult["inventory"]): string {
  return `${plural(inventory.sources.length, "source")} · ${plural(inventory.serverCount, "server")} · ${plural(inventory.toolCount, "tool")}${inventory.agentConfigCount > 0 ? ` · ${plural(inventory.agentConfigCount, "agent config")}` : ""}${inventory.instructionFileCount > 0 ? ` · ${plural(inventory.instructionFileCount, "instruction file")}` : ""}${inventory.workflowCount > 0 ? ` · ${plural(inventory.workflowCount, "workflow")}` : ""}`;
}

/** No server, agent config, instruction file or workflow was found, so the score means nothing. */
export function nothingAssessed(inventory: ScanResult["inventory"]): boolean {
  return inventory.serverCount === 0 && inventory.agentConfigCount === 0 && inventory.instructionFileCount === 0 && inventory.workflowCount === 0;
}

function countsLine(counts: ScanResult["counts"]): string {
  return [
    paint(SEVERITY_STYLE.critical, ` ${counts.critical} critical `),
    paint(SEVERITY_STYLE.high, `${counts.high} high`),
    paint(SEVERITY_STYLE.medium, `${counts.medium} medium`),
    paint(SEVERITY_STYLE.low, `${counts.low} low`),
  ].join(dim(" · "));
}

export function renderScan(result: ScanResult, width = process.stdout.columns ?? 100): string {
  const out: string[] = [];
  const { inventory } = result;

  out.push("");
  out.push(
    `${paint("bold", "toolsentry")} ${dim("›")} ${displayPath(result.target)}  ${dim(inventorySummary(inventory))}`,
  );
  for (const source of inventory.sources) out.push(dim(`  ↳ ${displayPath(source)}`));
  for (const error of inventory.errors) {
    const where = error.line !== undefined ? `${displayPath(error.source)}:${error.line}:${error.column ?? 1}` : displayPath(error.source);
    out.push(
      error.kind === "error"
        ? paint(["bold", "red"], `  ✘ ${where}: ${error.message}`)
        : paint("yellow", `  ! ${where}: ${error.message}`),
    );
  }
  const unreadable = inventory.errors.filter((e) => e.kind === "error").length;
  out.push("");

  if (nothingAssessed(inventory)) {
    out.push(
      unreadable > 0
        ? paint(["bold", "red"], `Could not read ${plural(unreadable, "config file")}.`) +
            dim(" Nothing was assessed, so no score was recorded.")
        : inventory.sources.length > 0
        ? paint("yellow", `No MCP servers configured in ${plural(inventory.sources.length, "config file")}.`) +
            dim(" Nothing to assess, so no score was recorded.")
        : paint("yellow", "No MCP configs or tools found.") +
            dim(" Point toolsentry at a config file (mcp.json, claude_desktop_config.json, …) or a tools/list JSON."),
    );
    out.push("");
    return out.join("\n");
  }

  const findings = result.findings.filter((f) => !f.suppressed);
  const suppressed = result.findings.filter((f) => f.suppressed);
  if (findings.length === 0) {
    out.push(paint(["bold", "green"], "✔ No findings."));
  } else {
    const sevW = 10;
    const ruleW = Math.max(8, ...findings.map((f) => f.ruleId.length));
    const serverW = Math.min(18, Math.max(6, ...findings.map((f) => f.serverName.length)));
    const titleW = Math.max(20, width - sevW - ruleW - serverW - 10);

    out.push(
      dim(` ${" SEVERITY".padEnd(sevW)}  ${"RULE".padEnd(ruleW)}  ${"SERVER".padEnd(serverW)}  FINDING`),
    );
    for (const f of findings) {
      const sev = paint(SEVERITY_STYLE[f.severity], ` ${f.severity.toUpperCase()} `.padEnd(sevW));
      out.push(
        ` ${sev}  ${f.ruleId.padEnd(ruleW)}  ${truncate(f.serverName, serverW).padEnd(serverW)}  ${truncate(f.title, titleW)}`,
      );
    }

    out.push("");
    out.push(paint("bold", "Details"));
    findings.forEach((f, i) => {
      const where = f.line ? `${displayPath(f.source)}:${f.line}` : displayPath(f.source);
      out.push(`${dim(`${String(i + 1).padStart(2)}.`)} ${paint(SEVERITY_STYLE[f.severity], f.ruleId)} ${f.title} ${dim(`(${where})`)}`);
      out.push(`    ${f.detail}`);
      out.push(`    ${paint("green", "fix:")} ${f.remediation}`);
    });
  }

  if (suppressed.length > 0) {
    out.push("");
    out.push(paint("bold", `Suppressed (${suppressed.length}, not scored)`));
    for (const f of suppressed) {
      const until = f.suppression?.until ? `, until ${f.suppression.until}` : "";
      out.push(dim(`  ${f.ruleId} ${f.serverName}${f.toolName ? `/${f.toolName}` : ""}: ${f.title} — ${f.suppression?.reason ?? ""}${until}`));
    }
  }

  if (result.notes.length > 0) {
    out.push("");
    out.push(paint("bold", `Notes (${result.notes.length}, not scored)`));
    for (const n of result.notes) out.push(dim(`  ${n.ruleId} ${n.serverName}: ${n.message}`));
  }

  out.push("");
  out.push(
    `${paint("bold", "Score")} ${paint(GRADE_STYLE[result.grade] ?? "bold", ` ${result.score}/100  ${result.grade} `)}   ${countsLine(result.counts)}`,
  );
  if (result.id !== undefined) out.push(dim(`Saved as scan #${result.id} · run \`toolsentry history\` to compare`));
  out.push("");
  return out.join("\n");
}

export function renderHistory(scans: readonly ScanSummary[]): string {
  if (scans.length === 0) return "No scans recorded yet. Run `toolsentry scan` first.";
  const rows = scans.map((s) => ({
    id: `#${s.id}`,
    when: s.createdAt.replace("T", " ").slice(0, 19),
    score: `${s.score}`.padStart(3),
    grade: s.grade,
    counts: `${s.counts.critical}/${s.counts.high}/${s.counts.medium}/${s.counts.low}`,
    target: displayPath(s.target),
  }));
  const idW = Math.max(3, ...rows.map((r) => r.id.length));
  const out = [dim(`${"ID".padEnd(idW)}  ${"WHEN (UTC)".padEnd(19)}  SCORE  GRADE  C/H/M/L    TARGET`)];
  for (const r of rows) {
    out.push(
      `${r.id.padEnd(idW)}  ${r.when.padEnd(19)}  ${r.score}    ${paint(GRADE_STYLE[r.grade] ?? "bold", ` ${r.grade} `)}   ${r.counts.padEnd(9)}  ${r.target}`,
    );
  }
  return out.join("\n");
}
