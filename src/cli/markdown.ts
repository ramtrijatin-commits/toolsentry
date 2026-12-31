/**
 * `scan --format markdown`: a summary to post as a pull request comment.
 *
 * Server names, tool names, paths and quoted snippets come from the scanned
 * files, so whoever opened the pull request controls them. The comment is
 * posted under the project's own identity, so that text must not become
 * markup: no links, images, HTML, @mentions or issue references. Everything
 * except toolsentry's own fixed text goes through `code()`, which makes it inert.
 */
import type { ScanResult } from "../core/engine.js";
import { visible } from "../core/injection.js";
import { redactSecrets, SEVERITY_RANK, type Finding } from "../core/rules.js";
import { displayPath, inventorySummary, nothingAssessed, plural } from "./report.js";

/** GitHub rejects comments over 65,536 characters; this leaves room for a few lines around the report. */
export const MAX_MARKDOWN_CHARS = 65_000;
/** Room kept for the truncation notice. */
const NOTICE_RESERVE = 300;
const MAX_NAME = 120;
const MAX_TEXT = 600;
/** The secret patterns run on at most this much of each text (some take quadratic time). */
const MAX_REDACT_INPUT = 2_000;

/** Masks secrets before shortening to `max`, so that a cut can't make a secret unrecognisable. */
function clean(text: string, max: number): string {
  const input = text.length > MAX_REDACT_INPUT ? `${text.slice(0, MAX_REDACT_INPUT)}…` : text;
  const masked = visible(redactSecrets(input)).replace(/[\s\p{C}]+/gu, " ").trim();
  return masked.length > max ? `${masked.slice(0, max - 1).replace(/[\uD800-\uDBFF]$/, "")}…` : masked;
}

/** Untrusted text as a code span. Backticks become quotes, so the text can't close the span. */
function code(text: string, max = MAX_TEXT): string {
  return `\`${clean(text, max).replaceAll("`", "'") || "(empty)"}\``;
}

/** Titles without names from the scanned files are plain words; any other title is untrusted. */
function titleText(title: string): string {
  const cleaned = clean(title, 200);
  return /^[A-Za-z][A-Za-z /,-]*$/.test(cleaned) ? cleaned : code(cleaned);
}

function location(source: string, line?: number, column?: number): string {
  const path = clean(displayPath(source), 300);
  return code(line === undefined ? path : `${path}:${line}${column === undefined ? "" : `:${column}`}`);
}

function findingBlock(f: Finding): string {
  return [
    `- **${f.severity.toUpperCase()} · ${f.ruleId}** · ${titleText(f.title)}`,
    `  ${code(f.serverName, MAX_NAME)} in ${location(f.source, f.line)}`,
    `  ${code(f.detail)}`,
    // Fixed text from the rule, written as Markdown.
    `  **Fix:** ${f.remediation}`,
  ].join("\\\n");
}

function suppressedLine(f: Finding): string {
  const where = f.toolName ? `${clean(f.serverName, MAX_NAME)}/${clean(f.toolName, MAX_NAME)}` : f.serverName;
  const until = f.suppression?.until ? `, until ${code(f.suppression.until)}` : "";
  return `- ${f.ruleId} · ${code(where)} · ${titleText(f.title)}, reason: ${code(f.suppression?.reason ?? "")}${until}`;
}

interface Section {
  readonly heading: string;
  /** One of these, e.g. "finding", for the truncation notice. */
  readonly noun: string;
  readonly count: number;
  /** Rendered one at a time, only while they fit. */
  readonly item: (index: number) => string;
}

function section<T>(heading: string, noun: string, items: readonly T[], render: (item: T) => string): Section {
  return { heading, noun, count: items.length, item: (i) => render(items[i]!) };
}

function summary(result: ScanResult): string {
  const { counts, inventory } = result;
  if (nothingAssessed(inventory)) {
    return inventory.errors.some((e) => e.kind === "error")
      ? "Nothing was assessed, so there is no score."
      : "No MCP configs, tools or agent files found. Nothing was assessed, so there is no score.";
  }
  return [
    `**Score ${result.score}/100 · Grade ${result.grade}** · ${inventorySummary(inventory)}`,
    "",
    "| Critical | High | Medium | Low |",
    "|---:|---:|---:|---:|",
    `| ${counts.critical} | ${counts.high} | ${counts.medium} | ${counts.low} |`,
  ].join("\n");
}

/** The scan as GitHub-flavoured Markdown, never longer than `maxChars`. */
export function renderMarkdown(result: ScanResult, maxChars = MAX_MARKDOWN_CHARS): string {
  const { errors } = result.inventory;
  const active = result.findings
    .filter((f) => !f.suppressed)
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const unreadable = errors.filter((e) => e.kind === "error");
  const errorLine = (e: (typeof errors)[number]) => `- ${location(e.source, e.line, e.line === undefined ? undefined : (e.column ?? 1))}: ${code(e.message)}`;

  const verdict = active.length > 0 ? plural(active.length, "finding") : nothingAssessed(result.inventory) ? "nothing to assess" : "no findings";
  let out = `## toolsentry: ${unreadable.length > 0 ? "scan incomplete, " : ""}${verdict}\n\n${summary(result)}\n`;

  // Most important first: whatever doesn't fit is cut from the end.
  const sections = [
    section("Could not be read", "unreadable file", unreadable, errorLine),
    section("Findings", "finding", active, findingBlock),
    section("Suppressed (not scored)", "suppressed finding", result.findings.filter((f) => f.suppressed), suppressedLine),
    section("Warnings", "warning", errors.filter((e) => e.kind === "warning"), errorLine),
    section("Notes (not scored)", "note", result.notes, (n) => `- ${n.ruleId} · ${code(n.serverName, MAX_NAME)}: ${code(n.message)}`),
  ];

  const omitted: string[] = [];
  for (const { heading, noun, count, item } of sections) {
    let shown = 0;
    // Once something is cut, later sections are cut too, so the order of importance holds.
    while (omitted.length === 0 && shown < count) {
      const block = `${shown === 0 ? `\n### ${heading}\n\n` : ""}${item(shown)}\n`;
      if (out.length + block.length > maxChars - NOTICE_RESERVE) break;
      out += block;
      shown++;
    }
    if (shown < count) omitted.push(plural(count - shown, noun));
  }
  if (omitted.length > 0) {
    out += `\n**Report truncated to fit a comment.** Not shown: ${omitted.join(", ")}. Run \`toolsentry scan\` locally for the full report.\n`;
  }
  return out.trimEnd();
}
