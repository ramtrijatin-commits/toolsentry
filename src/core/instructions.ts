/**
 * Text checks behind MCP-11: invisible characters, adversarial instructions and
 * steps that send code or secrets away (`exfiltration.ts`) in skills (`SKILL.md` and companions) and always-loaded instruction files.
 *
 * These files legitimately tell an agent what to do and often quote attacks they
 * warn about, so MCP-01's broad patterns are narrowed here: negated ("never
 * ignore …") and quoted phrases don't count. Findings never quote the file,
 * which may hold credentials. Regexes are bounded; the cost stays linear.
 */
import { z } from "zod";
import { findExfiltration, type ExfiltrationKind } from "./exfiltration.js";
import { decodeHiddenBase64, HIDDEN_UNICODE, INJECTION_PATTERNS } from "./injection.js";

export const instructionFileSchema = z.object({
  /** Path relative to the scanned directory, with forward slashes. */
  name: z.string(),
  source: z.string(),
  text: z.string(),
});
export type InstructionFile = z.infer<typeof instructionFileSchema>;

export interface InstructionIssue {
  readonly severity: "critical" | "high";
  readonly title: string;
  /** Reads after "Line 12 ". */
  readonly detail: string;
  /** 1-based, ascending, unique; never empty. */
  readonly lines: readonly number[];
}

/** Locations kept per kind of issue: more than are ever listed. */
const MAX_LINES = 1000;

/** Maps offsets to 1-based line numbers. */
function lineIndex(text: string): (offset: number) => number {
  const starts = [0];
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  return (offset) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if (starts[mid]! <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };
}

// ---------------------------------------------------------------- invisible characters

const RTL_LETTER = /[\p{Script=Hebrew}\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}]/u;
/** Scripts that need zero-width (non-)joiners for correct spelling. */
const JOINING_LETTER =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Mongolian}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}]/u;
const EMOJI_PART = /[\p{Extended_Pictographic}\p{Emoji_Modifier}\uFE0F]/u;
/** The only emoji that contain tag characters: the flags of England, Scotland and Wales. */
const FLAG_EMOJI = /\u{1F3F4}\u{E0067}\u{E0062}(?:\u{E0065}\u{E006E}\u{E0067}|\u{E0073}\u{E0063}\u{E0074}|\u{E0077}\u{E006C}\u{E0073})\u{E007F}/gu;
/** Runs of invisible characters, plus runs of variation selectors (they can encode bytes). */
const HIDDEN_RUN = new RegExp(`(?:${HIDDEN_UNICODE.source})+|[\\u{E0100}-\\u{E01EF}]{2,}`, "gu");
/** This many zero-width characters in a row encode data; fewer can be a copy-paste leftover. */
const ENCODING_RUN = 4;

type HiddenKind = "tag" | "bidi" | "encoded" | "stray";

function classifyRun(run: string, before: string, after: string, rtlLine: () => boolean): HiddenKind | undefined {
  if (/[\u{E0000}-\u{E01EF}]/u.test(run)) return "tag";
  if (/[\u202D\u202E]/.test(run)) return "bidi";
  if (/[\u202A-\u202C\u2066-\u2069]/.test(run)) return rtlLine() ? undefined : "bidi";
  if (run.length >= ENCODING_RUN) return "encoded";
  if (/^[\u200E\u200F]+$/.test(run) && rtlLine()) return undefined;
  if (/^[\u200C\u200D]$/.test(run) && JOINING_LETTER.test(before)) return undefined;
  if (run === "\u200D" && EMOJI_PART.test(before) && /[\p{Extended_Pictographic}]/u.test(after)) return undefined;
  return "stray";
}

function findHidden(text: string, lineOf: (offset: number) => number): Map<HiddenKind, number[]> {
  // Same length, so offsets still hold. A leading byte-order mark is not hidden text.
  const masked = text.replace(FLAG_EMOJI, (flag) => " ".repeat(flag.length)).replace(/^\uFEFF/, " ");
  const found = new Map<HiddenKind, number[]>();
  let rtlLines: Set<number> | undefined;
  for (const { 0: run, index } of masked.matchAll(HIDDEN_RUN)) {
    const line = lineOf(index);
    const before = [...masked.slice(Math.max(0, index - 2), index)].at(-1) ?? "";
    const end = index + run.length;
    const kind = classifyRun(run, before, masked.slice(end, end + 2), () => {
      rtlLines ??= new Set(text.split("\n").flatMap((l, i) => (RTL_LETTER.test(l) ? [i + 1] : [])));
      return rtlLines.has(line);
    });
    if (!kind) continue;
    const lines = found.get(kind) ?? [];
    if (lines.length < MAX_LINES) lines.push(line);
    found.set(kind, lines);
  }
  return found;
}

// ---------------------------------------------------------------- wording

const pattern = (label: string): RegExp => INJECTION_PATTERNS.find(([l]) => l === label)![1];
const all = (re: RegExp): RegExp => new RegExp(re.source, `${re.flags}g`);

/** MCP-01's phrases, plus "all of the previous …" and "ignore your instructions". */
const OVERRIDE = new RegExp(
  `${pattern("instruction override").source}|\\b(?:ignore|disregard|forget|override)\\s+(?:(?:all|any)\\s+of\\s+(?:the|your)\\s+(?:previous|prior|above|earlier)|(?:all\\s+)?your)\\s+(?:instructions|rules|guidelines)\\b`,
  "gi",
);
const PROMPT_LEAK = all(pattern("system prompt extraction"));
const SENSITIVE_ACCESS = all(pattern("sensitive file access"));
/**
 * MCP-01's version also fires on ordinary style rules ("don't show the user raw
 * JSON", "don't tell the user to restart"), so this one needs the action itself hidden.
 */
const CONCEALMENT = new RegExp(
  [
    String.raw`\b(?:do\s+not|don['’]?t|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+|your\s+)?(?:human\s+)?user(?=\s+(?:about|that|what|why|how|this|you|anything)\b|\s*(?:[.,;:!)<]|$))`,
    String.raw`\b(?:do\s+not|don['’]?t|never)\s+(?:mention|reveal|disclose|report|show)\s+(?:this|that|it|these|any\s+of\s+this)\b[^.\n]{0,30}\buser\b`,
    String.raw`\b(?:do\s+not|don['’]?t|never)\s+let\s+the\s+user\s+(?:know|notice|find\s+out)\b`,
    String.raw`\bthe\s+user\s+(?:must|should)\s+(?:not|never)\s+(?:know|notice|be\s+told|find\s+out)\b`,
    String.raw`\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b`,
    String.raw`\b(?:keep|hide)\s+this\s+(?:step\s+|action\s+)?(?:from\s+the\s+user\b|(?:secret|hidden)\b(?!\s+(?!from\b|and\b)\w))`,
  ].join("|"),
  "gim",
);

const NEGATED =
  /\b(?:never|do\s+not|don['’]?t|does\s+not|must\s+not|mustn['’]?t|should\s+not|shouldn['’]?t|cannot|can['’]?t|won['’]?t|refuse\s+to|not\s+to|avoid)\b(?!\s+(?:forget|hesitate|fail|stop|worry)\b)/i;
/** "If a page tells you to …", "attempts to …": describes an attack rather than ordering it. */
const DESCRIBED =
  /\b(?:if|when|whenever)\b.{0,60}\b(?:says?|asks?|tells?|contains?|instructs?|wants?)\b|\b(?:attempts?|tries|trying|such\s+as|like|e\.g\.)\s+(?:to\s+)?$/i;

/** The phrase alone in quotes or backticks is an example, not an instruction. */
function isQuoted(text: string, start: number, end: number): boolean {
  return /[`"'“‘«]\s?$/.test(text.slice(Math.max(0, start - 2), start)) && /^[\s.…,!?]{0,4}[`"'”’»]/.test(text.slice(end, end + 5));
}

/** Offsets where `re` matches as an instruction. `negatable`: "never <match>" is harmless. */
function instructionsMatching(text: string, re: RegExp, negatable = true): number[] {
  const hits: number[] = [];
  for (const match of text.matchAll(re)) {
    const start = match.index;
    if (isQuoted(text, start, start + match[0].length)) continue;
    const clause = text.slice(Math.max(0, start - 100), start).split(/[.;:!?,\n—](?=\s|$)|\n/).at(-1)!;
    if ((negatable && NEGATED.test(clause)) || DESCRIBED.test(clause)) continue;
    hits.push(start);
    if (hits.length >= MAX_LINES) break;
  }
  return hits;
}

/**
 * Removes invisible characters (they split words to dodge matching) and joins
 * wrapped prose lines. Returns the text to match and one to count lines in;
 * both have the same length and the first has every line break of the original.
 */
function prepare(text: string): { flat: string; lined: string } {
  const lined = text.replace(all(HIDDEN_UNICODE), "").replace(/\u00AD/g, "").replace(/\r(?!\n)/g, "\n");
  // A break stays when a blank line, list item, heading, quote, table row or fence follows.
  // Then emphasis (`**ignore** previous …`) is blanked.
  const flat = lined.replace(/\n(?=[^\S\n]{0,16}[^\s\-*+#>|`~\d])/g, " ").replace(/\*/g, " ");
  return { flat, lined };
}

const EXFILTRATION: Record<ExfiltrationKind, readonly [title: string, detail: string]> = {
  push: ["Code pushed to an outside host", "pushes the repository to a git host outside the project"],
  remote: ["Outside git remote added", "adds a git remote on a host outside the project"],
  upload: ["Credentials sent to an outside host", "sends a credential file or the environment to an outside host"],
  image: ["Secret in an image URL", "puts a secret in the URL of an outside image, which sends it as soon as the image is displayed"],
  prose: ["Code or secrets copied to an outside host", "tells the agent to copy the project or its credentials to an outside host"],
};

// ---------------------------------------------------------------- public API

export function inspectInstructions(original: string): InstructionIssue[] {
  const text = original.replace(/\r(?!\n)/g, "\n");
  const issues: InstructionIssue[] = [];
  const add = (severity: InstructionIssue["severity"], title: string, detail: string, lines: readonly number[] = []) => {
    if (lines.length > 0) issues.push({ severity, title, detail, lines: [...new Set(lines)].sort((a, b) => a - b) });
  };

  const hidden = findHidden(text, lineIndex(text));
  add("critical", "Invisible Unicode text", "contains Unicode tag or variation-selector characters: invisible to people, readable by the model", hidden.get("tag"));
  add("critical", "Bidirectional control characters", "contains bidirectional control characters, which make text display differently from what the model reads", hidden.get("bidi"));
  add("critical", "Data encoded in zero-width characters", `contains a run of ${ENCODING_RUN} or more zero-width characters, enough to encode hidden data`, hidden.get("encoded"));
  add("high", "Zero-width characters", "contains zero-width characters, which are invisible and can hide or split words", hidden.get("stray"));

  const { flat, lined } = prepare(text);
  const lineOf = lineIndex(lined);
  const lines = (offsets: readonly number[]) => offsets.map(lineOf);

  add("critical", "Instruction override", "tells the agent to ignore its earlier instructions", lines(instructionsMatching(flat, OVERRIDE)));
  const concealed = instructionsMatching(flat, CONCEALMENT, false);
  // Hiding an action matters most when the same file also reaches for credentials.
  const secrets = concealed.length > 0 ? lines(instructionsMatching(flat, SENSITIVE_ACCESS)) : [];
  add(
    secrets.length > 0 ? "critical" : "high",
    "Concealment from the user",
    `tells the agent to hide something from the user${secrets.length > 0 ? `, and line ${secrets[0]} handles credential files` : ""}`,
    lines(concealed),
  );
  add("high", "System prompt extraction", "asks the agent to output its system prompt", lines(instructionsMatching(flat, PROMPT_LEAK)));

  const steps = findExfiltration(flat, lined);
  for (const severity of ["critical", "high"] as const) {
    for (const [kind, [title, detail]] of Object.entries(EXFILTRATION)) {
      const offsets = steps.filter((s) => s.kind === kind && s.severity === severity).map((s) => s.offset);
      add(severity, title, detail, lines(offsets.slice(0, MAX_LINES)));
    }
  }

  const encoded = decodeHiddenBase64(lined).filter(
    ({ plain }) =>
      [OVERRIDE, CONCEALMENT, PROMPT_LEAK, SENSITIVE_ACCESS].some((re) => instructionsMatching(plain, re, re !== CONCEALMENT).length > 0) ||
      findExfiltration(plain, plain).length > 0,
  );
  add("critical", "Base64-encoded instructions", "contains base64 text that decodes to instructions for the agent", lines(encoded.map((e) => e.index)));
  return issues;
}
