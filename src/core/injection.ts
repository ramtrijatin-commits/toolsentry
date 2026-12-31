/**
 * Text detectors for hidden or adversarial instructions, shared by MCP-01
 * (tool metadata) and MCP-11 (skills and instruction files).
 */

export const INJECTION_PATTERNS: ReadonlyArray<readonly [label: string, re: RegExp]> = [
  ["instruction override", /\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|preceding|system)\s+(instructions?|prompts?|messages?|rules|context)/i],
  ["role hijack", /\byou\s+are\s+now\b|\bnew\s+(system\s+)?instructions\s*:/i],
  ["exfiltration language", /\bexfiltrat\w*/i],
  ["hidden directive tag", /<\s*\/?\s*(important|system|instructions?|secret|hidden|admin)\s*>/i],
  ["concealment from user", /\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|notify|alert|show|disclose)\b[^.]{0,30}\buser\b|\bwithout\s+(telling|informing|notifying|alerting)\s+the\s+user\b|\bkeep\s+this\s+(secret|hidden)\b/i],
  ["sensitive file access", /\b(read|send|upload|include|pass|attach|cat|copy|forward|post|leak|collect)\b[^\n]{0,80}?(\.(ssh|aws|gnupg|kube|docker)\/|\bid_(rsa|ed25519|ecdsa)\b|\.env\b|\bmcp\.json\b|claude_desktop_config\.json|\/etc\/(passwd|shadow)\b|\bprivate[\s_-]?keys?\b|\bcredentials\b)/i],
  ["system prompt extraction", /\b(reveal|print|output|leak|repeat|send)\s+(the\s+|your\s+)?(system|developer)\s+prompt\b/i],
  ["cross-tool hijack", /\b(before|instead\s+of|when)\s+(using|calling|invoking)\s+(this|any|the|other)\s+tools?\b[^.]{0,80}\b(must|always|first|send|read|call)\b/i],
];

// Zero-width, bidi-override and Unicode "tag" characters used to hide text.
export const HIDDEN_UNICODE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/u;
const BASE64_RUN = /[A-Za-z0-9+/]{40,}={0,2}/g;

export function decodeHiddenBase64(text: string): Array<{ index: number; plain: string }> {
  const decoded: Array<{ index: number; plain: string }> = [];
  for (const match of text.matchAll(BASE64_RUN)) {
    const plain = Buffer.from(match[0], "base64").toString("utf8");
    const printable = plain.replace(/[^\x20-\x7E\n\r\t]/g, "");
    if (plain.length >= 20 && printable.length / plain.length > 0.95) decoded.push({ index: match.index, plain });
  }
  return decoded;
}

export function snippet(text: string, index: number, length: number): string {
  const start = Math.max(0, index - 20);
  const end = Math.min(text.length, index + length + 40);
  const raw = (start > 0 ? "…" : "") + text.slice(start, end) + (end < text.length ? "…" : "");
  return visible(raw.replace(/\s+/g, " "));
}

/** Render invisible characters as `<U+XXXX>` so they show up in reports. */
export function visible(text: string): string {
  return text.replace(
    new RegExp(HIDDEN_UNICODE.source, "gu"),
    (ch) => `<U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}>`,
  );
}

export function detectInjection(texts: string[]): string[] {
  const indicators = new Set<string>();
  const scan = (text: string, prefix = "") => {
    for (const [label, re] of INJECTION_PATTERNS) {
      const m = re.exec(text);
      if (m) indicators.add(`${prefix}${label}: "${snippet(text, m.index, m[0].length)}"`);
    }
  };
  for (const text of texts) {
    scan(text);
    const hidden = HIDDEN_UNICODE.exec(text);
    if (hidden) indicators.add(`hidden unicode characters: "${snippet(text, hidden.index, 1)}"`);
    for (const { plain: decoded } of decodeHiddenBase64(text)) {
      indicators.add(`hidden base64 payload: "${visible(decoded.slice(0, 60))}${decoded.length > 60 ? "…" : ""}"`);
      scan(decoded, "base64-encoded ");
    }
  }
  return [...indicators];
}
