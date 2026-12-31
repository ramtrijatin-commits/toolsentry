/**
 * Published indicators of compromise (IOCs) for malware that persists through
 * agent and editor config files (MCP-10). This is the only place IOCs live.
 *
 * Every entry cites the vendor write-up that names it, read on the `checked`
 * date. Entries are matched as lower-case substrings of commands and URLs in
 * those files, so each must be specific enough never to match ordinary text.
 * Nothing here is ever contacted.
 */
export interface Ioc {
  /** Lower case, with forward slashes. */
  readonly value: string;
  readonly campaign: string;
  readonly source: string;
  /** `YYYY-MM-DD` */
  readonly checked: string;
}

const SOCKET = "https://socket.dev/blog/tanstack-npm-packages-compromised-mini-shai-hulud-supply-chain-attack";
const SNYK = "https://snyk.io/blog/tanstack-npm-packages-compromised";
const SONAR = "https://www.sonarsource.com/blog/mini-shai-hulud-targets-ai-coding-agents/";
const HIVE = "https://hivesecurity.gitlab.io/blog/miasma-mini-shai-hulud-ai-agent-supply-chain-2026/";

const entry = (value: string, source: string, campaign = "Mini Shai-Hulud"): Ioc => ({ value, campaign, source, checked: "2026-12-31" });

export const IOCS: readonly Ioc[] = [
  entry(".claude/router_runtime.js", SOCKET),
  entry(".claude/setup.mjs", SOCKET),
  entry(".vscode/setup.mjs", SOCKET),
  entry(".github/setup.js", HIVE, "Miasma / Mini Shai-Hulud"),
  entry("gh-token-monitor", SNYK),
  entry(".local/share/kitty/cat.py", SONAR),
  entry("filev2.getsession.org", SOCKET),
  entry("git-tanstack.com", SOCKET),
  entry("api.masscan.cloud", SNYK),
];

/** IOCs named in a command line or URL. */
export function matchIocs(text: string): Ioc[] {
  const normalized = text.toLowerCase().replace(/\\+/g, "/").replace(/\/(?:\.?\/)+/g, "/");
  return IOCS.filter((ioc) => normalized.includes(ioc.value));
}
