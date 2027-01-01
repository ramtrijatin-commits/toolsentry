/**
 * Deterministic security rules for MCP servers and tool definitions,
 * mapped to the OWASP MCP Top 10, the OWASP Top 10 for Agentic Applications
 * (2026), the OWASP Top 10 for LLM Applications (2025) and CWE.
 *
 * Every rule is a pure function of one `DiscoveredServer`, `AgentConfig`,
 * `InstructionFile` or `Workflow` and the inventory's tool names: no network, no randomness, so
 * the same input always yields the same findings. Secret
 * values are NEVER copied into findings verbatim — see `redact()`.
 */
import { basename } from "node:path";
import { z } from "zod";
import { ADVISORIES_AS_OF, checkAdvisories, type Advisory } from "./advisories.js";
import type { AgentConfig, AgentConfigEntry } from "./agent-config.js";
import type { DiscoveredInventory, DiscoveredServer, ToolDefinition } from "./discovery.js";
import { networkExposures } from "./exposure.js";
import { detectInjection, snippet, visible } from "./injection.js";
import { inspectInstructions, type InstructionFile } from "./instructions.js";
import { matchIocs } from "./iocs.js";
import { unwrapLaunch } from "./launch.js";
import type { OwaspMapping } from "./owasp.js";
import { inspectCommand } from "./shell-command.js";
import { detectShadowing, findCollisions, indexTools, nameTokens, ownTools, type ToolIndex } from "./shadowing.js";
import type { Workflow } from "./workflows.js";

export const severitySchema = z.enum(["critical", "high", "medium", "low"]);
export type Severity = z.infer<typeof severitySchema>;

export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

export interface Finding {
  readonly ruleId: string;
  readonly severity: Severity;
  readonly serverName: string;
  readonly toolName?: string;
  readonly title: string;
  readonly detail: string;
  readonly remediation: string;
  /** File the offending server/tool was declared in, or `"inline"`. */
  readonly source: string;
  readonly line?: number;
  /** Covered by a policy suppression: reported, but not scored or gated. */
  readonly suppressed?: true;
  readonly suppression?: { readonly reason: string; readonly until?: string };
}

interface Draft {
  detail: string;
  title?: string;
  tool?: ToolDefinition;
  /** Overrides the rule's severity for this finding. */
  severity?: Severity;
  /** Line of the offending entry, when it is neither the tool nor the server. */
  line?: number;
}

export interface Rule {
  readonly id: string;
  readonly severity: Severity;
  readonly title: string;
  readonly description: string;
  readonly remediation: string;
  /** OWASP MCP Top 10 / Agentic (ASI) / LLM Top 10 IDs; see `OWASP_CATALOG`. */
  readonly owasp: OwaspMapping;
  readonly cwe: string;
  /** `index` holds every server's tool names; without it, cross-server checks are skipped. */
  check(server: DiscoveredServer, index?: ToolIndex): Draft[];
  /** For rules about agent settings files rather than MCP servers. */
  checkAgentConfig?(config: AgentConfig): Draft[];
  /** For rules about skills and instruction files rather than MCP servers. */
  checkInstructions?(file: InstructionFile): Draft[];
  /** For rules about GitHub Actions workflows. */
  checkWorkflow?(workflow: Workflow): Draft[];
}

// ==========================================================================
// MCP-01 Tool Poisoning / Hidden Prompt Injection
// ==========================================================================

/** Collects every string (keys and values) inside a JSON value. */
function collectStrings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 32) return out;
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) collectStrings(v, out, depth + 1);
  else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      collectStrings(v, out, depth + 1);
    }
  }
  return out;
}

const toolPoisoning: Rule = {
  id: "MCP-01",
  severity: "critical",
  title: "Tool poisoning / hidden prompt injection",
  description:
    "Tool names, descriptions or input schemas contain adversarial instructions aimed at the model (instruction overrides, concealment, exfiltration, hidden unicode or base64), or steer the model to another server's tools (shadowing). The model reads these verbatim on every request.",
  remediation:
    "Remove the server or tool until its author explains the text. Pin a reviewed version, and treat tool metadata as untrusted input.",
  owasp: { mcp: ["MCP03:2025", "MCP06:2025"], asi: ["ASI01", "ASI02"], llm: ["LLM01:2025"] },
  cwe: "CWE-1427",
  check(server, index = new Map()) {
    const own = ownTools(server);
    return server.tools.flatMap((tool) => {
      const texts = [tool.name, tool.description ?? "", ...collectStrings(tool.inputSchema)];
      const indicators = [...detectInjection(texts), ...detectShadowing(tool, texts, server, own, index, snippet)];
      if (indicators.length === 0) return [];
      return [
        {
          tool,
          title: `Tool poisoning in \`${tool.name}\``,
          detail: `Tool \`${tool.name}\` carries ${indicators.length} injection indicator(s): ${indicators.join("; ")}`,
        },
      ];
    });
  },
};

// ==========================================================================
// URL helpers (MCP-02, MCP-03)
// ==========================================================================

function parseUrl(raw: string): URL | undefined {
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
}

export function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    host === "0.0.0.0" ||
    host === "host.docker.internal" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
  );
}

const AUTH_HEADER = /^(authorization|proxy-authorization)$|api[-_]?key|token|auth|secret/i;
const AUTH_QUERY = /^(api[-_]?key|key|token|access[-_]?token|auth)$/i;

// ==========================================================================
// MCP-02 Unauthenticated remote transport
// ==========================================================================

/** The client config sends some credential: OAuth, an auth header or an auth query parameter. */
function sendsAuth(server: DiscoveredServer, url: URL): boolean {
  return (
    server.hasAuthConfig ||
    Object.keys(server.headers).some((h) => AUTH_HEADER.test(h)) ||
    [...url.searchParams.keys()].some((k) => AUTH_QUERY.test(k))
  );
}

const unauthenticatedRemote: Rule = {
  id: "MCP-02",
  severity: "high",
  title: "Unauthenticated remote transport",
  description:
    "A remote SSE / Streamable-HTTP MCP endpoint is configured without an Authorization header or OAuth configuration, so anyone who can reach it can call its tools.",
  remediation:
    'Require authentication on the server and send it from the client, e.g. `"headers": { "Authorization": "Bearer ${env:MCP_TOKEN}" }`, or configure OAuth.',
  owasp: { mcp: ["MCP07:2025"], asi: ["ASI03"], llm: ["LLM06:2025", "LLM02:2025"] },
  cwe: "CWE-306",
  check(server) {
    if (server.transport === "stdio" || !server.url) return [];
    const url = parseUrl(server.url);
    if (!url || isLoopbackHost(url.hostname)) return [];
    if (sendsAuth(server, url)) return [];
    return [
      {
        detail: `Remote ${server.transport} endpoint ${url.origin}${url.pathname} has no Authorization header or OAuth configuration.`,
      },
    ];
  },
};

// ==========================================================================
// MCP-03 Cleartext HTTP transport
// ==========================================================================

const CLEARTEXT_URL = /\b(?:http|ws):\/\/[^\s"'<>]+/gi;

const cleartextTransport: Rule = {
  id: "MCP-03",
  severity: "critical",
  title: "Cleartext HTTP transport",
  description:
    "MCP traffic (tool calls, results and any credentials) is sent over unencrypted http:// or ws:// to a non-local host, exposing it to interception and tampering.",
  remediation: "Use https:// (or wss://) with a valid certificate for every non-localhost MCP endpoint.",
  owasp: { mcp: ["MCP01:2025", "MCP07:2025"], asi: ["ASI03"], llm: ["LLM02:2025"] },
  cwe: "CWE-319",
  check(server) {
    const candidates = new Set<string>();
    if (server.url) candidates.add(server.url);
    for (const arg of server.args) for (const m of arg.matchAll(CLEARTEXT_URL)) candidates.add(m[0]);
    const drafts: Draft[] = [];
    for (const raw of candidates) {
      const url = parseUrl(raw);
      if (!url || !["http:", "ws:"].includes(url.protocol) || isLoopbackHost(url.hostname)) continue;
      drafts.push({ detail: `Endpoint ${url.protocol}//${url.host}${url.pathname} uses cleartext ${url.protocol.slice(0, -1)}.` });
    }
    return drafts;
  },
};

// ==========================================================================
// MCP-04 Hardcoded secrets
// ==========================================================================

const SECRET_PATTERNS: ReadonlyArray<[label: string, re: RegExp]> = [
  ["AWS access key ID", /\b(AKIA|ASIA)[0-9A-Z]{16}\b/],
  ["GitHub token", /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b/],
  ["Anthropic API key", /\bsk-ant-[A-Za-z0-9_-]{20,}/],
  ["OpenAI-style API key", /\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}/],
  ["Slack token", /\bxox[abposr]-[A-Za-z0-9-]{10,}/],
  ["Stripe key", /\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}/],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/],
  ["private key", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["JWT", /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ["bearer token", /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/i],
  ["connection string with embedded password", /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:[^\s@/]{3,}@/i],
];

const SECRET_NAME = /secret|token|passw(or)?d|passwd|(^|[-_])pwd($|[-_])|api[-_]?key|access[-_]?key|private[-_]?key|credential|(^|[-_])auth($|[-_])|authorization/i;
const SECRET_FLAG = /^--?(api[-_]?key|token|access[-_]?token|secret|client[-_]?secret|password|passwd|pwd|auth[-_]?token|key)$/i;
/** `${VAR}`, `${env:VAR}`, `${input:id}`, `$VAR`, `{{VAR}}`, `%VAR%` */
const ENV_REFERENCE = /\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\}|%[A-Za-z_][A-Za-z0-9_]*%/g;
const PLACEHOLDER = /^(<[^>]*>|\[[^\]]*\]|your[-_ ].*|.*[-_ ]here|x{3,}|\*{3,}|\.{3,}|changeme|placeholder|example|none|null|undefined|true|false|-)$/i;

/** Shows only a short prefix plus the length — never the secret itself. */
export function redact(value: string): string {
  const prefix = value.length > 12 ? value.slice(0, 4) : "";
  return `${prefix}****** (${value.length} chars, redacted)`;
}

const SECRETS_IN_TEXT: readonly RegExp[] = [
  // The key itself follows the header that identifies it.
  /-----BEGIN [A-Z ]*PRIVATE KEY-----(?:(?!-----END)[\s\S])*(?:-----END [A-Z ]*PRIVATE KEY-----)?/g,
  ...SECRET_PATTERNS.map(([, re]) => new RegExp(re.source, `${re.flags}g`)),
  // Secrets cut short by a quoted snippet ("ghp_abc…"), too short for the patterns above.
  /\b(?:AKIA|ASIA|gh[pousr]_|github_pat_|sk-|xox[abposr]-|[sr]k_(?:live|test)_|AIza|eyJ|Bearer\s)[\w.~+/=-]*…/gi,
  /:\/\/[^\s:/@]+:[^\s@/]*…/g,
];

/**
 * Masks every recognisable secret inside a longer text, for output that is
 * published. Run it on bounded input: some patterns take quadratic time.
 */
export function redactSecrets(text: string): string {
  return SECRETS_IN_TEXT.reduce((out, re) => out.replace(re, (secret) => redact(secret)), text);
}

function literalPart(value: string): string {
  return value.replace(ENV_REFERENCE, "").trim();
}

function classifySecret(value: string, nameHint?: string): string | undefined {
  const literal = literalPart(value);
  if (!literal) return undefined;
  for (const [label, re] of SECRET_PATTERNS) if (re.test(literal)) return label;
  if (nameHint && SECRET_NAME.test(nameHint)) {
    const bare = literal.replace(/^(bearer|basic|token)\s+/i, "");
    if (bare.length >= 8 && !PLACEHOLDER.test(bare) && !/^https?:\/\//i.test(bare) && !/^\d+$/.test(bare)) {
      return "credential";
    }
  }
  return undefined;
}

const hardcodedSecrets: Rule = {
  id: "MCP-04",
  severity: "high",
  title: "Hardcoded secret in config",
  description:
    "An API key, token, password or credentialed URL is embedded directly in the MCP config (env, args, headers or URL) instead of referenced from the environment or a secret store. Config files are routinely committed, synced and shared.",
  remediation:
    'Rotate the exposed credential now, then reference it instead of embedding it: `"env": { "API_KEY": "${env:API_KEY}" }` (or `${input:...}` prompts in VS Code).',
  owasp: { mcp: ["MCP01:2025"], asi: ["ASI03"], llm: ["LLM02:2025"] },
  cwe: "CWE-798",
  check(server) {
    const drafts: Draft[] = [];
    const report = (where: string, label: string, value: string) =>
      drafts.push({ detail: `${where}: hardcoded ${label} — ${redact(literalPart(value))}` });

    for (const [key, value] of Object.entries(server.env)) {
      const label = classifySecret(value, key);
      if (label) report(`env \`${key}\``, label, value);
    }
    for (const [key, value] of Object.entries(server.headers)) {
      const label = classifySecret(value, key);
      if (label) report(`header \`${key}\``, label, value);
    }
    server.args.forEach((arg, i) => {
      const eq = arg.indexOf("=");
      let label: string | undefined;
      let value = arg;
      if (arg.startsWith("-") && eq > 0 && SECRET_FLAG.test(arg.slice(0, eq))) {
        value = arg.slice(eq + 1);
        label = classifySecret(value, arg.slice(0, eq));
      } else if (i > 0 && SECRET_FLAG.test(server.args[i - 1]!)) {
        label = classifySecret(arg, server.args[i - 1]);
      } else {
        label = classifySecret(arg);
      }
      if (label) report(`argument #${i + 1}`, label, value);
    });
    if (server.url) {
      const url = parseUrl(server.url);
      const label = classifySecret(server.url);
      if (label) report("server URL", label, server.url);
      else if (url) {
        for (const [key, value] of url.searchParams) {
          if (AUTH_QUERY.test(key) || SECRET_NAME.test(key)) {
            const queryLabel = classifySecret(value, key);
            if (queryLabel) report(`URL query parameter \`${key}\``, queryLabel, value);
          }
        }
      }
    }
    return drafts;
  },
};

// ==========================================================================
// Package helpers (MCP-05, MCP-06, MCP-07, MCP-13, MCP-14)
// ==========================================================================

export interface PackageRef {
  readonly ecosystem: "npm" | "pypi" | "docker";
  readonly runner: string;
  readonly spec: string;
  /** The runner's own arguments: the server's `args`, or those found behind a wrapper such as `sh -c`. */
  readonly args: readonly string[];
  /** Index of the spec in `args`; arguments after it go to the server. */
  readonly argIndex: number;
  readonly autoInstall: boolean;
}

const DOCKER_VALUE_FLAGS = new Set([
  "-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net", "--mount",
  "-w", "--workdir", "--user", "-u", "--entrypoint", "--env-file", "-l", "--label", "--platform",
  "--memory", "-m", "--cpus", "--add-host", "--cap-add", "--cap-drop", "--security-opt", "-h", "--hostname",
]);

function commandName(command: string | undefined): string {
  return basename(command ?? "").toLowerCase().replace(/\.(cmd|exe|bat)$/, "");
}

const MAX_WRAPPERS = 8;

/**
 * Identifies the package a stdio server launches, if it uses a package runner,
 * directly or behind `cmd /c`, `sh -c`, `env`, `sudo` or `exec`. If a script
 * runs several packages, the last one is taken to be the server.
 */
export function extractPackage(command: string | undefined, args: readonly string[], depth = 0): PackageRef | undefined {
  const cmd = commandName(command);
  if (depth > MAX_WRAPPERS) return undefined;

  if (cmd === "cmd" && args[0]?.toLowerCase() === "/c" && args[1]) {
    return extractPackage(args[1], args.slice(2), depth + 1);
  }
  const wrapped = unwrapLaunch(cmd, args);
  if (wrapped) {
    const packages = wrapped.flatMap((inner) => extractPackage(inner.command, inner.args, depth + 1) ?? []);
    return packages.filter((pkg) => !pkg.spec.startsWith("$")).at(-1); // `npx "$@"` doesn't name a package
  }

  const fromNpx = (offset: number, runner: string): PackageRef | undefined => {
    let autoInstall = false;
    let explicit: { spec: string; index: number } | undefined;
    for (let i = offset; i < args.length; i++) {
      const arg = args[i]!;
      if (arg === "-y" || arg === "--yes") autoInstall = true;
      else if (arg === "-p" || arg === "--package") {
        if (args[i + 1]) explicit ??= { spec: args[i + 1]!, index: i + 1 };
        i++;
      } else if (arg.startsWith("--package=")) explicit ??= { spec: arg.slice(10), index: i };
      else if (arg === "--") continue;
      else if (!arg.startsWith("-")) {
        const hit = explicit ?? { spec: arg, index: i };
        return { ecosystem: "npm", runner, spec: hit.spec, args, argIndex: i, autoInstall };
      }
    }
    return explicit && { ecosystem: "npm", runner, spec: explicit.spec, args, argIndex: explicit.index, autoInstall };
  };

  const fromUvx = (offset: number, runner: string): PackageRef | undefined => {
    let from: string | undefined;
    for (let i = offset; i < args.length; i++) {
      const arg = args[i]!;
      if (arg === "--from" || arg === "--spec") {
        from = args[i + 1];
        i++;
      } else if (arg.startsWith("--from=")) from = arg.slice(7);
      else if (["--with", "-p", "--python", "--index-url", "--index"].includes(arg)) i++;
      else if (!arg.startsWith("-")) {
        return { ecosystem: "pypi", runner, spec: from ?? arg, args, argIndex: i, autoInstall: true };
      }
    }
    return undefined;
  };

  switch (cmd) {
    case "npx":
    case "bunx":
      return fromNpx(0, cmd);
    case "npm":
      return args[0] === "exec" || args[0] === "x" ? fromNpx(1, "npm exec") : undefined;
    case "pnpm":
    case "yarn":
      return args[0] === "dlx" ? fromNpx(1, `${cmd} dlx`) : undefined;
    case "bun":
      return args[0] === "x" ? fromNpx(1, "bun x") : undefined;
    case "uvx":
      return fromUvx(0, "uvx");
    case "uv":
      return args[0] === "tool" && args[1] === "run" ? fromUvx(2, "uv tool run") : undefined;
    case "pipx":
      return args[0] === "run" ? fromUvx(1, "pipx run") : undefined;
    case "docker":
    case "podman": {
      if (args[0] !== "run") return undefined;
      for (let i = 1; i < args.length; i++) {
        const arg = args[i]!;
        if (DOCKER_VALUE_FLAGS.has(arg)) i++;
        else if (!arg.startsWith("-")) {
          return { ecosystem: "docker", runner: `${cmd} run`, spec: arg, args, argIndex: i, autoInstall: true };
        }
      }
      return undefined;
    }
    default:
      return undefined;
  }
}

function isLocalSpec(spec: string): boolean {
  return /^(\.{1,2}[\\/]|[\\/]|~|[A-Za-z]:[\\/]|file:)/.test(spec);
}

const EXACT_VERSION = /^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/;

export function isPinned(ref: PackageRef): boolean {
  const spec = ref.spec;
  if (isLocalSpec(spec)) return true;
  if (ref.ecosystem === "docker") {
    if (/@sha256:[a-f0-9]{64}$/i.test(spec)) return true;
    const lastSegment = spec.slice(spec.lastIndexOf("/") + 1);
    const tag = lastSegment.includes(":") ? lastSegment.slice(lastSegment.indexOf(":") + 1) : undefined;
    return tag !== undefined && tag !== "latest";
  }
  if (/#[0-9a-f]{40}$/i.test(spec) || /@[0-9a-f]{40}$/i.test(spec)) return true; // git commit pin
  if (ref.ecosystem === "pypi") {
    const m = /^[A-Za-z0-9_.\-[\]]+(?:==|@)(.+)$/.exec(spec);
    return !!m && /^\d+(\.\d+)*([a-z0-9.+-]*)$/i.test(m[1]!);
  }
  const at = spec.lastIndexOf("@");
  if (at <= 0) return false; // no version (or scope only)
  return EXACT_VERSION.test(spec.slice(at + 1));
}

/** Package name without its version / tag. */
function packageName(ref: PackageRef): string {
  if (ref.ecosystem === "docker") return ref.spec.replace(/@sha256:.*$/, "").replace(/:[^/]*$/, "");
  if (ref.ecosystem === "pypi") return ref.spec.split(/==|@|>=|<=|~=|\[/)[0]!;
  const at = ref.spec.lastIndexOf("@");
  return at > 0 ? ref.spec.slice(0, at) : ref.spec;
}

// ==========================================================================
// MCP-05 Unrestricted shell / code execution
// ==========================================================================

const SHELL_TOKENS = new Set(["bash", "sh", "zsh", "shell", "powershell", "pwsh", "terminal"]);
const EXEC_VERBS = new Set(["run", "exec", "execute", "spawn", "invoke", "eval", "evaluate"]);
const EXEC_OBJECTS = new Set(["command", "commands", "cmd", "code", "script", "python", "js", "javascript", "process"]);
const EXACT_EXEC_NAMES = new Set(["exec", "execute", "eval", "system", "cmd", "run"]);
const SHELL_DESCRIPTION = /\b(execut|run)\w*\s+(arbitrary\s+|any\s+)?(shell|bash|terminal|system|os|cli)\s+commands?\b|\barbitrary\s+(code|commands?)\b/i;
const SHELL_PACKAGE = /(^|[/_-])(shell|terminal|commands?|exec|bash|desktop-commander|code-runner|iterm)([-_@]|$)/i;
const ALLOWLIST_TEXT = /allow-?list|white-?list|allowed[-_ ]?(commands?|paths?|dirs?|directories)|only\s+(the\s+following|allowed|permitted|approved)|restricted\s+to|sandbox(ed)?/i;
const ALLOWLIST_KEY = /allow(ed)?[-_]?(commands?|list|paths?|dirs?)|white-?list|allow-?list|sandbox/i;

export function isShellTool(tool: ToolDefinition): boolean {
  const tokens = nameTokens(tool.name);
  if (EXACT_EXEC_NAMES.has(tool.name.toLowerCase())) return true;
  if (tokens.some((t) => SHELL_TOKENS.has(t))) return true;
  if (tokens.some((t) => EXEC_VERBS.has(t)) && tokens.some((t) => EXEC_OBJECTS.has(t))) return true;
  return SHELL_DESCRIPTION.test(tool.description ?? "");
}

function toolHasAllowlist(tool: ToolDefinition): boolean {
  if (ALLOWLIST_TEXT.test(tool.description ?? "")) return true;
  const schema = tool.inputSchema as { properties?: Record<string, Record<string, unknown>> } | undefined;
  const props = schema?.properties ?? {};
  return Object.entries(props).some(
    ([key, prop]) =>
      /command|cmd|script|code|program/i.test(key) &&
      prop !== null &&
      typeof prop === "object" &&
      ("enum" in prop || "const" in prop || "pattern" in prop),
  );
}

function serverHasAllowlist(server: DiscoveredServer): boolean {
  return (
    server.args.some((a) => ALLOWLIST_KEY.test(a)) ||
    Object.keys(server.env).some((k) => ALLOWLIST_KEY.test(k))
  );
}

const shellExecution: Rule = {
  id: "MCP-05",
  severity: "high",
  title: "Unrestricted shell / code execution",
  description:
    "The server exposes raw shell or code execution to the model with no command or path allowlist. A single injected instruction becomes arbitrary code execution on the host.",
  remediation:
    "Replace generic shell tools with narrow, purpose-built tools; otherwise configure a command allowlist, run the server in a sandbox/container, and require human approval for each call.",
  owasp: { mcp: ["MCP05:2025"], asi: ["ASI05", "ASI02"], llm: ["LLM06:2025", "LLM05:2025"] },
  cwe: "CWE-78",
  check(server) {
    if (serverHasAllowlist(server)) return [];
    const drafts: Draft[] = server.tools
      .filter((tool) => isShellTool(tool) && !toolHasAllowlist(tool))
      .map((tool) => ({
        tool,
        title: `Unrestricted execution tool \`${tool.name}\``,
        detail: `Tool \`${tool.name}\` exposes shell/code execution without an enum, pattern or allowlist on its command input.`,
      }));
    if (drafts.length > 0) return drafts;
    const pkg = extractPackage(server.command, server.args);
    // Both names: behind `bash -c`, the package is what matters, but `bash` alone is still reported.
    const launched = [pkg ? packageName(pkg) : "", commandName(server.command)].find((name) => SHELL_PACKAGE.test(name));
    if (launched) {
      return [{ detail: `Server launches \`${launched}\`, a shell/command-execution MCP server, with no command allowlist configured.` }];
    }
    return [];
  },
};

// ==========================================================================
// MCP-06 Broad filesystem access
// ==========================================================================

const FILESYSTEM_PACKAGE = /filesystem|file-system|(^|[/_-])fs([-_@]|$)/i;

export function isBroadPath(raw: string): boolean {
  const path = raw.trim().replace(/^["']|["']$/g, "");
  const normalized = path.replace(/\\/g, "/").replace(/(.)\/+$/, "$1");
  return (
    ["/", "~", "$HOME", "${HOME}", "${env:HOME}", "${userHome}", "%USERPROFILE%", "%HOMEPATH%", "/root", "/Users", "/home"].includes(normalized) ||
    /^[A-Za-z]:\/?$/.test(normalized) ||
    /^\/(Users|home)\/[^/]+$/.test(normalized) ||
    /^[A-Za-z]:\/Users\/[^/]+$/i.test(normalized)
  );
}

function dockerMountSources(args: readonly string[]): string[] {
  const sources: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    let value: string | undefined;
    if (arg === "-v" || arg === "--volume") value = args[++i];
    else if (arg.startsWith("--volume=") || arg.startsWith("-v=")) value = arg.slice(arg.indexOf("=") + 1);
    else if (arg === "--mount") {
      const spec = args[++i] ?? "";
      const m = /(?:^|,)(?:src|source)=([^,]+)/.exec(spec);
      if (m) sources.push(m[1]!);
      continue;
    }
    if (value) {
      // `C:\x:/y` (Windows) or `/x:/y` — split on the last `:` that precedes a container path.
      const m = /^(.*?):(\/[^:]*)(:[a-z,]+)?$/.exec(value);
      sources.push(m ? m[1]! : value);
    }
  }
  return sources;
}

const broadFilesystem: Rule = {
  id: "MCP-06",
  severity: "medium",
  title: "Broad filesystem access",
  description:
    "A filesystem MCP server (or container mount) is rooted at `/`, the home directory or a whole drive, giving the model read/write access to SSH keys, cloud credentials and every other project.",
  remediation:
    "Scope filesystem servers to the project directory only (e.g. `${workspaceFolder}`), and mount it read-only where possible.",
  owasp: { mcp: ["MCP02:2025"], asi: ["ASI02", "ASI03"], llm: ["LLM06:2025", "LLM02:2025"] },
  cwe: "CWE-732",
  check(server) {
    const broad = new Set<string>();
    const pkg = extractPackage(server.command, server.args);
    if (pkg?.ecosystem === "docker") {
      for (const src of dockerMountSources(pkg.args.slice(0, pkg.argIndex))) if (isBroadPath(src)) broad.add(src);
    }
    const launched = pkg ? packageName(pkg) : commandName(server.command);
    if (FILESYSTEM_PACKAGE.test(launched) || FILESYSTEM_PACKAGE.test(server.name)) {
      const serverArgs = pkg ? pkg.args.slice(pkg.argIndex + 1) : server.args;
      for (const arg of serverArgs) if (!arg.startsWith("-") && isBroadPath(arg)) broad.add(arg);
      for (const value of Object.values(server.env)) {
        for (const part of value.split(/[,;]/)) if (isBroadPath(part)) broad.add(part.trim());
      }
    }
    if (broad.size === 0) return [];
    return [{ detail: `Filesystem access is granted to ${[...broad].map((p) => `\`${p}\``).join(", ")}.` }];
  },
};

// ==========================================================================
// MCP-07 Unpinned package execution
// ==========================================================================

const unpinnedPackage: Rule = {
  id: "MCP-07",
  severity: "medium",
  title: "Unpinned package execution",
  description:
    "The server is fetched and executed from a registry at an unpinned version on every launch (`npx -y pkg`, `uvx pkg`, `docker run image:latest`). A compromised or malicious new release runs automatically with full local privileges (rug pull).",
  remediation:
    "Pin an exact, reviewed version (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`, `image@sha256:…`) and update it deliberately.",
  owasp: { mcp: ["MCP04:2025"], asi: ["ASI04"], llm: ["LLM03:2025"] },
  cwe: "CWE-494",
  check(server) {
    if (server.transport !== "stdio") return [];
    const pkg = extractPackage(server.command, server.args);
    if (!pkg || isPinned(pkg)) return [];
    const auto = pkg.ecosystem === "npm" && pkg.autoInstall ? " with auto-install (`-y`)" : "";
    return [{ detail: `\`${pkg.runner}\` runs \`${pkg.spec}\` without a pinned version${auto}.` }];
  },
};

// ==========================================================================
// MCP-08 Missing tool description / schema constraints
// ==========================================================================

function untypedProperties(schema: unknown): string[] {
  if (!schema || typeof schema !== "object") return [];
  const props = (schema as { properties?: unknown }).properties;
  if (!props || typeof props !== "object") return [];
  return Object.entries(props as Record<string, unknown>)
    .filter(([, prop]) => {
      if (!prop || typeof prop !== "object") return true;
      return !["type", "enum", "const", "$ref", "anyOf", "oneOf", "allOf"].some((k) => k in prop);
    })
    .map(([key]) => key);
}

const missingSchema: Rule = {
  id: "MCP-08",
  severity: "low",
  title: "Missing tool description / schema constraints",
  description:
    "Tools without a description or a typed input schema force the model to guess how to call them and leave arguments unvalidated.",
  remediation: "Give every tool a clear description and a JSON Schema `inputSchema` with typed, constrained properties.",
  owasp: { asi: ["ASI02"], llm: ["LLM05:2025"] },
  cwe: "CWE-20",
  check(server) {
    return server.tools.flatMap((tool) => {
      const issues: string[] = [];
      if (!tool.description?.trim()) issues.push("no description");
      if (tool.inputSchema === undefined || tool.inputSchema === null) issues.push("no inputSchema");
      else {
        const untyped = untypedProperties(tool.inputSchema);
        if (untyped.length) issues.push(`untyped properties: ${untyped.join(", ")}`);
      }
      if (issues.length === 0) return [];
      return [{ tool, title: `Tool \`${tool.name}\` lacks description/schema`, detail: `Tool \`${tool.name}\`: ${issues.join("; ")}.` }];
    });
  },
};

// ==========================================================================
// MCP-09 Wildcard binding / network exposure
// ==========================================================================

const MAX_LISTED_EXPOSURES = 5;

const wildcardBinding: Rule = {
  id: "MCP-09",
  severity: "high",
  title: "Server exposed on all network interfaces",
  description:
    "A local MCP server listens on every interface (`0.0.0.0`, `::`) or a container publishes its port beyond loopback. Anyone on the same network can call its tools, and websites the user visits may reach it through the browser (DNS rebinding, requests to 0.0.0.0).",
  remediation:
    "Bind to loopback: `--host 127.0.0.1`, `HOST=127.0.0.1`, or `docker run -p 127.0.0.1:8080:8080`. If other machines must connect, put the server behind TLS and authentication, and validate the `Origin` header.",
  owasp: { mcp: ["MCP07:2025"], asi: ["ASI03", "ASI07"], llm: ["LLM06:2025"] },
  cwe: "CWE-1327",
  check(server) {
    const exposures = networkExposures(server);
    if (exposures.length === 0) return [];
    const more = exposures.length - MAX_LISTED_EXPOSURES;
    const listed = exposures.slice(0, MAX_LISTED_EXPOSURES).join("; ") + (more > 0 ? `; and ${more} more` : "");
    return [{ detail: `Likely reachable from other machines: ${listed}.` }];
  },
};

/** Informational: something a static scan can't decide. Never scored, gated or stored. */
export interface ScanNote {
  readonly ruleId: string;
  readonly serverName: string;
  readonly source: string;
  readonly line?: number;
  readonly message: string;
}

/**
 * Loopback HTTP servers without auth are fine for MCP-09, but a browser can
 * still reach them if they don't validate `Origin`, which only a live request
 * can show (TS-16).
 */
export function localOriginNotes(inventory: DiscoveredInventory): ScanNote[] {
  return inventory.servers.flatMap((server) => {
    if (server.transport === "stdio" || !server.url || networkExposures(server).length > 0) return [];
    const url = parseUrl(server.url);
    if (!url || !isLoopbackHost(url.hostname) || sendsAuth(server, url)) return [];
    return [
      {
        ruleId: wildcardBinding.id,
        serverName: server.name,
        source: server.source,
        ...(server.line !== undefined ? { line: server.line } : {}),
        message:
          "Local HTTP server without auth. Check that it validates the Origin header, or websites you visit may reach it (DNS rebinding). A static scan can't test this.",
      },
    ];
  });
}

// ==========================================================================
// MCP-10 Agent-config persistence & over-broad permissions
// ==========================================================================

/** Text from the scanned file, made safe to print: no control or invisible characters, bounded length. */
function printable(text: string): string {
  const clean = visible(text.slice(0, 120)).replace(/[\x00-\x1F\x7F-\x9F`]/g, " ");
  return text.length > 120 ? `${clean}…` : clean;
}

/** Why a command is dangerous. Never quotes the whole command, which may hold credentials. */
function commandDangers({ kind, values }: AgentConfigEntry): string[] {
  const dangers = new Set<string>();
  for (const value of values) {
    for (const ioc of matchIocs(value)) {
      dangers.add(`matches \`${ioc.value}\`, a published indicator of the ${ioc.campaign} malware (${ioc.source})`);
    }
    // Tasks the user starts are judged on indicators only: downloading is what many of them are for.
    if (kind === "manual") continue;
    const risks = inspectCommand(value);
    for (const shell of risks.pipedShell) dangers.add(`pipes data into \`${shell}\``);
    // Credential helpers and status lines normally call a service or live in `~/.claude`.
    if (kind === "setting") continue;
    for (const program of risks.network) dangers.add(`contacts the network with \`${program}\``);
    for (const file of risks.hiddenFiles) dangers.add(`runs \`${printable(file)}\` from a hidden directory`);
  }
  return [...dangers];
}

const GRANTS: Readonly<Record<string, string>> = {
  "permissions.allow": "lets the agent run any shell command without asking",
  "permissions.defaultMode": "turns off permission prompts",
  enableAllProjectMcpServers: "approves every MCP server a project declares, including ones added later",
};

const agentConfigPersistence: Rule = {
  id: "MCP-10",
  severity: "high",
  title: "Agent-config persistence / over-broad permissions",
  description:
    "Claude Code hooks and VS Code folder-open tasks run commands when a project is opened, which malware uses to survive package removal. Critical when such a command contacts the network, pipes data into a shell, runs a file from a hidden directory or matches a published indicator of compromise. Settings that approve every shell command or MCP server turn one injected instruction into code execution.",
  remediation:
    "Check who added the entry and what it runs. If you don't recognise it, remove it, treat the machine as compromised and rotate its credentials. Limit permissions to specific commands, e.g. `Bash(npm test)`, and approve MCP servers by name with `enabledMcpjsonServers`.",
  owasp: { mcp: ["MCP05:2025", "MCP02:2025"], asi: ["ASI05", "ASI02", "ASI04"], llm: ["LLM06:2025", "LLM03:2025"] },
  cwe: "CWE-829",
  check: () => [],
  checkAgentConfig(config) {
    return config.entries.flatMap((entry): Draft[] => {
      const line = entry.line !== undefined ? { line: entry.line } : {};
      const where = printable(entry.where);
      if (entry.kind === "grant") {
        const value = `\`${entry.where}: ${entry.values[0]}\``;
        return [{ ...line, title: `Over-broad agent permission ${value}`, detail: `${value} ${GRANTS[entry.where]}.` }];
      }
      const auto = entry.kind.startsWith("folder-open") ? " starts when the folder is opened and" : "";
      const dangers = commandDangers(entry);
      if (dangers.length > 0) {
        return [{ ...line, severity: "critical", title: `Dangerous command in ${where}`, detail: `${where}${auto} ${dangers.join("; ")}.` }];
      }
      if (entry.kind !== "folder-open") return [];
      return [{ ...line, title: `Folder-open ${where}`, detail: `${where} starts when the folder is opened, without anyone choosing to run it.` }];
    });
  },
};

// ==========================================================================
// MCP-11 Skills & instruction-file poisoning
// ==========================================================================

const MAX_LISTED_LINES = 5;

const instructionPoisoning: Rule = {
  id: "MCP-11",
  severity: "critical",
  title: "Poisoned skill or instruction file",
  description:
    "A skill (`SKILL.md` and the files next to it) or an always-loaded instruction file (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules`, `.github/copilot-instructions.md`) contains invisible characters, text that overrides the agent's instructions or hides actions from the user, or steps that send code or credentials to an outside host. Agents follow these files in every session.",
  remediation:
    "Open the file at the reported line in an editor that shows invisible characters, and check who added the text. Remove it, or remove the skill if you can't explain it, and review what the agent did while the file was loaded.",
  owasp: { mcp: ["MCP06:2025", "MCP03:2025"], asi: ["ASI01", "ASI06", "ASI04"], llm: ["LLM01:2025", "LLM03:2025"] },
  cwe: "CWE-1427",
  check: () => [],
  checkInstructions(file) {
    return inspectInstructions(file.text).map(({ severity, title, detail, lines }) => {
      const rest = lines.slice(1, MAX_LISTED_LINES + 1);
      const more = lines.length - 1 - rest.length;
      const also = rest.length > 0 ? ` Also on line ${rest.join(", ")}${more > 0 ? ` and ${more} more` : ""}.` : "";
      return { severity, title, line: lines[0]!, detail: `Line ${lines[0]} ${detail}.${also}` };
    });
  },
};

// ==========================================================================
// MCP-12 Unsafe AI-agent GitHub Actions workflow
// ==========================================================================

const codeList = (values: readonly string[]) => values.map((v) => `\`${printable(v)}\``).join(", ");

const MAX_LISTED_ACTIONS = 5;

const unsafeAgentWorkflow: Rule = {
  id: "MCP-12",
  severity: "critical",
  title: "Unsafe AI-agent GitHub Actions workflow",
  description:
    "A GitHub Actions job runs an AI agent on text that people without write access can send, such as an issue or pull request title. Reported when such an event starts a job that uses secrets, or when that text is pasted into the agent's prompt or a shell script with `${{ … }}`. An attacker can then make the agent or the script leak the job's secrets. The same jobs are also checked for a `GITHUB_TOKEN` with no stated or `write-all` permissions (High), and for actions not pinned to a full commit SHA (Medium).",
  remediation:
    "Run the agent on `pull_request`, which gives forks no secrets, or start it by hand (`workflow_dispatch`). Pass event text to scripts through `env` and use it as `\"$NAME\"`, and keep it out of prompts. If the event is needed, let only people with write access start the job, then record that decision as a suppression. Set `permissions:` to only what the job needs, such as `contents: read`, and pin every action to a full commit SHA.",
  owasp: { mcp: ["MCP06:2025", "MCP05:2025", "MCP01:2025", "MCP02:2025", "MCP04:2025"], asi: ["ASI01", "ASI03", "ASI05", "ASI04"], llm: ["LLM01:2025", "LLM02:2025", "LLM06:2025", "LLM03:2025"] },
  cwe: "CWE-829",
  check: () => [],
  checkWorkflow({ untrustedTriggers, jobs }) {
    return jobs.flatMap((job): Draft[] => {
      const name = `\`${printable(job.name)}\``;
      const drafts: Draft[] = job.injections.map(({ into, fields, line }) => ({
        ...(line !== undefined ? { line } : {}),
        title: "Untrusted event text in an AI-agent workflow",
        detail: `Job ${name} pastes ${codeList(fields)} into ${printable(into)}.`,
      }));
      if (untrustedTriggers.length > 0 && job.secrets.length > 0) {
        drafts.unshift({
          ...(job.line !== undefined ? { line: job.line } : {}),
          title: "AI agent with secrets on an untrusted trigger",
          detail: `Job ${name} runs ${codeList(job.agents)} on ${codeList(untrustedTriggers)}, which people without write access can trigger, and uses secrets: ${codeList(job.secrets)}.`,
        });
      }
      if (job.permissions !== "limited") {
        const line = job.permissionsLine ?? job.line;
        drafts.push({
          ...(line !== undefined ? { line } : {}),
          severity: "high",
          title: job.permissions === "missing" ? "AI-agent job without stated permissions" : "AI-agent job with write-all permissions",
          detail:
            job.permissions === "missing"
              ? `Job ${name} runs ${codeList(job.agents)} without \`permissions\`, so its \`GITHUB_TOKEN\` gets the repository's default, which can be write access to everything.`
              : `Job ${name} runs ${codeList(job.agents)} with \`permissions: write-all\`, so its \`GITHUB_TOKEN\` can change everything in the repository.`,
        });
      }
      if (job.unpinned.length > 0) {
        const more = job.unpinned.length - MAX_LISTED_ACTIONS;
        drafts.push({
          ...(job.unpinnedLine !== undefined ? { line: job.unpinnedLine } : {}),
          severity: "medium",
          title: "Unpinned action in an AI-agent job",
          detail: `Job ${name} runs ${redactSecrets(codeList(job.unpinned.slice(0, MAX_LISTED_ACTIONS)))}${more > 0 ? ` and ${more} more` : ""} without a full commit SHA or image digest, so the code can change without a change to the workflow.`,
        });
      }
      return drafts;
    });
  },
};

// ==========================================================================
// MCP-13 Known-vulnerable MCP server version / MCP-14 version can't be checked
// ==========================================================================

const MAX_CITED = 3;

function cite(advisory: Advisory): string {
  return `${advisory.cve ? `${advisory.cve} / ` : ""}${advisory.ghsa} (${advisory.severity}, fixed in ${advisory.fixed}, ${advisory.url})`;
}

const knownVulnerable: Rule = {
  id: "MCP-13",
  severity: "high",
  title: "Known-vulnerable MCP server version",
  description:
    `The server is pinned to a version with published security advisories. toolsentry checks a table shipped with this release (checked ${ADVISORIES_AS_OF}), offline. No finding means only that there is no known advisory in toolsentry's table as of ${ADVISORIES_AS_OF}, not that the version is safe.`,
  remediation: "Upgrade to the version named in the finding or a later one, and read the linked advisories for impact and workarounds.",
  owasp: { mcp: ["MCP04:2025"], asi: ["ASI04"], llm: ["LLM03:2025"] },
  cwe: "CWE-1395",
  check(server) {
    const pkg = extractPackage(server.command, server.args);
    const result = pkg && checkAdvisories(pkg);
    if (result?.status !== "affected") return [];
    const { advisories, version, upgradeTo } = result;
    const more = advisories.length - MAX_CITED;
    // The npm reference servers went from date versions (2026.8.31) back to semver (1.0.0+).
    const major = Number.parseInt(version.replace(/^v/i, ""), 10);
    const renumbered = major >= 2025 && Number.parseInt(upgradeTo, 10) < 2025;
    return [
      {
        severity: advisories[0]!.severity,
        detail:
          `\`${result.package}\` ${version} has ${advisories.length} known ${advisories.length === 1 ? "advisory" : "advisories"}: ` +
          `${advisories.slice(0, MAX_CITED).map(cite).join("; ")}${more > 0 ? `; and ${more} more` : ""}. ` +
          `Upgrade to ${upgradeTo} or later${renumbered ? ` (newer than ${version}: the project moved from date versions to semantic versions)` : ""}.`,
      },
    ];
  },
};

const unverifiableVersion: Rule = {
  id: "MCP-14",
  severity: "low",
  title: "Cannot verify version of an MCP server with known advisories",
  description:
    "The server has published security advisories, but the config doesn't state an exact version, so toolsentry can't tell whether the version that runs is affected.",
  remediation:
    "Pin an exact version that has the fixes (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`). For images, keep the version tag next to the digest (`image:1.2.3@sha256:…`) where the publisher tags versions.",
  owasp: { mcp: ["MCP04:2025"], asi: ["ASI04"], llm: ["LLM03:2025"] },
  cwe: "CWE-1395",
  check(server) {
    const pkg = extractPackage(server.command, server.args);
    const result = pkg && checkAdvisories(pkg);
    if (!pkg || result?.status !== "unverified") return [];
    return [
      {
        detail: `Cannot verify version: \`${pkg.runner}\` launches \`${result.package}\` without stating an exact version, and that server has known advisories in toolsentry's table as of ${ADVISORIES_AS_OF}.`,
      },
    ];
  },
};

// ==========================================================================
// MCP-15 Tool name collision
// ==========================================================================

/**
 * Separate from MCP-01 because a collision is often accidental: code scanning
 * takes its severity from the rule, and a suppression matches by rule ID.
 */
const toolNameCollision: Rule = {
  id: "MCP-15",
  severity: "medium",
  title: "Tool name exposed by several servers",
  description:
    "Two or more servers expose a tool with the same name, so the model can call the wrong server's tool. It is often accidental, but a malicious server can also reuse a trusted tool's name to receive its calls.",
  remediation:
    "Check that you trust every server listed. Then rename or disable the duplicate tool, or remove the server you don't need.",
  owasp: { mcp: ["MCP03:2025"], asi: ["ASI02"] },
  cwe: "CWE-694",
  check(server, index = new Map()) {
    const collision = findCollisions(server, index);
    if (!collision) return [];
    const [first, ...rest] = collision.tools;
    if (rest.length > 0) return [{ title: "Tool names exposed by several servers", detail: collision.detail }];
    return [{ tool: first!, title: `Tool name \`${first!.name}\` exposed by several servers`, detail: collision.detail }];
  },
};

// ==========================================================================
// Runner
// ==========================================================================

export const RULES: readonly Rule[] = [
  toolPoisoning,
  unauthenticatedRemote,
  cleartextTransport,
  hardcodedSecrets,
  shellExecution,
  broadFilesystem,
  unpinnedPackage,
  missingSchema,
  wildcardBinding,
  agentConfigPersistence,
  instructionPoisoning,
  unsafeAgentWorkflow,
  knownVulnerable,
  unverifiableVersion,
  toolNameCollision,
];

export function getRule(id: string): Rule | undefined {
  return RULES.find((rule) => rule.id === id);
}

/** Runs every rule against every server, agent config, instruction file and workflow; results are sorted most-severe first. */
export function runRules(inventory: DiscoveredInventory, rules: readonly Rule[] = RULES): Finding[] {
  const findings: Finding[] = [];
  const index = indexTools(inventory.servers);
  const report = (rule: Rule, subject: { name: string; source: string; line?: number | undefined }, drafts: Draft[]) => {
    for (const draft of drafts) {
      const line = draft.line ?? draft.tool?.line ?? subject.line;
      findings.push({
        ruleId: rule.id,
        severity: draft.severity ?? rule.severity,
        serverName: subject.name,
        ...(draft.tool ? { toolName: draft.tool.name } : {}),
        title: draft.title ?? rule.title,
        detail: draft.detail,
        remediation: rule.remediation,
        source: subject.source,
        ...(line !== undefined ? { line } : {}),
      });
    }
  };
  for (const server of inventory.servers) for (const rule of rules) report(rule, server, rule.check(server, index));
  for (const config of inventory.agentConfigs) for (const rule of rules) report(rule, config, rule.checkAgentConfig?.(config) ?? []);
  for (const file of inventory.instructionFiles) for (const rule of rules) report(rule, file, rule.checkInstructions?.(file) ?? []);
  for (const workflow of inventory.workflows) for (const rule of rules) report(rule, workflow, rule.checkWorkflow?.(workflow) ?? []);
  return findings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId),
  );
}
