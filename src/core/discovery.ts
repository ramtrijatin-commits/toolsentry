/**
 * Discovery: find MCP / agent configuration on disk (or accept it inline)
 * and normalize every server and tool into one `DiscoveredInventory`.
 *
 * Supported shapes (auto-detected, so a single file can be any of them):
 *   - `{ "mcpServers": { ... } }`            Cursor, Claude Desktop, Cline, Windsurf, `.mcp.json`
 *   - `{ "servers": { ... } }`               VS Code `.vscode/mcp.json`
 *   - `{ "mcp": { "servers": { ... } } }`    VS Code `settings.json`
 *   - `{ "tools": [ ... ] }`                 MCP `tools/list` result
 *   - `{ "result": { "tools": [ ... ] } }`   raw JSON-RPC `tools/list` response
 *   - `[ { "name", "description", "inputSchema" }, ... ]`  bare tool array
 *   - `{ "name", "inputSchema" }`            a single tool definition
 *   - `{ "hooks" / "permissions": { ... } }` Claude Code `.claude/settings.json`
 *   - `{ "tasks": [ ... ] }`                 VS Code `.vscode/tasks.json`
 *   - `.github/workflows/*.yml`              GitHub Actions workflows that run an AI agent (YAML)
 *
 * Skills and instruction files (`SKILL.md`, `CLAUDE.md`, …) are collected as
 * text; see `instruction-files.ts`.
 *
 * Config files may be JSONC (comments + trailing commas), as VS Code allows.
 */
import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, relative, resolve, sep } from "node:path";
import { z } from "zod";
import { AGENT_CONFIG_PATHS, agentConfigSchema, isAgentConfigPath, parseAgentConfig } from "./agent-config.js";
import { InstructionCollector, isInstructionPath } from "./instruction-files.js";
import { instructionFileSchema } from "./instructions.js";
import { isYamlPath, mentionsAgentAction, parseWorkflow, WORKFLOW_DIR, workflowSchema } from "./workflows.js";

export const transportSchema = z.enum(["stdio", "sse", "streamable-http"]);
export type Transport = z.infer<typeof transportSchema>;

export const toolDefinitionSchema = z.object({
  name: z.string(),
  description: z.string().optional(),
  /** Raw JSON Schema as declared by the server; deliberately unvalidated. */
  inputSchema: z.unknown().optional(),
  /** 1-based line in the source file, when it could be located. */
  line: z.number().int().positive().optional(),
});
export type ToolDefinition = z.infer<typeof toolDefinitionSchema>;

export const discoveredServerSchema = z.object({
  name: z.string(),
  /** File the server was declared in, or `"inline"` for in-memory input. */
  source: z.string(),
  line: z.number().int().positive().optional(),
  transport: transportSchema,
  command: z.string().optional(),
  args: z.array(z.string()),
  env: z.record(z.string(), z.string()),
  url: z.string().optional(),
  headers: z.record(z.string(), z.string()),
  /** True when the entry declares an `auth` / `oauth` block. */
  hasAuthConfig: z.boolean(),
  tools: z.array(toolDefinitionSchema),
});
export type DiscoveredServer = z.infer<typeof discoveredServerSchema>;

/**
 * `error`: a config the user pointed at (a well-known config file, an explicit
 * path, or stdin) could not be read or parsed. The scan is incomplete, so the
 * CLI exits 2 (fail closed). `warning`: informational, never changes the exit code.
 */
export const discoveryErrorKindSchema = z.enum(["error", "warning"]);
export type DiscoveryErrorKind = z.infer<typeof discoveryErrorKindSchema>;

export const discoveryErrorSchema = z.object({
  source: z.string(),
  message: z.string(),
  kind: discoveryErrorKindSchema,
  /** 1-based position of a syntax error, when known. */
  line: z.number().int().positive().optional(),
  column: z.number().int().positive().optional(),
});
export type DiscoveryError = z.infer<typeof discoveryErrorSchema>;

/** Errors that make a scan incomplete (exit 2 in the CLI, 422 in the API). */
export function blockingErrors(errors: readonly DiscoveryError[]): DiscoveryError[] {
  return errors.filter((e) => e.kind === "error");
}

export const discoveredInventorySchema = z.object({
  target: z.string(),
  sources: z.array(z.string()),
  servers: z.array(discoveredServerSchema),
  /** Claude Code settings and VS Code tasks (MCP-10). */
  agentConfigs: z.array(agentConfigSchema),
  /** Skills, their companion files and always-loaded instruction files (MCP-11). */
  instructionFiles: z.array(instructionFileSchema),
  /** GitHub Actions workflows that run an AI agent (MCP-12). */
  workflows: z.array(workflowSchema),
  errors: z.array(discoveryErrorSchema),
});
export type DiscoveredInventory = z.infer<typeof discoveredInventorySchema>;

/** Well-known config locations, relative to the scanned directory. */
export const KNOWN_CONFIG_PATHS = [
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
  "cline_mcp_settings.json",
  ".windsurf/mcp_config.json",
  "mcp_config.json",
  "langgraph.json",
  "crewai.json",
  ".crewai/mcp.json",
] as const;

/** Name given to tool-only input that isn't attached to any server. */
export const INLINE_TOOLS_SERVER = "(tools)";

// --------------------------------------------------------------------------
// Public API
// --------------------------------------------------------------------------

/** Directories never descended into by a recursive scan. */
export const SKIPPED_DIRS = new Set([
  "node_modules", ".git", ".hg", ".svn", "dist", "build", "out", "coverage", "target", "vendor",
  ".next", ".nuxt", ".turbo", ".cache", ".venv", "venv", "__pycache__", ".tox", ".gradle", ".idea",
]);

/**
 * In recursive mode, other JSON files whose name contains `mcp` or `tool(s)`
 * are parsed too (e.g. saved `tools/list` dumps), and kept only if they
 * actually contain servers or tools.
 */
const CANDIDATE_FILE = /(^|[._-])(mcp|tools?)([._-]|$)/i;
const MAX_CANDIDATE_BYTES = 5 * 1024 * 1024;

export const DEFAULT_MAX_DEPTH = 8;
const MAX_DIRECTORIES = 20_000;

export interface DiscoverOptions {
  /** Also search subdirectories (default: false). */
  recursive?: boolean;
  /** Maximum subdirectory depth when recursive (default: 8). */
  maxDepth?: number;
  /**
   * Globs, relative to the scanned directory, for paths to skip. Validate with
   * `excludePatternSchema` first. Ignored when the target is a single file.
   */
  exclude?: readonly string[];
}

export const MAX_EXCLUDE_PATTERNS = 32;
const MAX_EXCLUDE_SEGMENTS = 16;

/**
 * One `--exclude` glob. Patterns only ever narrow a scan, so they must stay
 * relative to the scan root: absolute paths, `~` and `..` segments are rejected
 * rather than given surprising meanings. `./` prefixes and trailing `/` are dropped.
 */
export const excludePatternSchema = z
  .string()
  .trim()
  .min(1, "exclude pattern must not be empty")
  .max(256, "exclude pattern is too long (max 256 characters)")
  .refine((p) => !p.includes("\\"), "use forward slashes in exclude patterns")
  .refine(
    (p) => !p.startsWith("/") && !p.startsWith("~") && !/^[A-Za-z]:/.test(p),
    "exclude patterns must be relative to the scan root (no absolute paths or ~)",
  )
  .refine((p) => !p.split("/").includes(".."), 'exclude patterns must not contain ".." segments')
  .transform((p) =>
    p
      .split("/")
      .filter((s, i, all) => s !== "" && s !== "." && !(s === "**" && all[i - 1] === "**")) // `**/**` ≡ `**`
      .join("/"),
  )
  .refine((p) => p.length > 0, "exclude pattern must name something inside the scan root")
  .refine(
    (p) => p.split("/").length <= MAX_EXCLUDE_SEGMENTS,
    `exclude pattern has too many path segments (max ${MAX_EXCLUDE_SEGMENTS})`,
  );

/**
 * Optional work counter for the glob matcher: one step per inner-loop
 * iteration. Lets tests prove a worst-case bound on the work done, which is
 * independent of machine speed and load (unlike wall-clock timing).
 */
export interface MatchStats {
  steps: number;
  /** If set, matching throws once `steps` exceeds it, so a blow-up fails fast instead of hanging. */
  readonly budget?: number;
}

function tick(stats: MatchStats): void {
  if (++stats.steps > (stats.budget ?? Infinity)) throw new Error(`glob matcher exceeded its step budget (${stats.budget})`);
}

/**
 * Matches one path segment against one pattern segment: `*` = any run of
 * characters, `?` = one character, everything else literal. Greedy
 * two-pointer matching: O(pattern × segment) worst case, no regex, so no
 * catastrophic backtracking (Node's `path.matchesGlob` takes seconds on
 * patterns like `*a*a*a*a*a`, which matters because patterns can come from
 * the HTTP API).
 */
function matchSegment(pattern: string, segment: string, stats?: MatchStats): boolean {
  let p = 0;
  let s = 0;
  let star = -1;
  let resume = 0;
  while (s < segment.length) {
    if (stats) tick(stats);
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === segment[s])) {
      p++;
      s++;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p++;
      resume = s;
    } else if (star !== -1) {
      p = star + 1;
      s = ++resume;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") {
    if (stats) tick(stats);
    p++;
  }
  return p === pattern.length;
}

/** `**` as a whole segment matches zero or more segments. Bottom-up DP: O(pattern segments × path segments). */
function matchSegments(pattern: readonly string[], path: readonly string[], stats?: MatchStats): boolean {
  let next: boolean[] = new Array<boolean>(path.length + 1).fill(false);
  next[path.length] = true;
  for (let i = pattern.length - 1; i >= 0; i--) {
    const current: boolean[] = new Array<boolean>(path.length + 1).fill(false);
    for (let j = path.length; j >= 0; j--) {
      if (stats) tick(stats);
      current[j] =
        pattern[i] === "**"
          ? next[j]! || (j < path.length && current[j + 1]!)
          : j < path.length && matchSegment(pattern[i]!, path[j]!, stats) && next[j + 1]!;
    }
    next = current;
  }
  return next[0]!;
}

/**
 * Returns a predicate telling whether an absolute path under `root` is excluded.
 * Glob syntax: `*`, `?`, and `**` (whole segment, zero or more directories);
 * no braces or character classes. Wildcards also match dot-files. A path is
 * excluded when it or any parent directory matches, so `dir/**` and `dir` both
 * prune `dir` without reading it.
 */
export function createExcluder(
  root: string,
  patterns: readonly string[] = [],
  stats?: MatchStats,
): (absolutePath: string) => boolean {
  if (patterns.length === 0) return () => false;
  const compiled = patterns.map((p) => {
    const segments = p.split("/");
    return { segments, fixedDepth: segments.includes("**") ? undefined : segments.length };
  });
  // Directory decisions are cached, so each entry costs one match against the
  // patterns instead of one per ancestor (bounded: discovery visits ≤ 20k dirs).
  const cache = new Map<string, boolean>();
  const excluded = (segments: readonly string[]): boolean => {
    const key = segments.join("/");
    let hit = cache.get(key);
    if (hit === undefined) {
      hit =
        (segments.length > 1 && excluded(segments.slice(0, -1))) ||
        compiled.some(
          (pattern) =>
            (pattern.fixedDepth === undefined || pattern.fixedDepth === segments.length) &&
            matchSegments(pattern.segments, segments, stats),
        );
      if (cache.size < 100_000) cache.set(key, hit);
    }
    return hit;
  };
  return (absolutePath) => {
    const rel = relative(root, absolutePath).split(sep).join("/");
    if (rel === "" || rel === ".." || rel.startsWith("../")) return false;
    return excluded(rel.split("/"));
  };
}

/**
 * Discover servers from a directory (well-known config paths, optionally
 * recursively) or a single file (any supported shape). Unreadable or
 * invalid files are reported in `errors` rather than thrown, so one bad
 * file never hides the others.
 */
export function discover(targetPath: string, options: DiscoverOptions = {}): DiscoveredInventory {
  const target = resolve(targetPath);
  if (!existsSync(target)) {
    throw new Error(`Path not found: ${targetPath}`);
  }

  const inventory: DiscoveredInventory = { target, sources: [], servers: [], agentConfigs: [], instructionFiles: [], workflows: [], errors: [] };
  if (!statSync(target).isDirectory()) {
    if (isInstructionPath(target)) new InstructionCollector(inventory, dirname(target)).addTarget(target);
    else scanFile(inventory, target, true);
    return inventory;
  }

  const maxDepth = options.recursive ? (options.maxDepth ?? DEFAULT_MAX_DEPTH) : 0;
  const isExcluded = createExcluder(target, options.exclude);
  const instructions = new InstructionCollector(inventory, target, isExcluded);
  const seen = new Set<string>();
  let visited = 0;
  const queue: Array<{ dir: string; depth: number }> = [{ dir: target, depth: 0 }];

  while (queue.length > 0) {
    const { dir, depth } = queue.shift()!;
    if (++visited > MAX_DIRECTORIES) {
      inventory.errors.push({ source: target, kind: "warning", message: `Stopped after ${MAX_DIRECTORIES} directories; narrow the path or lower --max-depth` });
      break;
    }

    for (const rel of [...KNOWN_CONFIG_PATHS, ...AGENT_CONFIG_PATHS]) {
      const file = join(dir, rel);
      if (seen.has(file) || isExcluded(file) || !isFile(file)) continue;
      seen.add(file);
      scanFile(inventory, file, true);
    }
    instructions.visit(dir);
    for (const file of workflowFiles(dir)) {
      if (!isExcluded(file)) scanWorkflow(inventory, file);
    }
    if (!options.recursive) continue;

    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable directory: skip silently, like `find`
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const full = join(dir, entry.name);
      if (isExcluded(full)) continue; // excluded directories are never read
      // Dirents from readdir don't follow symlinks, so symlinked dirs are skipped (no loops, no escaping the root).
      if (entry.isDirectory()) {
        if (depth < maxDepth && !SKIPPED_DIRS.has(entry.name)) queue.push({ dir: full, depth: depth + 1 });
      } else if (entry.isFile() && entry.name.endsWith(".json") && !seen.has(full)) {
        if (!CANDIDATE_FILE.test(entry.name.slice(0, -5))) continue;
        seen.add(full);
        scanFile(inventory, full, false);
      }
    }
  }
  return inventory;
}

/** Workflow files of a project. Symlinks are not followed, so nothing outside the scanned directory is read. */
function workflowFiles(dir: string): string[] {
  try {
    if (!lstatSync(join(dir, ".github")).isDirectory() || !lstatSync(join(dir, WORKFLOW_DIR)).isDirectory()) return [];
    return readdirSync(join(dir, WORKFLOW_DIR), { withFileTypes: true })
      .filter((entry) => entry.isFile() && isYamlPath(entry.name))
      .map((entry) => join(dir, WORKFLOW_DIR, entry.name))
      .sort();
  } catch {
    return [];
  }
}

/**
 * Keeps workflows that run an AI agent; other CI files are not part of the scan.
 * A broken file fails the scan only if it names an agent action.
 */
function scanWorkflow(inventory: DiscoveredInventory, file: string): void {
  const text = readConfig(inventory, file, true);
  if (text === undefined) return;
  const found = discoverFromText(text, file);
  if (found.workflows.length > 0 || (blockingErrors(found.errors).length > 0 && mentionsAgentAction(text))) mergeInto(inventory, found);
}

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** The file's text, or `undefined` (with the reason in `errors`) when it can't be read. */
function readConfig(inventory: DiscoveredInventory, file: string, expected: boolean): string | undefined {
  try {
    if (!expected && statSync(file).size > MAX_CANDIDATE_BYTES) return undefined;
    return readFileSync(file, "utf8");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    inventory.errors.push({
      source: file,
      kind: expected ? "error" : "warning",
      message: `Could not read the file${code ? ` (${code})` : ""}`,
    });
    return undefined;
  }
}

/**
 * Parses one file into the inventory. `expected` files (well-known names
 * or an explicit path) report every problem; opportunistic candidates are
 * kept only if they contain servers or tools.
 */
function scanFile(inventory: DiscoveredInventory, file: string, expected: boolean): void {
  const text = readConfig(inventory, file, expected);
  if (text === undefined) return;
  const found = discoverFromText(text, file);
  if (expected) {
    mergeInto(inventory, found);
  } else if (found.servers.length > 0) {
    mergeInto(inventory, found);
  } else {
    // An opportunistic `*mcp*.json` / `*tools*.json` match that doesn't parse is
    // worth a warning, but it was never declared as a config, so it can't fail the scan.
    const broken = found.errors.filter((e) => e.kind === "error");
    if (broken.length > 0) {
      inventory.sources.push(file);
      inventory.errors.push(...broken.map((e) => ({ ...e, kind: "warning" as const })));
    }
  }
}

/** Parse JSON / JSONC text and normalize it. A syntax error is a blocking `error`. */
export function discoverFromText(text: string, source = "inline"): DiscoveredInventory {
  const inventory: DiscoveredInventory = { target: source, sources: [source], servers: [], agentConfigs: [], instructionFiles: [], workflows: [], errors: [] };
  if (text.trim() === "" || text.trim() === "﻿") {
    inventory.errors.push({
      source,
      kind: "error",
      message: 'Empty input: expected a JSON object such as { "mcpServers": { … } }',
    });
    return inventory;
  }
  if (isYamlPath(source)) {
    readWorkflow(inventory, text, source);
    return inventory;
  }
  let json: unknown;
  try {
    json = parseJsonc(text);
  } catch {
    // Never surface the parser's own message: Node's JSON errors quote file
    // content, and config files often hold secrets. Report position + reason only.
    const syntax = locateJsonSyntaxError(stripJsonc(text));
    inventory.errors.push({
      source,
      kind: "error",
      message: syntax
        ? `Invalid JSON: ${syntax.reason}`
        : "Invalid JSON",
      ...(syntax ? { line: syntax.line, column: syntax.column } : {}),
    });
    return inventory;
  }
  return discoverFromJson(json, source, text);
}

function readWorkflow(inventory: DiscoveredInventory, text: string, source: string): void {
  const result = parseWorkflow(text, source);
  if (result.status === "agent") {
    inventory.workflows.push(result.workflow);
  } else if (result.status === "no-agent") {
    inventory.errors.push({ source, kind: "warning", message: "No known AI-agent action in this workflow, so nothing in it was checked" });
  } else if (result.status === "not-a-workflow") {
    inventory.errors.push({ source, kind: "error", message: "Not a GitHub Actions workflow (no `jobs`), the only YAML format supported" });
  } else {
    const { message, line, column } = result;
    inventory.errors.push({ source, kind: "error", message, ...(line !== undefined ? { line } : {}), ...(column !== undefined ? { column } : {}) });
  }
}

/**
 * Normalize an already-parsed MCP config or tool definition payload.
 * `text` (the original source) is optional and only used to locate line
 * numbers for SARIF output.
 */
export function discoverFromJson(
  json: unknown,
  source = "inline",
  text?: string,
): DiscoveredInventory {
  const lines = text ? new LineLocator(text) : undefined;
  const inventory: DiscoveredInventory = { target: source, sources: [source], servers: [], agentConfigs: [], instructionFiles: [], workflows: [], errors: [] };

  const serverMaps = findServerMaps(json);
  for (const map of serverMaps) {
    for (const [name, entry] of Object.entries(map)) {
      if (!isRecord(entry)) continue;
      inventory.servers.push(normalizeServer(name, entry, source, lines));
    }
  }

  const looseTools = findToolArray(json);
  if (looseTools) {
    const tools = normalizeTools(looseTools, lines);
    const serverName =
      isRecord(json) && typeof json.serverName === "string"
        ? json.serverName
        : isRecord(json) && typeof json.server === "string"
          ? json.server
          : INLINE_TOOLS_SERVER;
    inventory.servers.push({
      name: serverName,
      source,
      transport: "stdio",
      args: [],
      env: {},
      headers: {},
      hasAuthConfig: false,
      tools,
    });
  }

  const agentConfig = parseAgentConfig(json, source, (value) => lines?.find(value));
  if (agentConfig) inventory.agentConfigs.push(agentConfig);

  if (serverMaps.length === 0 && !looseTools && !agentConfig) {
    if (isAgentConfigPath(source)) {
      inventory.errors.push({ source, kind: "warning", message: "Top level is not a JSON object, so nothing in it was checked" });
    } else if (!isKnownConfigFile(source)) {
      inventory.errors.push({
        source,
        kind: "warning",
        message:
          "No MCP servers or tool definitions found (expected `mcpServers`, `servers`, `tools`, or a tool array)",
      });
    } else if (!isRecord(json)) {
      inventory.errors.push({
        source,
        kind: "warning",
        message: "Top level is not a JSON object; expected { \"mcpServers\": { … } } or { \"servers\": { … } }",
      });
    }
  }
  return inventory;
}

// --------------------------------------------------------------------------
// Shape detection
// --------------------------------------------------------------------------

function findServerMaps(json: unknown): Array<Record<string, unknown>> {
  if (!isRecord(json)) return [];
  const maps: Array<Record<string, unknown>> = [];
  for (const key of ["mcpServers", "mcp_servers", "servers"]) {
    const value = json[key];
    if (isRecord(value)) maps.push(value);
  }
  if (isRecord(json.mcp) && isRecord(json.mcp.servers)) maps.push(json.mcp.servers);
  return maps;
}

function findToolArray(json: unknown): unknown[] | undefined {
  if (Array.isArray(json)) return json.filter(looksLikeTool).length > 0 ? json : undefined;
  if (!isRecord(json)) return undefined;
  if (Array.isArray(json.tools)) return json.tools;
  if (isRecord(json.result) && Array.isArray(json.result.tools)) return json.result.tools;
  if (looksLikeTool(json) && !findServerMaps(json).length) return [json];
  return undefined;
}

function looksLikeTool(value: unknown): boolean {
  return (
    isRecord(value) &&
    typeof value.name === "string" &&
    ("inputSchema" in value || "input_schema" in value || "description" in value)
  );
}

const KNOWN_CONFIG_NAMES = new Set(KNOWN_CONFIG_PATHS.map((p) => basename(p).toLowerCase()));

/**
 * Well-known config files legitimately exist without any MCP servers (e.g.
 * a Claude Desktop config holding only app preferences), so that isn't an error.
 */
function isKnownConfigFile(source: string): boolean {
  const file = basename(source).toLowerCase();
  return KNOWN_CONFIG_NAMES.has(file) || file.startsWith("crewai");
}

// --------------------------------------------------------------------------
// Normalization
// --------------------------------------------------------------------------

function normalizeServer(
  name: string,
  entry: Record<string, unknown>,
  source: string,
  lines?: LineLocator,
): DiscoveredServer {
  const url = firstString(entry.url, entry.serverUrl, entry.endpoint);
  const command = typeof entry.command === "string" ? entry.command : undefined;
  const line = lines?.find(name);
  return {
    name,
    source,
    ...(line !== undefined ? { line } : {}),
    transport: inferTransport(entry, url),
    ...(command !== undefined ? { command } : {}),
    args: toStringArray(entry.args),
    env: toStringRecord(entry.env),
    ...(url !== undefined ? { url } : {}),
    headers: toStringRecord(entry.headers ?? entry.requestInit),
    hasAuthConfig: ["auth", "oauth", "authorization", "authorization_token", "bearerToken"].some(
      (key) => entry[key] !== undefined && entry[key] !== null && entry[key] !== false,
    ),
    tools: Array.isArray(entry.tools) ? normalizeTools(entry.tools, lines) : [],
  };
}

function normalizeTools(raw: unknown[], lines?: LineLocator): ToolDefinition[] {
  const tools: ToolDefinition[] = [];
  for (const item of raw) {
    if (!isRecord(item) || typeof item.name !== "string") continue;
    const schema = item.inputSchema ?? item.input_schema ?? item.parameters;
    const line = lines?.find(item.name);
    tools.push({
      name: item.name,
      ...(typeof item.description === "string" ? { description: item.description } : {}),
      ...(schema !== undefined ? { inputSchema: schema } : {}),
      ...(line !== undefined ? { line } : {}),
    });
  }
  return tools;
}

function inferTransport(entry: Record<string, unknown>, url: string | undefined): Transport {
  const declared = firstString(entry.type, entry.transport, entry.transportType)?.toLowerCase();
  switch (declared) {
    case "stdio":
      return "stdio";
    case "sse":
      return "sse";
    case "http":
    case "streamable-http":
    case "streamablehttp":
    case "streamable_http":
      return "streamable-http";
  }
  if (url) return /\/sse\/?(\?|$)/i.test(url) ? "sse" : "streamable-http";
  return "stdio";
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

function mergeInto(into: DiscoveredInventory, from: DiscoveredInventory): void {
  into.sources.push(...from.sources);
  into.servers.push(...from.servers);
  into.agentConfigs.push(...from.agentConfigs);
  into.instructionFiles.push(...from.instructionFiles);
  into.workflows.push(...from.workflows);
  into.errors.push(...from.errors);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function firstString(...values: unknown[]): string | undefined {
  return values.find((v): v is string => typeof v === "string" && v.length > 0);
}

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v) => v !== null && v !== undefined).map((v) => String(v));
}

function toStringRecord(value: unknown): Record<string, string> {
  if (!isRecord(value)) return {};
  const out: Record<string, string> = {};
  for (const [key, v] of Object.entries(value)) {
    if (v === null || v === undefined) continue;
    out[key] = typeof v === "string" ? v : JSON.stringify(v);
  }
  return out;
}

/** Locates the first line on which `"name"` appears as a JSON string. */
class LineLocator {
  private readonly lines: string[];
  constructor(text: string) {
    this.lines = text.split(/\r?\n/);
  }
  find(name: string): number | undefined {
    const needle = JSON.stringify(name);
    const index = this.lines.findIndex((line) => line.includes(needle));
    return index === -1 ? undefined : index + 1;
  }
}

/**
 * Parses JSON with `//` and `/* *\/` comments and trailing commas (JSONC),
 * without touching string contents.
 */
export function parseJsonc(text: string): unknown {
  return JSON.parse(stripJsonc(text));
}

/**
 * Blanks out JSONC-only syntax (comments, trailing commas, a leading BOM) with
 * spaces, keeping newlines, so every character stays at its original offset and
 * syntax errors can be reported at the right line and column.
 */
export function stripJsonc(text: string): string {
  const out: string[] = [];
  const n = text.length;
  let i = 0;
  if (text.charCodeAt(0) === 0xfeff) {
    out.push(" ");
    i = 1;
  }
  const blank = (from: number, to: number) => {
    for (let k = from; k < to; k++) out.push(text[k] === "\n" || text[k] === "\r" ? text[k]! : " ");
  };
  while (i < n) {
    const ch = text[i]!;
    if (ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const end = Math.min(j + 1, n);
      out.push(text.slice(i, end));
      i = end;
    } else if (ch === "/" && text[i + 1] === "/") {
      let j = i;
      while (j < n && text[j] !== "\n") j++;
      blank(i, j);
      i = j;
    } else if (ch === "/" && text[i + 1] === "*") {
      const close = text.indexOf("*/", i + 2);
      const j = close === -1 ? n : close + 2;
      blank(i, j);
      i = j;
    } else if (ch === ",") {
      let j = i + 1;
      // Skip whitespace and comments to see whether a closing bracket follows.
      for (;;) {
        while (j < n && /\s/.test(text[j]!)) j++;
        if (text[j] === "/" && text[j + 1] === "/") {
          while (j < n && text[j] !== "\n") j++;
        } else if (text[j] === "/" && text[j + 1] === "*") {
          const close = text.indexOf("*/", j + 2);
          j = close === -1 ? n : close + 2;
        } else break;
      }
      out.push(text[j] === "}" || text[j] === "]" ? " " : ",");
      i++;
    } else {
      out.push(ch);
      i++;
    }
  }
  return out.join("");
}

/** Sticky, anchored at `lastIndex`; no nested or overlapping quantifiers (linear). */
const JSON_NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;

export interface JsonSyntaxError {
  /** 1-based. */
  readonly line: number;
  /** 1-based, in UTF-16 code units. */
  readonly column: number;
  /** Generic reason; never quotes input content. */
  readonly reason: string;
}

/**
 * Finds the first JSON syntax error in `text` (already passed through
 * `stripJsonc`). Iterative, linear time, no recursion, so deeply nested or
 * huge input can't overflow the stack. Returns `undefined` if `text` is valid.
 */
export function locateJsonSyntaxError(text: string): JsonSyntaxError | undefined {
  const n = text.length;
  const stack: Array<"o" | "a"> = [];
  let i = 0;
  let mode: "value" | "key" | "after" = "value";

  const fail = (at: number, reason: string): JsonSyntaxError => {
    let line = 1;
    let lineStart = 0;
    for (let k = 0; k < at && k < n; k++) {
      if (text[k] === "\n") {
        line++;
        lineStart = k + 1;
      }
    }
    return { line, column: Math.min(at, n) - lineStart + 1, reason: at >= n ? `unexpected end of input (${reason})` : reason };
  };
  const ws = () => {
    while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++;
  };
  /** Consumes a string starting at `i` (which is `"`); returns an error or undefined. */
  const string = (): JsonSyntaxError | undefined => {
    i++;
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        i++;
        return undefined;
      }
      if (c < 0x20) return fail(i, "control character or line break inside a string");
      if (c === 0x5c) {
        const e = text[i + 1];
        if (e === "u") {
          if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i + 2, i + 6))) return fail(i, "invalid \\u escape in a string");
          i += 6;
        } else if (e !== undefined && '"\\/bfnrt'.includes(e)) {
          i += 2;
        } else {
          return fail(i, "invalid escape sequence in a string");
        }
        continue;
      }
      i++;
    }
    return fail(n, "unterminated string");
  };

  for (;;) {
    ws();
    if (mode === "key") {
      if (text[i] !== '"') return fail(i, "expected a property name in double quotes");
      const err = string();
      if (err) return err;
      ws();
      if (text[i] !== ":") return fail(i, "expected ':' after the property name");
      i++;
      mode = "value";
      continue;
    }
    if (mode === "value") {
      const c = text[i];
      if (c === "{") {
        i++;
        ws();
        if (text[i] === "}") {
          i++;
          mode = "after";
        } else {
          stack.push("o");
          mode = "key";
        }
      } else if (c === "[") {
        i++;
        ws();
        if (text[i] === "]") {
          i++;
          mode = "after";
        } else {
          stack.push("a");
          mode = "value";
        }
      } else if (c === '"') {
        const err = string();
        if (err) return err;
        mode = "after";
      } else if (c !== undefined && /[-0-9]/.test(c)) {
        JSON_NUMBER.lastIndex = i;
        const m = JSON_NUMBER.exec(text);
        if (!m) return fail(i, "invalid number");
        i += m[0].length;
        mode = "after";
      } else if (text.startsWith("true", i) || text.startsWith("null", i)) {
        i += 4;
        mode = "after";
      } else if (text.startsWith("false", i)) {
        i += 5;
        mode = "after";
      } else {
        return fail(i, c === undefined ? "expected a value" : "expected a value (object, array, string, number, true, false or null)");
      }
      continue;
    }
    // mode === "after": a value just ended.
    const top = stack[stack.length - 1];
    if (top === undefined) {
      return i < n ? fail(i, "unexpected content after the end of the JSON value") : undefined;
    }
    const c = text[i];
    if (c === ",") {
      i++;
      mode = top === "o" ? "key" : "value";
    } else if ((top === "o" && c === "}") || (top === "a" && c === "]")) {
      i++;
      stack.pop();
    } else {
      return fail(i, top === "o" ? "expected ',' or '}'" : "expected ',' or ']'");
    }
  }
}
