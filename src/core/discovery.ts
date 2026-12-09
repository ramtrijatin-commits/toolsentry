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
 *
 * Config files may be JSONC (comments + trailing commas), as VS Code allows.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative, resolve, sep } from "node:path";
import { z } from "zod";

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

export const discoveryErrorSchema = z.object({
  source: z.string(),
  message: z.string(),
});

export const discoveredInventorySchema = z.object({
  target: z.string(),
  sources: z.array(z.string()),
  servers: z.array(discoveredServerSchema),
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
 * Matches one path segment against one pattern segment: `*` = any run of
 * characters, `?` = one character, everything else literal. Greedy
 * two-pointer matching: O(pattern × segment) worst case, no regex, so no
 * catastrophic backtracking (Node's `path.matchesGlob` takes seconds on
 * patterns like `*a*a*a*a*a`, which matters because patterns can come from
 * the HTTP API).
 */
function matchSegment(pattern: string, segment: string): boolean {
  let p = 0;
  let s = 0;
  let star = -1;
  let resume = 0;
  while (s < segment.length) {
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
  while (p < pattern.length && pattern[p] === "*") p++;
  return p === pattern.length;
}

/** `**` as a whole segment matches zero or more segments. Bottom-up DP: O(pattern segments × path segments). */
function matchSegments(pattern: readonly string[], path: readonly string[]): boolean {
  let next: boolean[] = new Array<boolean>(path.length + 1).fill(false);
  next[path.length] = true;
  for (let i = pattern.length - 1; i >= 0; i--) {
    const current: boolean[] = new Array<boolean>(path.length + 1).fill(false);
    for (let j = path.length; j >= 0; j--) {
      current[j] =
        pattern[i] === "**"
          ? next[j]! || (j < path.length && current[j + 1]!)
          : j < path.length && matchSegment(pattern[i]!, path[j]!) && next[j + 1]!;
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
export function createExcluder(root: string, patterns: readonly string[] = []): (absolutePath: string) => boolean {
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
            matchSegments(pattern.segments, segments),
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

  const inventory: DiscoveredInventory = { target, sources: [], servers: [], errors: [] };
  if (!statSync(target).isDirectory()) {
    scanFile(inventory, target, true);
    return inventory;
  }

  const maxDepth = options.recursive ? (options.maxDepth ?? DEFAULT_MAX_DEPTH) : 0;
  const isExcluded = createExcluder(target, options.exclude);
  const seen = new Set<string>();
  let visited = 0;
  const queue: Array<{ dir: string; depth: number }> = [{ dir: target, depth: 0 }];

  while (queue.length > 0) {
    const { dir, depth } = queue.shift()!;
    if (++visited > MAX_DIRECTORIES) {
      inventory.errors.push({ source: target, message: `Stopped after ${MAX_DIRECTORIES} directories; narrow the path or lower --max-depth` });
      break;
    }

    for (const rel of KNOWN_CONFIG_PATHS) {
      const file = join(dir, rel);
      if (seen.has(file) || isExcluded(file) || !isFile(file)) continue;
      seen.add(file);
      scanFile(inventory, file, true);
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

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/**
 * Parses one file into the inventory. `expected` files (well-known names
 * or an explicit path) report every problem; opportunistic candidates are
 * kept only if they contain servers or tools.
 */
function scanFile(inventory: DiscoveredInventory, file: string, expected: boolean): void {
  let text: string;
  try {
    if (!expected && statSync(file).size > MAX_CANDIDATE_BYTES) return;
    text = readFileSync(file, "utf8");
  } catch (err) {
    if (expected) inventory.errors.push({ source: file, message: (err as Error).message });
    return;
  }
  const found = discoverFromText(text, file);
  if (expected || found.servers.length > 0) mergeInto(inventory, found);
}

/** Parse JSON / JSONC text and normalize it. */
export function discoverFromText(text: string, source = "inline"): DiscoveredInventory {
  let json: unknown;
  try {
    json = parseJsonc(text);
  } catch (err) {
    return {
      target: source,
      sources: [source],
      servers: [],
      errors: [{ source, message: `Invalid JSON: ${(err as Error).message}` }],
    };
  }
  return discoverFromJson(json, source, text);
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
  const inventory: DiscoveredInventory = { target: source, sources: [source], servers: [], errors: [] };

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

  if (serverMaps.length === 0 && !looseTools && !isKnownConfigFile(source)) {
    inventory.errors.push({
      source,
      message:
        "No MCP servers or tool definitions found (expected `mcpServers`, `servers`, `tools`, or a tool array)",
    });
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
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i]!;
    if (ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else {
      out += ch;
      i++;
    }
  }
  return JSON.parse(stripTrailingCommas(out));
}

function stripTrailingCommas(text: string): string {
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i]!;
    if (ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < n && /\s/.test(text[j]!)) j++;
      if (text[j] === "}" || text[j] === "]") {
        i++;
        continue;
      }
    }
    out += ch;
    i++;
  }
  return out;
}
