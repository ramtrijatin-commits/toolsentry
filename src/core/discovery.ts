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
import { existsSync, readFileSync, statSync } from "node:fs";
import { basename, join, resolve } from "node:path";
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

/**
 * Discover servers from a directory (well-known config paths) or a single
 * file (any supported shape). Unreadable / invalid files are reported in
 * `errors` rather than thrown, so one bad file never hides the others.
 */
export function discover(targetPath: string): DiscoveredInventory {
  const target = resolve(targetPath);
  if (!existsSync(target)) {
    throw new Error(`Path not found: ${targetPath}`);
  }

  const files = statSync(target).isDirectory()
    ? KNOWN_CONFIG_PATHS.map((rel) => join(target, rel)).filter(
        (p) => existsSync(p) && statSync(p).isFile(),
      )
    : [target];

  const inventory: DiscoveredInventory = { target, sources: [], servers: [], errors: [] };
  for (const file of files) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (err) {
      inventory.errors.push({ source: file, message: (err as Error).message });
      continue;
    }
    mergeInto(inventory, discoverFromText(text, file));
  }
  return inventory;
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

  if (serverMaps.length === 0 && !looseTools && !isAgentManifest(source)) {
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

function isAgentManifest(source: string): boolean {
  const file = basename(source).toLowerCase();
  return file === "langgraph.json" || file.startsWith("crewai");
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
