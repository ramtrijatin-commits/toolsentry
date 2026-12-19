/**
 * Zod-validated environment configuration.
 *
 * Per the open-core guardrails, every CLI flag / env var is validated here
 * before use elsewhere in `src/`. Never log the parsed config wholesale if
 * secrets are ever added to this schema — log individual safe fields instead.
 */
import { isIP } from "node:net";
import { homedir } from "node:os";
import { isAbsolute, join, posix, win32 } from "node:path";
import { z } from "zod";

type Env = Record<string, string | undefined>;

/**
 * Per-user directory for scan history, so `toolsentry scan` never writes into
 * the project it scans: `$XDG_DATA_HOME/toolsentry`, else
 * `~/.local/share/toolsentry` (macOS, Linux) or `%LOCALAPPDATA%\toolsentry`
 * (Windows). `DATA_DIR` overrides it (the Docker image uses `/data`).
 */
export function defaultDataDir(env: Env = process.env, platform: NodeJS.Platform = process.platform): string {
  const path = platform === "win32" ? win32 : posix;
  const xdg = env.XDG_DATA_HOME;
  // The XDG spec says relative values are invalid and must be ignored.
  if (xdg && path.isAbsolute(xdg)) return path.join(xdg, "toolsentry");
  if (platform === "win32") {
    const local = env.LOCALAPPDATA;
    if (local && win32.isAbsolute(local)) return win32.join(local, "toolsentry");
    return win32.join(env.USERPROFILE || homedir(), "AppData", "Local", "toolsentry");
  }
  const home = env.HOME && isAbsolute(env.HOME) ? env.HOME : homedir();
  return join(home, ".local", "share", "toolsentry");
}

export const DEFAULT_PORT = 8080;
/** Loopback only by default: the API has no authentication (MCP-09's own advice). */
export const DEFAULT_HOST = "127.0.0.1";
export const LOG_LEVELS = ["debug", "info", "warn", "error"] as const;

/** A TCP port, digits only: no `NaN`, and no surprises from `Number()` ("" → 0, "0x1F90", "8e3"). */
export function parsePort(raw: string): number | undefined {
  const text = raw.trim();
  if (!/^\d{1,5}$/.test(text)) return undefined;
  const port = Number(text);
  return port >= 1 && port <= 65535 ? port : undefined;
}

/** An IPv4/IPv6 address (`[::1]` brackets allowed) or an RFC 1123 hostname. */
export function parseHost(raw: string): string | undefined {
  const text = raw.trim().replace(/^\[(.*)\]$/, "$1");
  if (isIP(text)) return text;
  const label = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;
  return text.length <= 253 && text.split(".").every((part) => label.test(part)) ? text : undefined;
}

export const PORT_RULE = "must be a whole number from 1 to 65535";
export const HOST_RULE = "must be an IP address or hostname, e.g. 127.0.0.1 (this machine only) or 0.0.0.0 (all interfaces)";

// Messages never quote the value (an env var could hold a secret by mistake).
const envSchema = z.object({
  PORT: z
    .string()
    .optional()
    .transform((raw, ctx) => {
      if (raw === undefined) return DEFAULT_PORT;
      const port = parsePort(raw);
      if (port === undefined) ctx.addIssue({ code: "custom", message: PORT_RULE });
      return port ?? DEFAULT_PORT;
    }),
  HOST: z
    .string()
    .optional()
    .transform((raw, ctx) => {
      if (raw === undefined) return DEFAULT_HOST;
      const host = parseHost(raw);
      if (host === undefined) ctx.addIssue({ code: "custom", message: HOST_RULE });
      return host ?? DEFAULT_HOST;
    }),
  /** Scan-history directory; defaults to `defaultDataDir()` (outside the user's repo). */
  DATA_DIR: z.string().min(1, "must not be empty (unset it to use the default)").optional(),
  LOG_LEVEL: z.preprocess(
    (value) => (typeof value === "string" ? value.trim().toLowerCase() : value),
    z.enum(LOG_LEVELS, { error: `must be one of: ${LOG_LEVELS.join(", ")}` }).default("info"),
  ),
  /**
   * `POST /v1/scan` with `{ "path" }` may only read inside this directory
   * (default: the server's working directory), so the API can't be used to
   * probe arbitrary files on the host.
   */
  SCAN_ROOT: z.string().min(1, "must not be empty (unset it to use the working directory)").optional(),
});

export type AppConfig = Omit<z.infer<typeof envSchema>, "DATA_DIR"> & { DATA_DIR: string };

/** An environment variable has an invalid value. The message is one line and never quotes the value. */
export class ConfigError extends Error {
  override readonly name = "ConfigError";
}

/**
 * Parses and validates the given environment source (defaults to
 * `process.env`). Throws a one-line `ConfigError` naming each invalid
 * variable (never its value, which could be a secret), so the CLI can
 * report it as a usage error instead of crashing.
 */
export function loadConfig(env: Env = process.env, platform: NodeJS.Platform = process.platform): AppConfig {
  const result = envSchema.safeParse(env);
  if (!result.success) {
    const issues = result.error.issues.map((issue) => `${issue.path.join(".") || "(root)"}: ${issue.message}`).join("; ");
    const names = [...new Set(result.error.issues.map((issue) => String(issue.path[0])))].join(", ");
    throw new ConfigError(`invalid environment configuration: ${issues}. Fix or unset ${names}.`);
  }
  return { ...result.data, DATA_DIR: result.data.DATA_DIR ?? defaultDataDir(env, platform) };
}

let cached: AppConfig | undefined;

/**
 * Process-wide config, loaded from `process.env` on first use (not at import
 * time, so an invalid value surfaces where the caller can handle it).
 */
export function getConfig(): AppConfig {
  return (cached ??= loadConfig());
}
