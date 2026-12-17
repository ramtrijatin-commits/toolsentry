/**
 * Zod-validated environment configuration.
 *
 * Per the open-core guardrails, every CLI flag / env var is validated here
 * before use elsewhere in `src/`. Never log the parsed config wholesale if
 * secrets are ever added to this schema — log individual safe fields instead.
 */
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

const envSchema = z.object({
  PORT: z.coerce.number().int().positive().max(65535).default(8080),
  /** Scan-history directory; defaults to `defaultDataDir()` (outside the user's repo). */
  DATA_DIR: z.string().min(1).optional(),
  LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
  /**
   * `POST /v1/scan` with `{ "path" }` may only read inside this directory
   * (default: the server's working directory), so the API can't be used to
   * probe arbitrary files on the host.
   */
  SCAN_ROOT: z.string().min(1).optional(),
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
    throw new ConfigError(`invalid environment configuration: ${issues}`);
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
