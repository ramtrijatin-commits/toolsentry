/**
 * Zod-validated environment configuration.
 *
 * Per the open-core guardrails, every CLI flag / env var is validated here
 * before use elsewhere in `src/`. Never log the parsed config wholesale if
 * secrets are ever added to this schema — log individual safe fields instead.
 */
import { z } from "zod";

const envSchema = z.object({
  PORT: z.coerce.number().int().positive().max(65535).default(8080),
  DATA_DIR: z.string().min(1).default("./data"),
  LOG_LEVEL: z.enum(["debug", "info", "warn", "error"]).default("info"),
  /**
   * `POST /v1/scan` with `{ "path" }` may only read inside this directory
   * (default: the server's working directory), so the API can't be used to
   * probe arbitrary files on the host.
   */
  SCAN_ROOT: z.string().min(1).optional(),
});

export type AppConfig = z.infer<typeof envSchema>;

/**
 * Parses and validates the given environment source (defaults to
 * `process.env`). Throws a descriptive error if validation fails, so
 * invalid config is caught immediately at boot rather than surfacing as a
 * confusing runtime failure later.
 */
export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const result = envSchema.safeParse(env);
  if (!result.success) {
    const issues = result.error.issues
      .map((issue) => `  - ${issue.path.join(".") || "(root)"}: ${issue.message}`)
      .join("\n");
    throw new Error(`Invalid environment configuration:\n${issues}`);
  }
  return result.data;
}

/** Process-wide config, loaded once from `process.env`. */
export const config: AppConfig = loadConfig();
