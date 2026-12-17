/**
 * Hono HTTP API (open-source).
 *
 *   GET  /health    liveness/readiness probe
 *   POST /v1/scan   scan an inline MCP config / tool JSON (object, or JSON/JSONC text),
 *                   or a path under SCAN_ROOT; 422 when a config can't be parsed
 *   GET  /v1/scans  recent scan history
 *
 * All request payloads are validated with Zod before reaching the engine.
 */
import { realpathSync } from "node:fs";
import { isAbsolute, relative, resolve } from "node:path";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { z } from "zod";
import { getConfig } from "../config.js";
import { blockingErrors } from "../core/discovery.js";
import { Engine, scanInputSchema } from "../core/engine.js";
import type { Database } from "../db/index.js";
import { VERSION } from "../version.js";

export interface CreateAppOptions {
  engine?: Engine;
  database?: Database;
  /** Directory that path-based scans are confined to (default: SCAN_ROOT or cwd). */
  scanRoot?: string;
}

const historyQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(500).default(20),
});

/** Resolves `requested` inside `root`, following symlinks; undefined if it escapes. */
function confine(root: string, requested: string): string | undefined {
  let real: string;
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
    real = realpathSync(resolve(realRoot, requested));
  } catch {
    return resolve(root, requested); // let the engine report "not found"
  }
  const rel = relative(realRoot, real);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel)) ? real : undefined;
}

export function createApp(options: CreateAppOptions = {}) {
  const engine = options.engine ?? new Engine(options.database);
  const scanRoot = resolve(options.scanRoot ?? getConfig().SCAN_ROOT ?? process.cwd());
  const app = new Hono();

  app.get("/health", (c) => {
    const health = engine.healthCheck();
    return c.json({ status: health.healthy ? "ok" : "error", version: VERSION });
  });

  app.post(
    "/v1/scan",
    bodyLimit({ maxSize: 2 * 1024 * 1024, onError: (c) => c.json({ error: "Request body too large (max 2 MiB)" }, 413) }),
    async (c) => {
      let body: unknown;
      try {
        body = await c.req.json();
      } catch {
        return c.json({ error: "Request body must be valid JSON" }, 400);
      }

      const parsed = scanInputSchema.safeParse(body);
      if (!parsed.success) {
        return c.json(
          {
            error:
              'Invalid request body: send { "config": <MCP config or tool JSON>, "name"?: string } or { "path": string, "recursive"?: boolean, "maxDepth"?: number, "exclude"?: string[] }',
            issues: z.treeifyError(parsed.error),
          },
          400,
        );
      }

      let input = parsed.data;
      if ("path" in input) {
        const confined = confine(scanRoot, input.path);
        if (!confined) return c.json({ error: "path is outside the allowed SCAN_ROOT" }, 403);
        input = { ...input, path: confined };
      }

      try {
        const result = await engine.scan(input);
        // Fail closed: a config that could not be read means the scan is
        // incomplete. The partial result is still returned for context.
        const unreadable = blockingErrors(result.inventory.errors);
        if (unreadable.length > 0) {
          return c.json({ error: "Could not read every config; the scan is incomplete", errors: unreadable, result }, 422);
        }
        return c.json(result, 200);
      } catch (err) {
        const message = (err as Error).message;
        if (message.startsWith("Path not found")) return c.json({ error: message }, 404);
        throw err;
      }
    },
  );

  app.get("/v1/scans", async (c) => {
    const parsed = historyQuerySchema.safeParse({ limit: c.req.query("limit") });
    if (!parsed.success) {
      return c.json({ error: "Invalid query", issues: z.treeifyError(parsed.error) }, 400);
    }
    return c.json({ scans: await engine.listScans(parsed.data.limit) });
  });

  return app;
}

export type App = ReturnType<typeof createApp>;
