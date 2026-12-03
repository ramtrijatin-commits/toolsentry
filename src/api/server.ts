/**
 * Hono HTTP API (open-source).
 *
 * Exposes:
 *   GET  /health     - liveness/readiness probe
 *   POST /v1/execute - the one domain operation the engine exposes today
 *
 * All request payloads are validated with Zod before reaching the engine;
 * reject invalid input with 400 rather than letting it propagate.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Hono } from "hono";
import { z } from "zod";
import { Engine, executeInputSchema } from "../core/engine.js";
import type { Database } from "../db/index.js";

function readPackageVersion(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    // Works both from `src/api/server.ts` (dev, via tsx) and from the
    // compiled `dist/api/server.js`, since `dist/` mirrors `src/`.
    const pkgPath = join(here, "..", "..", "package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

const VERSION = readPackageVersion();

export interface CreateAppOptions {
  engine?: Engine;
  database?: Database;
}

export function createApp(options: CreateAppOptions = {}) {
  const engine = options.engine ?? new Engine(options.database);
  const app = new Hono();

  app.get("/health", (c) => {
    const health = engine.healthCheck();
    return c.json({ status: health.healthy ? "ok" : "error", version: VERSION });
  });

  app.post("/v1/execute", async (c) => {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: "Request body must be valid JSON" }, 400);
    }

    const parsed = executeInputSchema.safeParse(body);
    if (!parsed.success) {
      return c.json(
        { error: "Invalid request body", issues: z.treeifyError(parsed.error) },
        400,
      );
    }

    const result = await engine.execute(parsed.data);
    return c.json(result, 200);
  });

  return app;
}

export type App = ReturnType<typeof createApp>;
