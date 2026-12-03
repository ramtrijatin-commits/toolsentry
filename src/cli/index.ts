#!/usr/bin/env node
/**
 * Commander-based CLI for the chassis.
 *
 *   chassis start   - boots the Hono API server on PORT
 *   chassis doctor  - verifies config, SQLite write access, and the engine
 */
import "dotenv/config";
import { serve } from "@hono/node-server";
import { Command } from "commander";
import { config, loadConfig } from "../config.js";
import { Engine } from "../core/engine.js";
import { createDatabase } from "../db/index.js";
import { createApp } from "../api/server.js";

const program = new Command();

program
  .name("chassis")
  .description("oss-launch-chassis CLI")
  .version(process.env.npm_package_version ?? "0.0.0");

program
  .command("start")
  .description("start the HTTP API server")
  .action(() => {
    const database = createDatabase();
    const engine = new Engine(database);
    const app = createApp({ engine, database });

    const server = serve({ fetch: app.fetch, port: config.PORT }, (info) => {
      console.log(`chassis listening on http://localhost:${info.port} (db: ${database.path})`);
    });

    const shutdown = () => {
      console.log("shutting down...");
      server.close(() => {
        database.close();
        process.exit(0);
      });
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });

program
  .command("doctor")
  .description("verify config, SQLite write access, and the core engine")
  .action(async () => {
    const checks: Array<{ name: string; ok: boolean; detail?: string }> = [];

    // 1. Config
    try {
      loadConfig();
      checks.push({ name: "config", ok: true });
    } catch (err) {
      checks.push({ name: "config", ok: false, detail: (err as Error).message });
    }

    // 2. SQLite write access
    let database: ReturnType<typeof createDatabase> | undefined;
    try {
      database = createDatabase();
      database.db.run("SELECT 1");
      checks.push({ name: "sqlite", ok: true, detail: database.path });
    } catch (err) {
      checks.push({ name: "sqlite", ok: false, detail: (err as Error).message });
    }

    // 3. Core engine
    try {
      const engine = new Engine(database);
      const health = engine.healthCheck();
      checks.push({ name: "engine", ok: health.healthy });
    } catch (err) {
      checks.push({ name: "engine", ok: false, detail: (err as Error).message });
    } finally {
      database?.close();
    }

    const allOk = checks.every((check) => check.ok);
    for (const check of checks) {
      const icon = check.ok ? "✔" : "✘";
      const detail = check.detail ? ` (${check.detail})` : "";
      console.log(`${icon} ${check.name}${detail}`);
    }

    if (!allOk) {
      process.exitCode = 1;
    }
  });

program.parseAsync(process.argv).catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
