import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/api/server.js";
import { createDatabase, type Database } from "../src/db/index.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));

describe("GET /health", () => {
  let tmpDir: string;
  let database: Database;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), "toolsentry-smoke-"));
    database = createDatabase(tmpDir);
  });

  afterEach(() => {
    database.close();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("returns 200 with ok status and a version", async () => {
    const app = createApp({ database });
    const res = await app.request("/health");

    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; version: string };
    expect(body).toMatchObject({ status: "ok" });
    expect(typeof body.version).toBe("string");
  });
});

describe("toolsentry doctor", () => {
  it("passes all checks against a scratch DATA_DIR", () => {
    const tmpDir = mkdtempSync(join(tmpdir(), "toolsentry-doctor-"));
    try {
      const output = execFileSync(
        process.execPath,
        ["--import", "tsx", cliPath, "doctor"],
        {
          env: { ...process.env, DATA_DIR: tmpDir },
          encoding: "utf8",
        },
      );
      expect(output).toMatch(/✔ config/);
      expect(output).toMatch(/✔ sqlite/);
      expect(output).toMatch(/✔ engine/);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
