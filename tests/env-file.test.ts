/**
 * Issue #18: a `.env` in the working directory is read only by `start`.
 * `scan`, `history` and `doctor` ignore it, so a scanned project cannot
 * configure the scanner. Invalid environment values are a one-line usage
 * error (exit 2), never a stack trace or a misleading exit 1.
 * No test here touches the real home directory: HOME points into a temp dir.
 */
import { spawn, spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ConfigError, loadConfig } from "../src/config.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const VULNERABLE = fileURLToPath(new URL("./fixtures/vulnerable/mcp.json", import.meta.url)); // critical findings
const ENV_VARS = ["DATA_DIR", "XDG_DATA_HOME", "PORT", "LOG_LEVEL", "SCAN_ROOT", "DOTENV_CONFIG_PATH"];

/** Every path under `dir`, relative and sorted. */
function tree(dir: string): string[] {
  return (readdirSync(dir, { recursive: true }) as string[]).map(String).sort();
}

/** A stack trace has "    at fn (file:line:col)" frames. */
const STACK_FRAME = /^\s+at .+[:(]/m;

describe("loadConfig errors", () => {
  it("throws a one-line ConfigError naming the variable but not its value", () => {
    let error: unknown;
    try {
      loadConfig({ PORT: "s3cr3t-value", LOG_LEVEL: "loud" }, "linux");
    } catch (err) {
      error = err;
    }
    expect(error).toBeInstanceOf(ConfigError);
    const message = (error as Error).message;
    expect(message).not.toContain("\n");
    expect(message).toMatch(/^invalid environment configuration: /);
    expect(message).toContain("PORT");
    expect(message).toContain("LOG_LEVEL");
    expect(message).not.toContain("s3cr3t-value");
    expect(message).not.toContain("loud");
  });
});

describe("CLI and .env", () => {
  let root: string;
  let home: string;
  let project: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "toolsentry-envfile-"));
    home = join(root, "home");
    project = join(root, "project");
    mkdirSync(home);
    mkdirSync(project);
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const baseEnv = (env: Record<string, string>) => {
    const base: Record<string, string | undefined> = { ...process.env, NO_COLOR: "1", HOME: home };
    for (const name of ENV_VARS) delete base[name];
    return { ...base, ...env };
  };
  const cli = (args: string[], env: Record<string, string> = {}) =>
    spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], { cwd: project, env: baseEnv(env), encoding: "utf8" });
  const defaultDb = () => join(home, ".local", "share", "toolsentry", "app.db");
  const writeEnv = (text: string) => writeFileSync(join(project, ".env"), text);

  it("scan ignores DATA_DIR=./data in the project's .env and does not create ./data", () => {
    cpSync(VULNERABLE, join(project, "mcp.json"));
    writeEnv("DATA_DIR=./data\n");
    const res = cli(["scan", "."]);
    expect(res.status).toBe(0);
    expect(tree(project)).toEqual([".env", "mcp.json"]);
    expect(res.stdout).toContain(`Scan history is kept in ${defaultDb()}`);
    // history reads the same per-user database, not ./data
    expect(cli(["history", "--json"]).status).toBe(0);
    expect(JSON.parse(cli(["history", "--json"]).stdout)).toHaveLength(1);
    expect(tree(project)).toEqual([".env", "mcp.json"]);
  });

  it("scan with PORT=abc in .env does not crash: the exit code reflects findings only", () => {
    cpSync(VULNERABLE, join(project, "mcp.json"));
    writeEnv("PORT=abc\nLOG_LEVEL=loud\n");
    const plain = cli(["scan", "."]);
    expect(plain.status).toBe(0);
    expect(plain.stderr).not.toMatch(/invalid environment|Error/);
    const failing = cli(["scan", ".", "--fail-on", "high"]);
    expect(failing.status).toBe(1);
    expect(failing.stderr).toContain('findings at or above "high"');
    expect(failing.stderr).not.toMatch(STACK_FRAME);
  });

  it("an explicit DATA_DIR in the shell wins over .env", () => {
    cpSync(VULNERABLE, join(project, "mcp.json"));
    writeEnv("DATA_DIR=./data\n");
    const explicit = join(root, "explicit");
    expect(cli(["scan", "."], { DATA_DIR: explicit }).status).toBe(0);
    expect(tree(explicit)).toContain("app.db");
    expect(tree(project)).toEqual([".env", "mcp.json"]);
  });

  it("doctor ignores .env", () => {
    writeEnv("DATA_DIR=./data\nPORT=abc\n");
    const res = cli(["doctor"]);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain("✔ config");
    expect(res.stdout).toContain(`✔ sqlite (scan history: ${defaultDb()})`);
    expect(tree(project)).toEqual([".env"]);
  });

  it.each([
    ["scan", ["scan", "."]],
    ["history", ["history"]],
    ["start", ["start"]],
  ])("%s with an invalid PORT in the shell exits 2 with one readable line", (_name, args) => {
    const res = cli(args, { PORT: "abc" });
    expect(res.status).toBe(2);
    expect(res.stderr.trim()).toMatch(/^toolsentry: error: invalid environment configuration: PORT: [^\n]+$/);
    expect(res.stderr).not.toMatch(STACK_FRAME);
    expect(res.stdout).toBe("");
    expect(tree(project)).toEqual([]);
  });

  it("doctor reports an invalid PORT in the shell as a failed check, exit 2, no stack trace", () => {
    const res = cli(["doctor"], { PORT: "abc" });
    expect(res.status).toBe(2);
    expect(res.stdout).toMatch(/^✘ config \(invalid environment configuration: PORT: [^\n]+\)$/m);
    expect(res.stderr).not.toMatch(STACK_FRAME);
  });

  it("start reads .env from the working directory, and reports an invalid value in it as exit 2", () => {
    writeEnv("PORT=abc\n");
    const res = cli(["start"]);
    expect(res.status).toBe(2);
    expect(res.stderr.trim()).toMatch(/^toolsentry: error: invalid environment configuration: PORT: [^\n]+$/);
    expect(res.stderr).not.toMatch(STACK_FRAME);
  });

  it("start uses PORT and DATA_DIR from .env", async () => {
    const port = await freePort();
    const dataDir = join(root, "server-data");
    writeEnv(`PORT=${port}\nDATA_DIR=${dataDir}\n`);
    const child = spawn(process.execPath, ["--import", tsxLoader, cliPath, "start"], { cwd: project, env: baseEnv({}) });
    try {
      const line = await new Promise<string>((resolve, reject) => {
        let out = "";
        const timer = setTimeout(() => reject(new Error(`server did not start: ${out}`)), 20_000);
        child.stdout.on("data", (chunk: Buffer) => {
          out += chunk.toString();
          if (out.includes("listening")) {
            clearTimeout(timer);
            resolve(out);
          }
        });
        child.on("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`server exited ${code}: ${out}`));
        });
      });
      expect(line).toContain(`http://127.0.0.1:${port}`);
      expect(line).toContain(join(dataDir, "app.db"));
    } finally {
      child.kill("SIGTERM");
    }
  }, 30_000);
});

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close(() => (typeof address === "object" && address ? resolve(address.port) : reject(new Error("no port"))));
    });
  });
}
