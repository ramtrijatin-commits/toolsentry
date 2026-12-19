/**
 * TS-46: `toolsentry start` reports startup problems in one line (exit 2, no
 * Node stack trace, no secret values), and `start --help` documents every
 * setting with its default.
 */
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_HOST, DEFAULT_PORT, loadConfig, parseHost, parsePort } from "../src/config.js";
import { listenErrorMessage, listensLocallyOnly, resolveListenAddress } from "../src/cli/start.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const repoFile = (name: string) => readFileSync(fileURLToPath(new URL(`../${name}`, import.meta.url)), "utf8");
const ENV_VARS = ["DATA_DIR", "XDG_DATA_HOME", "PORT", "HOST", "LOG_LEVEL", "SCAN_ROOT"];
/** Node's crash output for an unhandled listen error, or any stack frame. */
const CRASH = /node:events|Unhandled 'error' event|^\s+at .+[:(]/m;

let dir: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "toolsentry-start-"));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function env(extra: Record<string, string> = {}) {
  const base: Record<string, string | undefined> = { ...process.env, NO_COLOR: "1", HOME: dir, DATA_DIR: join(dir, "data") };
  for (const name of ENV_VARS.filter((n) => n !== "DATA_DIR")) delete base[name];
  return { ...base, ...extra };
}

function run(args: string[], extra: Record<string, string> = {}) {
  return spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], { cwd: dir, env: env(extra), encoding: "utf8", timeout: 20_000 });
}

/** Holds a TCP port open on 127.0.0.1 and returns it. */
function holdPort(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (typeof address === "object" && address) resolve({ server, port: address.port });
      else reject(new Error("no port"));
    });
  });
}

describe("start: port already in use", () => {
  it("must trigger: PORT on a busy port → one line, exit 2, no Node crash", async () => {
    const { server, port } = await holdPort();
    try {
      const res = run(["start"], { PORT: String(port) });
      expect(res.status, res.stderr).toBe(2);
      expect(res.stderr.trimEnd()).toBe(
        `toolsentry: error: port ${port} on 127.0.0.1 is already in use. Stop the program using it, or choose another port: --port ${port + 1} or PORT=${port + 1}.`,
      );
      expect(res.stderr).not.toMatch(CRASH);
      expect(res.stdout).toBe("");
    } finally {
      server.close();
    }
  });

  it("must trigger: --port on a busy port → same message", async () => {
    const { server, port } = await holdPort();
    try {
      const res = run(["start", "--port", String(port)]);
      expect(res.status).toBe(2);
      expect(res.stderr.trimEnd()).toMatch(new RegExp(`^toolsentry: error: port ${port} on 127\\.0\\.0\\.1 is already in use\\. [^\\n]+$`));
      expect(res.stderr).not.toMatch(CRASH);
    } finally {
      server.close();
    }
  });

  it("must not trigger: a free port starts, --port beats PORT, and the API answers", async () => {
    const { server, port } = await holdPort();
    await new Promise<void>((resolve) => server.close(() => resolve())); // now free
    const child = spawn(process.execPath, ["--import", tsxLoader, cliPath, "start", "--port", String(port)], {
      cwd: dir,
      env: env({ PORT: "1" }), // would need privileges; the flag must win
    });
    let stdout = "";
    let stderr = "";
    try {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`no start: ${stdout}${stderr}`)), 20_000);
        child.stdout.on("data", (chunk: Buffer) => {
          stdout += chunk.toString();
          if (stdout.includes("listening")) {
            clearTimeout(timer);
            resolve();
          }
        });
        child.stderr.on("data", (chunk: Buffer) => (stderr += chunk.toString()));
        child.on("exit", (code) => {
          clearTimeout(timer);
          reject(new Error(`exited ${code}: ${stdout}${stderr}`));
        });
      });
      expect(stdout).toContain(`toolsentry API listening on http://127.0.0.1:${port}`);
      const health = await fetch(`http://127.0.0.1:${port}/health`);
      expect(health.status).toBe(200);
      expect(stderr).toBe(""); // no exposure warning on loopback
    } finally {
      child.kill("SIGTERM");
    }
  }, 30_000);
});

describe("start: invalid settings", () => {
  it.each([
    ["--port not a number", ["start", "--port", "abc"], 'toolsentry: error: --port must be a whole number from 1 to 65535 (got "abc")'],
    ["--port hex", ["start", "--port", "0x1F90"], 'toolsentry: error: --port must be a whole number from 1 to 65535 (got "0x1F90")'],
    ["--port zero", ["start", "--port", "0"], 'toolsentry: error: --port must be a whole number from 1 to 65535 (got "0")'],
    ["--port too large", ["start", "--port", "65536"], 'toolsentry: error: --port must be a whole number from 1 to 65535 (got "65536")'],
    [
      "--host not an address",
      ["start", "--host", "bad host!"],
      'toolsentry: error: --host must be an IP address or hostname, e.g. 127.0.0.1 (this machine only) or 0.0.0.0 (all interfaces) (got "bad host!")',
    ],
  ])("must trigger: %s → one line, exit 2", (_name, args, message) => {
    const res = run(args);
    expect(res.status, res.stderr).toBe(2);
    expect(res.stderr.trimEnd()).toBe(message);
    expect(res.stderr).not.toMatch(CRASH);
  });

  it.each([
    ["PORT", "s3cr3t-token-1", "PORT: must be a whole number from 1 to 65535. Fix or unset PORT."],
    ["PORT", "70000", "PORT: must be a whole number from 1 to 65535. Fix or unset PORT."],
    [
      "HOST",
      "s3cr3t token",
      "HOST: must be an IP address or hostname, e.g. 127.0.0.1 (this machine only) or 0.0.0.0 (all interfaces). Fix or unset HOST.",
    ],
    ["LOG_LEVEL", "s3cr3t", "LOG_LEVEL: must be one of: debug, info, warn, error. Fix or unset LOG_LEVEL."],
    ["DATA_DIR", "", "DATA_DIR: must not be empty (unset it to use the default). Fix or unset DATA_DIR."],
  ])("must trigger: %s=%j → one line, exit 2, value not echoed", (name, value, message) => {
    const res = run(["start"], { [name]: value });
    expect(res.status, res.stderr).toBe(2);
    expect(res.stderr.trimEnd()).toBe(`toolsentry: error: invalid environment configuration: ${message}`);
    if (value) expect(res.stderr).not.toContain(value);
    expect(res.stderr).not.toMatch(CRASH);
    expect(res.stderr).not.toMatch(/Invalid (input|option)|NaN|received/);
  });

  it("must not trigger: valid values, in any case and with spaces", () => {
    expect(loadConfig({ PORT: " 8081 ", HOST: "0.0.0.0", LOG_LEVEL: "WARN", HOME: "/h" }, "linux")).toMatchObject({
      PORT: 8081,
      HOST: "0.0.0.0",
      LOG_LEVEL: "warn",
    });
    expect(loadConfig({ HOME: "/h" }, "linux")).toMatchObject({ PORT: DEFAULT_PORT, HOST: DEFAULT_HOST, LOG_LEVEL: "info" });
    for (const host of ["127.0.0.1", "::1", "[::1]", "0.0.0.0", "localhost", "api.example.internal"]) {
      expect(parseHost(host), host).toBeDefined();
    }
    for (const host of ["", "a b", "-x.com", "x".repeat(300), "a..b", "http://x"]) expect(parseHost(host), host).toBeUndefined();
    expect([parsePort("1"), parsePort("65535"), parsePort(" 80 ")]).toEqual([1, 65535, 80]);
    for (const port of ["", "0", "65536", "1e3", "-1", "8080.5", "0x10"]) expect(parsePort(port), port).toBeUndefined();
  });

  it("--port and --host beat PORT and HOST", () => {
    expect(resolveListenAddress({ port: "9090", host: "::1" }, { PORT: 8080, HOST: "127.0.0.1" })).toEqual({ host: "::1", port: 9090 });
    expect(resolveListenAddress({}, { PORT: 8081, HOST: "0.0.0.0" })).toEqual({ host: "0.0.0.0", port: 8081 });
  });
});

describe("listen error messages", () => {
  const err = (code: string) => Object.assign(new Error(`listen ${code}`), { code });

  it.each([
    ["EADDRINUSE", 8080, "port 8080 on 127.0.0.1 is already in use. Stop the program using it, or choose another port: --port 8081 or PORT=8081."],
    [
      "EACCES",
      80,
      "not allowed to listen on port 80 on 127.0.0.1 (ports below 1024 usually need extra privileges). Choose another port: --port 8080 or PORT=8080.",
    ],
    [
      "EADDRNOTAVAIL",
      8080,
      "can't listen on 127.0.0.1: that address doesn't belong to this machine. Use --host 127.0.0.1 (this machine only) or --host 0.0.0.0 (all interfaces).",
    ],
    ["ENOTFOUND", 8080, 'can\'t resolve the host name "127.0.0.1". Use an IP address, e.g. --host 127.0.0.1.'],
    ["ESOMETHING", 8080, "could not start the server on http://127.0.0.1:8080 (ESOMETHING)."],
  ])("%s → one line with a next step", (code, port, message) => {
    const text = listenErrorMessage(err(code), "127.0.0.1", port);
    expect(text).toBe(message);
    expect(text).not.toContain("\n");
  });

  it("the suggested port stays in range", () => {
    expect(listenErrorMessage(err("EADDRINUSE"), "::1", 65535)).toContain("--port 65534");
  });

  it("only loopback addresses count as local-only (0.0.0.0 and :: listen everywhere)", () => {
    for (const host of ["127.0.0.1", "127.1.2.3", "::1", "localhost"]) expect(listensLocallyOnly(host), host).toBe(true);
    for (const host of ["0.0.0.0", "::", "192.168.1.5", "example.com"]) expect(listensLocallyOnly(host), host).toBe(false);
  });
});

describe("start --help", () => {
  it("documents every setting with its default", () => {
    const res = run(["start", "--help"]);
    expect(res.status).toBe(0);
    const help = res.stdout;
    for (const expected of [
      "--port <n>",
      "--host <address>",
      "PORT       port to listen on, 1-65535 (default: 8080)",
      "HOST       address to listen on (default: 127.0.0.1, this machine",
      "DATA_DIR   where scan history (app.db) is kept",
      "~/.local/share/toolsentry",
      'SCAN_ROOT  the only directory POST /v1/scan {"path"} may read',
      "(default: the directory you start in)",
      "LOG_LEVEL  debug | info | warn | error (default: info)",
      "a .env file in the directory",
      "toolsentry start --port 9090",
    ]) {
      expect(help, expected).toContain(expected);
    }
  });
});

describe("Docker keeps the API reachable", () => {
  it("the image and compose file listen on all interfaces inside the container", () => {
    expect(repoFile("Dockerfile")).toMatch(/^ENV HOST=0\.0\.0\.0$/m);
    expect(repoFile("docker-compose.yml")).toMatch(/HOST: "0\.0\.0\.0"/);
  });
});
