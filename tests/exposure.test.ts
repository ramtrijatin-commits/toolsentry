import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { discover, discoverFromJson } from "../src/core/discovery.js";
import { Engine, type ScanResult } from "../src/core/engine.js";
import { networkExposures } from "../src/core/exposure.js";
import { getRule, runRules } from "../src/core/rules.js";
import { toSarif } from "../src/core/scorer.js";

const FIXTURES = join(import.meta.dirname, "fixtures", "exposure");
const EXPOSED = join(FIXTURES, "exposed.json");
const LOOPBACK = join(FIXTURES, "loopback.json");

const config = (entry: Record<string, unknown>) => ({ mcpServers: { s: entry } });
const exposures = (entry: Record<string, unknown>) => networkExposures(discoverFromJson(config(entry)).servers[0]!);
const args = (...a: string[]) => exposures({ command: "node", args: ["server.js", ...a] });
const env = (name: string, value: string) => exposures({ command: "node", args: ["server.js"], env: { [name]: value } });
const docker = (...a: string[]) => exposures({ command: "docker", args: ["run", ...a] });
const IMAGE = "ghcr.io/example/mcp:1.2.3";

describe("MCP-09 fixtures", () => {
  it("fires once, High, on every exposed server, naming the setting and address", () => {
    const hits = runRules(discover(EXPOSED)).filter((f) => f.ruleId === "MCP-09");
    expect(Object.fromEntries(hits.map((f) => [f.serverName, f.detail]))).toEqual({
      "url-v4": "Likely reachable from other machines: server URL uses the all-interfaces address `0.0.0.0`.",
      "url-v6": "Likely reachable from other machines: server URL uses the all-interfaces address `::`.",
      "host-flag": "Likely reachable from other machines: argument `--host` binds to `0.0.0.0`.",
      "bind-flag": "Likely reachable from other machines: argument `--bind` binds to `0.0.0.0`.",
      "host-env": "Likely reachable from other machines: env `HOST` binds to `0.0.0.0`.",
      "docker-port": "Likely reachable from other machines: container publishes `-p 8080:8080` on all interfaces.",
    });
    expect(hits).toHaveLength(6);
    expect(hits.every((f) => f.severity === "high" && f.line !== undefined)).toBe(true);
  });

  it("does not fire on the loopback versions of the same servers", async () => {
    const result = await new Engine().scan(LOOPBACK);
    expect(result.findings).toEqual([]);
    expect(result.score).toBe(100);
  });
});

describe("MCP-09 flags and environment", () => {
  it.each([
    ["--host", "0.0.0.0"], ["--host", "::"], ["--host", "[::]"], ["--host", "*"], ["--host", '"0.0.0.0"'],
    ["--host", "0:0:0:0:0:0:0:0"], ["--host", "::ffff:0.0.0.0"], ["--HOST", "0.0.0.0"],
    ["--http-host", "0.0.0.0"], ["--serverHost", "0.0.0.0"], ["-host", "0.0.0.0"], ["--hostname", "0.0.0.0"],
    ["--bind-address", "0.0.0.0"], ["--listen", "0.0.0.0:8080"], ["--listen", ":8080"], ["--addr", ":8080"],
    ["--bind", "127.0.0.1:80,0.0.0.0:80"], ["--urls", "http://+:5000"], ["--urls", "http://127.0.0.1:1;http://*:5000"],
    ["-b", "0.0.0.0:8000"], ["-H", "0.0.0.0"],
    ["--host", "${HOST:-0.0.0.0}"], ["--bind", "0.0.0.0:${PORT}"],
  ])("fires on `%s %s`, spaced or with `=`", (flag, value) => {
    expect(args(flag, value)).toHaveLength(1);
    if (flag.startsWith("--")) expect(args(`${flag}=${value}`)).toHaveLength(1);
  });

  it.each([
    ["--host", "127.0.0.1"], ["--host", "localhost"], ["--host", "::1"], ["--host", "[::1]"], ["--host", "10.0.0.0"],
    ["--host", "${HOST}"], ["--host", "${HOST:-127.0.0.1}"], ["--host", "0.0.0.0.example.com"],
    ["--port", "8080"], ["--bind", "127.0.0.1:8000"], ["--allowed-hosts", "0.0.0.0"], ["--allow-host", "*"],
    ["--trusted-host", "*"], ["--allow-ip", "0.0.0.0/0"], ["--ip", "0.0.0.0/0"], ["--db-host", "0.0.0.0"],
    ["--glob", "*"], ["--version", "0.0.0.0"], ["--host", "--verbose"],
  ])("does not fire on `%s %s`", (flag, value) => {
    expect(args(flag, value)).toEqual([]);
    expect(args(`${flag}=${value}`)).toEqual([]);
  });

  it.each([["HOST", "0.0.0.0"], ["MCP_HOST", "::"], ["FASTMCP_HOST", "0.0.0.0"], ["BIND_ADDR", ":8080"], ["host", "0.0.0.0"], ["ASPNETCORE_URLS", "http://*:80"]])(
    "fires on env %s=%s",
    (name, value) => expect(env(name, value)).toHaveLength(1),
  );

  it.each([
    ["HOST", "127.0.0.1"], ["HOST", "${env:HOST}"], ["HOST", ""], ["REDIS_HOST", "0.0.0.0"], ["DOCKER_HOST", "tcp://0.0.0.0:2375"],
    ["ALLOWED_HOSTS", "*"], ["CORS_ALLOW_HOST", "*"], ["API_URL", "http://0.0.0.0:9000"], ["VERSION", "0.0.0.0"],
  ])("does not fire on env %s=%s", (name, value) => expect(env(name, value)).toEqual([]));

  it("covers shell wrappers, inline assignments, positional addresses and proxy URLs", () => {
    expect(exposures({ command: "bash", args: ["-c", "cd app && HOST=0.0.0.0 node s.js"] })).toHaveLength(1);
    expect(exposures({ command: "sh", args: ["-lc", "uvicorn app:app --host '0.0.0.0'"] })).toHaveLength(1);
    expect(exposures({ command: "env", args: ["HOST=0.0.0.0", "node", "s.js"] })).toHaveLength(1);
    expect(exposures({ command: "python", args: ["manage.py", "runserver", "0.0.0.0:8000"] })).toHaveLength(1);
    expect(exposures({ command: "npx", args: ["mcp-remote@0.1.29", "http://0.0.0.0:3000/mcp"] })).toHaveLength(1);
    expect(exposures({ command: "npx", args: ["server-postgres@1.0.0", "postgres://0.0.0.0:5432/db"] })).toEqual([]);
    expect(exposures({ command: "node", args: ["s.js", "0.0.0.0"] })).toEqual([]);
  });

  it("reads the host of a URL, not its path, query or credentials", () => {
    expect(exposures({ url: "http://0.0.0.0:${PORT}/mcp" })).toHaveLength(1);
    expect(exposures({ url: "http://u:p@0.0.0.0/mcp" })).toHaveLength(1);
    expect(exposures({ url: "https://mcp.example.com/0.0.0.0?h=0.0.0.0:80,0.0.0.0" })).toEqual([]);
    expect(exposures({ url: "http://0.0.0.0@127.0.0.1/mcp" })).toEqual([]);
  });

  it("reports one finding per server, with a bounded list", () => {
    const many = Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`S${i}_HOST`, "0.0.0.0"]));
    const hits = runRules(discoverFromJson(config({ command: "node", args: ["s.js"], env: many })));
    expect(hits).toHaveLength(1);
    expect(hits[0]?.detail).toMatch(/; and 45 more\.$/);
  });
});

describe("MCP-09 containers", () => {
  it.each([
    [["-p", "8080:8080"]], [["-p", "8080"]], [["-p8080:8080"]], [["-p=8080:8080"]], [["--publish=8080:8080"]],
    [["--publish", "8080:8080/tcp"]], [["-p", "0.0.0.0:8080:8080"]], [["-p", "[::]:8080:8080"]], [["-p", ":::8080:8080"]],
    [["-p", "192.168.1.5:8080:8080"]], [["-dp", "8080:8080"]], [["-itp", "8080:8080"]], [["-P"]], [["--publish-all"]],
    [["-p", "${PORT}:8080"]], [["-p", "${BIND:-0.0.0.0}:8080:8080"]],
    [["--restart", "always", "--gpus=all", "-p", "8080:8080"]], [["--rm", "--init", "-p", "8000-8010:8000-8010"]],
  ])("fires on docker run %j", (flags) => {
    expect(docker(...flags, IMAGE)).toHaveLength(1);
  });

  it.each([
    [["-p", "127.0.0.1:8080:8080"]], [["-p", "127.0.0.1::8080"]], [["-p", "[::1]:8080:8080"]], [["-p", "::1:8080:8080"]],
    [["--publish=127.0.0.1:8080:8080/tcp"]], [["-p", "${BIND_IP}:8080:8080"]], [["-p", "${PUBLISH}"]], [["--publish-all=false"]],
    [["-i", "--rm"]], [["-e", "HOST=0.0.0.0"]], [["-e", "-p", "-i"]],
  ])("does not fire on docker run %j", (flags) => {
    expect(docker(...flags, IMAGE)).toEqual([]);
  });

  it("ignores what the server binds to inside its container, unless it uses host networking", () => {
    expect(docker("-i", IMAGE, "--host", "0.0.0.0", "-p", "8080:8080")).toEqual([]);
    expect(exposures({ command: "docker", args: ["run", IMAGE], env: { HOST: "0.0.0.0" } })).toEqual([]);
    expect(exposures({ command: "docker", args: ["exec", "-i", "c", "server", "--host", "0.0.0.0"] })).toEqual([]);
    expect(docker("--network", "host", IMAGE, "--host", "0.0.0.0")).toHaveLength(1);
    expect(docker("--net=host", "-e", "HOST=0.0.0.0", "-p", "8080:8080", IMAGE)).toEqual(["env `HOST` binds to `0.0.0.0`"]);
  });

  it("recognises docker behind wrappers and other container CLIs, but not a mere `docker` argument", () => {
    const run = ["run", "-p", "8080:8080", IMAGE];
    expect(exposures({ command: "podman", args: run })).toHaveLength(1);
    expect(exposures({ command: "/usr/local/bin/docker", args: ["container", ...run] })).toHaveLength(1);
    expect(exposures({ command: "C:\\Docker\\docker.exe", args: run })).toHaveLength(1);
    expect(exposures({ command: "sudo", args: ["docker", ...run] })).toHaveLength(1);
    expect(exposures({ command: "cmd", args: ["/c", "docker", ...run] })).toHaveLength(1);
    expect(exposures({ command: "sh", args: ["-c", `docker ${run.join(" ")}`] })).toHaveLength(1);
    expect(args("docker", "--host", "0.0.0.0")).toHaveLength(1);
  });
});

describe("spellings of the all-interfaces address", () => {
  it.each(["0.0.0.0", "0.0", "0x0.0.0.0", "00.0.0.0", "[::]", "[0::0]", "[0:0:0:0:0:0:0:0]", "[::ffff:0.0.0.0]"])("%s:80 is one", (host) => {
    expect(args("serve", `${host}:80`)).toHaveLength(1);
    expect(args("--host", host)).toHaveLength(1);
  });

  it.each(["0.0.0.1", "10.0.0.0", "0.0.0.0.1", "0.0.0.0.example.com", "[::1]", "[::ffff:7f00:1]", "[fe80::]"])("%s:80 is not", (host) => {
    expect(args("serve", `${host}:80`)).toEqual([]);
    expect(args("--host", host)).toEqual([]);
  });
});

describe("MCP-09 output safety and cost", () => {
  it("never echoes a value that isn't an address or port mapping", () => {
    const secret = ["hunter2", "hunter2", "abc"].join("-");
    const detail = [
      ...docker("-p", secret, IMAGE),
      ...args("--host", `0.0.0.0,${secret}`),
      ...exposures({ url: `http://user:${secret}@0.0.0.0/mcp?key=${secret}` }),
    ];
    expect(detail).toHaveLength(3);
    expect(detail.join()).not.toContain("hunter2");
  });

  // ReDoS guard: 100 KB adversarial input in < 50 ms, for every place a value can appear.
  it.each([
    ["${", "${"], ["${A:-", "${A:-"], ["{{", "{{"], ["$A", "$A"], ["%A", "%A"], ["quotes", '"'], ["colons", ":"], ["dots", "0."],
    ["brackets", "["], ["commas", "0.0.0.1,"], ["spaces", " a"], ["short words", " 0"], ["short addresses", " 0.0.0.1"], ["at", "a@"], ["scheme", "a+"], ["dashes", "-a"],
  ])("handles 100 KB of %s in under 50 ms", (_label, unit) => {
    const evil = unit.repeat(Math.ceil(100_000 / unit.length));
    const inputs = [
      { command: "node", args: ["--host", evil, `--bind=${evil}`, `${evil}=1`, evil, "-c", evil], env: { HOST: evil } },
      { command: "docker", args: ["run", "-p", evil, `-${evil}`, evil] },
      { url: `http://${evil}` },
    ].map((entry) => discoverFromJson(config(entry)).servers[0]!);
    for (const input of inputs) {
      // Best of three, so a pause on a busy machine isn't read as slow matching.
      const times = [0, 1, 2].map(() => {
        const start = performance.now();
        networkExposures(input);
        return performance.now() - start;
      });
      expect(Math.min(...times)).toBeLessThan(50);
    }
  });
});

describe("local servers without auth: informational notes", () => {
  it("adds an unscored note, not a finding", async () => {
    const result = await new Engine().scan(LOOPBACK);
    expect(result.notes).toHaveLength(1);
    expect(result.notes[0]).toMatchObject({ ruleId: "MCP-09", serverName: "url-name-no-auth", source: LOOPBACK });
    expect(result.notes[0]?.message).toContain("Origin");
  });

  it("stays silent for remote, authenticated, stdio and wildcard servers, and when MCP-09 is disabled", async () => {
    const engine = new Engine();
    const notes = async (entry: Record<string, unknown>) => (await engine.scan({ config: config(entry) })).notes;
    expect(await notes({ url: "https://mcp.example.com/mcp" })).toEqual([]);
    expect(await notes({ url: "http://localhost:3000/mcp", headers: { "X-API-Key": "${K}" } })).toEqual([]);
    expect(await notes({ command: "node", args: ["s.js"] })).toEqual([]);
    expect(await notes({ url: "http://0.0.0.0:3000/mcp" })).toEqual([]);
    expect((await engine.scan(LOOPBACK, { rules: { "MCP-09": { enabled: false } } })).notes).toEqual([]);
  });

  it("shows the note in human and JSON output without affecting the gate", () => {
    const dataDir = mkdtempSync(join(tmpdir(), "toolsentry-exposure-"));
    try {
      const cli = (...a: string[]) =>
        spawnSync(process.execPath, ["--import", "tsx", join(import.meta.dirname, "../src/cli/index.ts"), "scan", ...a, "--no-save"], {
          env: { ...process.env, DATA_DIR: dataDir, NO_COLOR: "1" },
          encoding: "utf8",
        });
      const human = cli(LOOPBACK, "--fail-on", "low");
      expect(human.status).toBe(0);
      expect(human.stdout).toMatch(/Notes \(1, not scored\)\n\s+MCP-09 url-name-no-auth: /);
      expect((JSON.parse(cli(LOOPBACK, "--json").stdout) as ScanResult).notes).toHaveLength(1);
      expect(cli(EXPOSED, "--fail-on", "high").status).toBe(1);
    } finally {
      rmSync(dataDir, { recursive: true, force: true });
    }
  });
});

describe("MCP-09 SARIF", () => {
  it("describes the rule and reports results as errors with a location", () => {
    const run = toSarif(runRules(discover(EXPOSED)), { baseDir: FIXTURES }).runs[0]!;
    expect(run.tool.driver.rules.find((r) => r.id === "MCP-09")?.properties.tags).toEqual(
      expect.arrayContaining(["CWE-1327", "MCP07:2025", "ASI03", "ASI07"]),
    );
    expect(run.results.filter((r) => r.ruleId === "MCP-09" && r.level === "error")).toHaveLength(6);
    expect(getRule("MCP-09")?.severity).toBe("high");
  });
});
