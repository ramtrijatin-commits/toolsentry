/**
 * TS-44: scan history lives in a per-user directory, never in the scanned
 * project or the current working directory. No test here touches the real
 * home directory: HOME / XDG_DATA_HOME always point into a temp dir.
 */
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { defaultDataDir, loadConfig } from "../src/config.js";

const cliPath = fileURLToPath(new URL("../src/cli/index.ts", import.meta.url));
const tsxLoader = pathToFileURL(createRequire(import.meta.url).resolve("tsx")).href;
const VULNERABLE = fileURLToPath(new URL("./fixtures/vulnerable/mcp.json", import.meta.url));
const repoFile = (name: string) => readFileSync(fileURLToPath(new URL(`../${name}`, import.meta.url)), "utf8");

/** Every path under `dir`, relative and sorted. */
function tree(dir: string): string[] {
  return (readdirSync(dir, { recursive: true }) as string[]).map(String).sort();
}

describe("defaultDataDir", () => {
  it("uses $XDG_DATA_HOME/toolsentry when it is absolute", () => {
    expect(defaultDataDir({ XDG_DATA_HOME: "/xdg", HOME: "/home/u" }, "linux")).toBe("/xdg/toolsentry");
  });

  it("ignores a relative XDG_DATA_HOME (per the XDG spec) and falls back to ~/.local/share", () => {
    expect(defaultDataDir({ XDG_DATA_HOME: "data", HOME: "/home/u" }, "linux")).toBe("/home/u/.local/share/toolsentry");
    expect(defaultDataDir({ HOME: "/Users/u" }, "darwin")).toBe("/Users/u/.local/share/toolsentry");
  });

  it("uses %LOCALAPPDATA%\\toolsentry on Windows", () => {
    expect(defaultDataDir({ LOCALAPPDATA: "C:\\Users\\u\\AppData\\Local" }, "win32")).toBe("C:\\Users\\u\\AppData\\Local\\toolsentry");
    expect(defaultDataDir({ USERPROFILE: "C:\\Users\\u" }, "win32")).toBe("C:\\Users\\u\\AppData\\Local\\toolsentry");
  });

  it("is never relative to the working directory", () => {
    for (const platform of ["linux", "darwin"] as const) {
      expect(defaultDataDir({ HOME: "/h" }, platform).startsWith("/")).toBe(true);
    }
    expect(loadConfig({ HOME: "/h" }, "linux").DATA_DIR).toBe("/h/.local/share/toolsentry");
  });

  it("DATA_DIR still wins", () => {
    expect(loadConfig({ DATA_DIR: "/x", HOME: "/h", XDG_DATA_HOME: "/xdg" }, "linux").DATA_DIR).toBe("/x");
  });

  it("the Docker image and compose file still pin DATA_DIR=/data", () => {
    expect(repoFile("Dockerfile")).toMatch(/^ENV DATA_DIR=\/data$/m);
    expect(repoFile("docker-compose.yml")).toMatch(/DATA_DIR: "\/data"/);
  });
});

describe("toolsentry scan leaves the project untouched", () => {
  let root: string;
  let home: string;
  let project: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "toolsentry-datadir-"));
    home = join(root, "home");
    project = join(root, "project");
    mkdirSync(home);
    mkdirSync(project);
  });
  afterEach(() => rmSync(root, { recursive: true, force: true }));

  const cli = (args: string[], env: Record<string, string> = {}) => {
    const base: Record<string, string | undefined> = { ...process.env, NO_COLOR: "1", HOME: home, ...env };
    delete base.DATA_DIR;
    delete base.XDG_DATA_HOME;
    if (env.DATA_DIR) base.DATA_DIR = env.DATA_DIR;
    if (env.XDG_DATA_HOME) base.XDG_DATA_HOME = env.XDG_DATA_HOME;
    return spawnSync(process.execPath, ["--import", tsxLoader, cliPath, ...args], { cwd: project, env: base, encoding: "utf8" });
  };

  it("an empty folder stays empty, and history goes to ~/.local/share/toolsentry", () => {
    expect(tree(project)).toEqual([]);
    const res = cli(["scan", "."]);
    expect(res.status).toBe(0);
    expect(tree(project)).toEqual([]);
  });

  it("a project with a config stays unchanged, the scan is saved, and the location is named once", () => {
    cpSync(VULNERABLE, join(project, "mcp.json"));
    const before = tree(project);
    const first = cli(["scan", "."]);
    expect(first.status).toBe(0);
    expect(tree(project)).toEqual(before);
    const db = join(home, ".local", "share", "toolsentry", "app.db");
    expect(first.stdout).toContain(`Scan history is kept in ${db}`);
    expect(tree(home)).toContain(join(".local", "share", "toolsentry", "app.db"));

    const second = cli(["scan", "."]);
    expect(second.stdout).toMatch(/Saved as scan #2/);
    expect(second.stdout).not.toContain("Scan history is kept in");
    expect(JSON.parse(cli(["history", "--json"]).stdout)).toHaveLength(2);
    expect(tree(project)).toEqual(before);
  });

  it("honours XDG_DATA_HOME and DATA_DIR", () => {
    cpSync(VULNERABLE, join(project, "mcp.json"));
    const xdg = join(root, "xdg");
    expect(cli(["scan", "."], { XDG_DATA_HOME: xdg }).status).toBe(0);
    expect(tree(xdg)).toContain(join("toolsentry", "app.db"));
    const custom = join(root, "custom");
    expect(cli(["scan", "."], { DATA_DIR: custom }).status).toBe(0);
    expect(tree(custom)).toContain("app.db");
    expect(tree(project)).toEqual(["mcp.json"]);
  });

  it("doctor prints the history location without touching the cwd", () => {
    const res = cli(["doctor"]);
    expect(res.status).toBe(0);
    expect(res.stdout).toContain(`✔ sqlite (scan history: ${join(home, ".local", "share", "toolsentry", "app.db")})`);
    expect(tree(project)).toEqual([]);
  });
});
