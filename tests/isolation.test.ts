import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// CLAUDE.md: `src/` (AGPL core) must NEVER import from `ee/` (separately licensed).
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const srcDir = join(root, "src");
const eeDir = join(root, "ee");

// Static imports/re-exports (`from "x"`), side-effect imports (`import "x"`),
// dynamic `import("x")` and `require("x")`.
const SPECIFIER =
  /(?:\bfrom\s*|\bimport\s*\(\s*|\bimport\s+|\brequire\s*\(\s*)["'`]([^"'`]+)["'`]/g;

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return /\.(?:[cm]?[jt]sx?)$/.test(entry.name) ? [path] : [];
  });
}

function eeImports(file: string, text: string): string[] {
  const hits: string[] = [];
  // Ignore comments, e.g. docs saying "`src/` never imports from `ee/`".
  const code = text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/.*$/gm, "$1");
  for (const [, specifier] of code.matchAll(SPECIFIER)) {
    if (specifier === undefined) continue;
    const pointsAtEe = specifier.startsWith(".")
      ? (resolve(dirname(file), specifier) + sep).startsWith(eeDir + sep)
      : /^(?:@[^/]+\/)?ee(?:\/|$)/.test(specifier);
    if (pointsAtEe) hits.push(specifier);
  }
  return hits;
}

describe("src/ ↛ ee/ isolation", () => {
  it("no file under src/ imports from ee/", () => {
    const violations = sourceFiles(srcDir).flatMap((file) =>
      eeImports(file, readFileSync(file, "utf8")).map((spec) => `${relative(root, file)} → ${spec}`),
    );
    expect(violations).toEqual([]);
  });

  it("detects the import forms it is meant to catch", () => {
    const file = join(srcDir, "core", "engine.ts");
    const sample = [
      `import { a } from "../../ee/license.js";`,
      `export * from '../../ee/index.js';`,
      `import "../../ee/side-effect.js";`,
      `const m = await import("../../ee/lazy.js");`,
      `const r = require("../../ee/cjs.js");`,
      `import { b } from "ee/pkg";`,
      `import { ok } from "./rules.js";`,
      `import { alsoOk } from "../../src/eerie.js";`,
      `// a comment saying src/ never imports from "ee/"`,
      `/** block comment: import x from "../../ee/doc.js" */`,
    ].join("\n");
    expect(eeImports(file, sample)).toEqual([
      "../../ee/license.js",
      "../../ee/index.js",
      "../../ee/side-effect.js",
      "../../ee/lazy.js",
      "../../ee/cjs.js",
      "ee/pkg",
    ]);
  });
});
