/**
 * The sample configs shipped in the npm package (`examples/`), so someone who
 * ran `npm i -g toolsentry` or `npx toolsentry` can watch the rules fire
 * without cloning the repository.
 */
import { fileURLToPath } from "node:url";
import { join } from "node:path";

/**
 * `examples/` at the package root. Resolved from this module, which lives in
 * `dist/cli/` when installed and in `src/cli/` when run from source: both are
 * two levels below the root.
 */
export const EXAMPLES_DIR = fileURLToPath(new URL("../../examples", import.meta.url));

/** Quotes a path for a POSIX shell only when it needs it (spaces, `$`, …). */
export function shellQuote(path: string): string {
  return /^[\w@%+=:,./\\-]+$/.test(path) ? path : `"${path.replace(/(["\\$`])/g, "\\$1")}"`;
}

/** The "Examples:" help section, pointing at the shipped samples by absolute path. */
export function examplesHelp(examplesDir: string = EXAMPLES_DIR): string {
  const at = (...parts: string[]) => shellQuote(join(examplesDir, ...parts));
  return `
Examples:
  toolsentry scan                                    scan MCP configs in the current directory
  toolsentry scan ~ --fail-on high                   scan your personal configs, exit 1 on high or worse
  cat tools-list.json | toolsentry scan -            scan a tools/list response from stdin

  Try it on the samples shipped with toolsentry:
  toolsentry scan ${at("vulnerable")}
  toolsentry scan ${at("hardened")}
  toolsentry scan ${at("poisoned-tools-list.json")}`;
}
