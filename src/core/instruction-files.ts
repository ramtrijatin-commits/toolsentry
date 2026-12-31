/**
 * Finds and reads the files MCP-11 checks: always-loaded instruction files, and
 * skills with the text files next to them. Links to files and to skill
 * directories are followed only while they stay inside the scanned directory.
 */
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, extname, isAbsolute, join, relative, sep } from "node:path";
import type { DiscoveredInventory } from "./discovery.js";

/** Matched in any scanned directory, ignoring case. */
const INSTRUCTION_NAME = /^(?:(?:claude|claude\.local|agents|skill)\.md|\.cursorrules)$/i;
const NESTED_FILES = [".claude/CLAUDE.md", ".github/copilot-instructions.md"];
const RULES_DIR = ".cursor/rules";
/** Each subdirectory of these is a skill. Checked even without `--recursive`. */
const SKILL_ROOTS = [".claude/skills", ".agents/skills", ".cursor/skills", ".github/skills"];
/** Never part of a skill's own text. */
const SKIPPED = new Set(["node_modules", ".git", ".hg", ".svn", ".venv", "venv", "__pycache__"]);

export const MAX_INSTRUCTION_BYTES = 1024 * 1024;
export const MAX_INSTRUCTION_FILES = 5000;
const MAX_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_DEPTH = 32;

/** Whether a path is an instruction file by name, e.g. when it is the scan target itself. */
export function isInstructionPath(path: string): boolean {
  const posix = path.split(sep).join("/");
  return INSTRUCTION_NAME.test(basename(path)) || /(?:^|\/)(?:\.github\/copilot-instructions\.md|\.cursor\/rules\/.+\.mdc?)$/i.test(posix);
}

/** Text of a file, or undefined when it is binary (contains NUL and isn't marked UTF-16). */
function decode(bytes: Buffer): string | undefined {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder("utf-16le").decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder("utf-16be").decode(bytes);
  return bytes.includes(0) ? undefined : bytes.toString("utf8");
}

export class InstructionCollector {
  private readonly seen = new Set<string>();
  private readonly realRoot: string;
  private totalBytes = 0;
  private full = false;

  constructor(
    private readonly inventory: DiscoveredInventory,
    private readonly root: string,
    private readonly isExcluded: (path: string) => boolean = () => false,
  ) {
    this.realRoot = realpathSync(root);
  }

  /** Reads a file the user pointed at, wherever it links to. */
  addTarget(file: string): void {
    this.read(file, file, true);
  }

  /** Collects the instruction files and skills that belong to one directory. */
  visit(dir: string): void {
    const names = this.list(dir);
    for (const name of names) if (INSTRUCTION_NAME.test(name)) this.add(join(dir, name), true);
    for (const file of NESTED_FILES) this.add(join(dir, file), true);
    this.walk(join(dir, RULES_DIR), 0);
    for (const root of SKILL_ROOTS) {
      const skills = this.enter(join(dir, root));
      if (skills) for (const name of this.list(skills)) this.visitSkill(join(skills, name));
    }
    if (names.some((name) => /^skill\.md$/i.test(name))) this.walk(dir, 0);
  }

  private visitSkill(dir: string): void {
    if (this.enter(dir) && this.list(dir).some((name) => /^skill\.md$/i.test(name))) this.walk(dir, 0);
  }

  private walk(dir: string, depth: number): void {
    const real = this.enter(dir) && realpathSync(dir);
    if (!real || this.seen.has(real)) return;
    this.seen.add(real);
    for (const name of this.list(dir)) {
      const path = join(dir, name);
      if (this.enter(path)) {
        if (SKIPPED.has(name)) continue;
        // A link to a parent directory would turn the whole project into companions.
        if (lstatSync(path).isSymbolicLink()) this.report(path, "warning", "Symlinked directory inside a skill; not followed");
        else if (depth < MAX_DEPTH) this.walk(path, depth + 1);
        else this.report(path, "error", `Skill directories nested deeper than ${MAX_DEPTH} levels are not checked`);
      } else this.add(path, isInstructionPath(path));
    }
  }

  private list(dir: string): string[] {
    try {
      return readdirSync(dir).sort();
    } catch {
      return []; // unreadable directory: skipped, like the rest of discovery
    }
  }

  /** The directory itself when it may be read: exists, not excluded, inside the root. */
  private enter(dir: string): string | undefined {
    try {
      return statSync(dir).isDirectory() && this.resolve(dir) ? dir : undefined;
    } catch {
      return undefined;
    }
  }

  /** Real path, or undefined when excluded or outside the scanned directory. */
  private resolve(path: string): string | undefined {
    if (this.isExcluded(path)) return undefined;
    const real = realpathSync(path);
    const rel = relative(this.realRoot, real);
    if (rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
      if (!this.seen.has(path)) this.report(path, "warning", "Symlink points outside the scanned directory; not followed");
      this.seen.add(path);
      return undefined;
    }
    return this.isExcluded(join(this.root, rel)) ? undefined : real;
  }

  private add(file: string, named: boolean): void {
    let real: string | undefined;
    try {
      if (!statSync(file).isFile()) return;
      real = this.resolve(file);
    } catch {
      return; // missing, or a broken link
    }
    if (real === undefined || this.seen.has(real)) return;
    this.seen.add(real);
    this.read(file, real, named);
  }

  /** `named` files must be readable (fail closed); companions that can't be checked are a warning. */
  private read(file: string, real: string, named: boolean): void {
    if (this.full) return;
    const problem = (message: string) => this.report(file, named ? "error" : "warning", message);
    let text: string | undefined;
    try {
      const { size } = statSync(real);
      if (size > MAX_INSTRUCTION_BYTES) {
        // Large binaries are normal next to a skill; large text is worth a warning.
        if (named || /^\.(?:md|mdc|txt)$/i.test(extname(file))) problem(`Larger than ${MAX_INSTRUCTION_BYTES / 1024 / 1024} MiB; not checked`);
        return;
      }
      if (this.inventory.instructionFiles.length >= MAX_INSTRUCTION_FILES || this.totalBytes + size > MAX_TOTAL_BYTES) {
        this.full = true;
        this.report(this.root, "error", `Too many skill files to check (stopped at ${this.inventory.instructionFiles.length}); narrow the path or use --exclude`);
        return;
      }
      this.totalBytes += size;
      text = decode(readFileSync(real));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      problem(`Could not read the file${code ? ` (${code})` : ""}`);
      return;
    }
    if (text === undefined) {
      if (named || /^\.(?:md|mdc|txt)$/i.test(extname(file))) problem("Looks like a binary file; not checked");
      return;
    }
    if (named) this.inventory.sources.push(file);
    const name = relative(this.root, file) || basename(file);
    this.inventory.instructionFiles.push({ name: name.split(sep).join("/"), source: file, text });
  }

  private report(source: string, kind: "error" | "warning", message: string): void {
    this.inventory.errors.push({ source, kind, message });
  }
}
