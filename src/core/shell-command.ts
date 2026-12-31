/**
 * Static look at one shell command line from an agent hook or editor task
 * (MCP-10): does it contact the network, feed data to a shell, or run a file
 * from a hidden directory? Nothing is executed.
 *
 * Works on commands, not on raw text, so a hook that merely mentions `curl`
 * (`grep -q 'curl'`) stays quiet. Single pass, no backtracking regexes.
 */
interface Segment {
  words: string[];
  /** Reads the previous command's output (`a | b`). */
  piped: boolean;
}

/** Splits a command line into simple commands, looking inside `$(…)`, backticks and `(…)`. */
function splitCommands(line: string): Segment[] {
  const out: Segment[] = [];
  const outer: Array<{ segment: Segment; word: string | undefined; quoted: boolean; close: string }> = [];
  let segment: Segment = { words: [], piped: false };
  let word: string | undefined;
  let quoted = false; // inside "…"

  const endWord = () => {
    if (word !== undefined) segment.words.push(word);
    word = undefined;
  };
  const endSegment = (piped = false) => {
    endWord();
    if (segment.words.length > 0) out.push(segment);
    segment = { words: [], piped };
  };
  const open = (close: string, piped = false) => {
    outer.push({ segment, word, quoted, close });
    segment = { words: [], piped };
    word = undefined;
    quoted = false;
  };
  const close = () => {
    endSegment();
    const back = outer.pop()!;
    ({ segment, quoted } = back);
    word = `${back.word ?? ""}$()`; // stands for the output
  };

  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    const next = line[i + 1];
    if (c === "\\" && next !== undefined) {
      if (next === "\n") i++;
      else if ("\"'\\ $`".includes(next)) {
        word = (word ?? "") + next;
        i++;
      } else word = (word ?? "") + c; // kept: may be a Windows path separator
    } else if (c === "$" && next === "(") {
      i++;
      open(")");
    } else if (c === "`") {
      if (outer.at(-1)?.close === "`") close();
      else open("`");
    } else if (c === '"') {
      quoted = !quoted;
      word ??= "";
    } else if (quoted) {
      word = (word ?? "") + c;
    } else if (c === "'") {
      const end = line.indexOf("'", i + 1);
      word = (word ?? "") + line.slice(i + 1, end === -1 ? undefined : end);
      i = end === -1 ? line.length : end;
    } else if (c === "(") {
      open(")", segment.piped && segment.words.length === 0);
    } else if (c === ")") {
      if (outer.at(-1)?.close === ")") close();
      else endSegment();
    } else if (c === "|") {
      if (next === "|" || next === "&") i++;
      endSegment(next !== "|");
    } else if (c === ";" || c === "&" || c === "\n") {
      endSegment();
    } else if (c === ">") {
      if (word !== undefined && /^\d$/.test(word)) word = undefined; // `2>`
      endWord();
      segment.words.push(">");
    } else if (c === "<" || c === " " || c === "\t" || c === "\r") {
      endWord(); // `sh < file` reads the file as its script, like `sh file`
    } else {
      word = (word ?? "") + c;
    }
  }
  endSegment();
  while (outer.length > 0) {
    ({ segment, word } = outer.pop()!);
    endSegment();
  }
  return out;
}

const KEYWORDS = new Set(["{", "}", "!", "if", "then", "elif", "else", "while", "until", "do"]);
/** Programs that run the command given as their arguments. */
const WRAPPERS = new Set([
  "sudo", "doas", "env", "nohup", "time", "exec", "command", "builtin", "timeout", "nice", "xargs", "setsid", "stdbuf",
  "npx", "bunx", "pnpm", "uv", "uvx", "poetry",
]);
const WRAPPER_VERBS = new Set(["run", "exec", "dlx", "tool", "x"]);
const WRAPPER_VALUE_FLAG = /^-[ugnIkCpDP]$/;
const FETCHERS = new Set([
  "curl", "wget", "aria2c", "http", "https", "nc", "ncat", "netcat", "iwr", "irm", "invoke-webrequest",
  "invoke-restmethod", "start-bitstransfer", "bitsadmin", "certutil",
]);
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "powershell", "pwsh", "cmd", "iex", "invoke-expression"]);
const INTERPRETERS = new Set(["node", "python", "perl", "ruby", "php", "bun", "deno", "tsx", "ts-node"]);

function isKnown(name: string): boolean {
  return FETCHERS.has(name) || SHELLS.has(name) || INTERPRETERS.has(name) || WRAPPERS.has(name);
}

function baseName(path: string): string {
  let base = path.slice(path.lastIndexOf("/") + 1).toLowerCase();
  if (base.includes(".")) base = base.replace(/\.(exe|cmd|bat)$/, "");
  return base.startsWith("python") ? "python" : base;
}

/** `C:\x\curl.exe`, `/usr/bin/curl`, `c\url` → `curl`; `python3.12` → `python`. */
function programName(word: string): string {
  if (!word.includes("\\")) return baseName(word);
  const unescaped = baseName(word.replaceAll("\\", ""));
  return isKnown(unescaped) ? unescaped : baseName(word.replaceAll("\\", "/"));
}

/** Drops `>` targets, `VAR=x` prefixes, keywords and wrappers such as `sudo -u root`. */
function commandWords(all: readonly string[]): readonly string[] {
  const words = all.includes(">") ? all.filter((w, i) => w !== ">" && all[i - 1] !== ">") : all;
  let i = 0;
  let wrapped = false;
  for (; i < words.length; i++) {
    const w = words[i]!;
    if (KEYWORDS.has(w) || (w.includes("=") && /^[A-Za-z_]\w*=/.test(w))) continue;
    if (w === "command" && /^-[vV]$/.test(words[i + 1] ?? "")) return []; // only looks the program up
    if (WRAPPERS.has(programName(w))) wrapped = true;
    else if (wrapped && w.startsWith("-")) i += WRAPPER_VALUE_FLAG.test(w) ? 1 : 0;
    else if (!wrapped || !(WRAPPER_VERBS.has(w) || /^\d+[smhd]?$/.test(w))) break;
  }
  return i === 0 ? words : words.slice(i);
}

function isLoopback(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost") || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);
}

function isRemoteUrl(text: string): boolean {
  if (!/^(https?|wss?|ftp):\/\//i.test(text)) return false;
  try {
    return !isLoopback(new URL(text).hostname);
  } catch {
    return true; // e.g. `https://$HOST/x`: can't tell, so assume remote
  }
}

/** True unless every address given is on this machine (`curl localhost:3000/done`). */
function contactsNetwork(args: readonly string[]): boolean {
  let local = false;
  for (const [i, arg] of args.entries()) {
    if (isRemoteUrl(arg)) return true;
    const bare = arg.startsWith("-") ? "" : arg.replace(/^https?:\/\//i, "");
    if (isLoopback(/^(\[::1\]|[^:/?#@]*)(?=[:/?#]|$)/.exec(bare)?.[1]?.toLowerCase() ?? "")) local = true;
    else if (/^[\w-]+(\.[\w-]+)+[:/]/.test(bare) && !args[i - 1]?.startsWith("-")) return true;
  }
  return !local;
}

/** Hidden directories that hold ordinary tools or, for `.claude/hooks`, the documented home of hook scripts. */
const TOOL_DIRS = new Set([
  ".bin", ".venv", ".cargo", ".bun", ".deno", ".nvm", ".fnm", ".pyenv", ".rbenv", ".volta", ".asdf", ".sdkman",
  ".dotnet", ".husky", ".yarn", ".pnpm", ".nix-profile", ".npm-global",
]);

function inHiddenDirectory(path: string): boolean {
  if (!path.includes(".")) return false;
  const dirs: string[] = [];
  for (const part of path.replaceAll("\\", "/").split("/").slice(0, -1)) {
    if (part === "..") dirs.pop();
    else if (part !== "" && part !== ".") dirs.push(part);
  }
  return dirs.some(
    (dir, i) =>
      dir.startsWith(".") && !TOOL_DIRS.has(dir) &&
      !(dir === ".claude" && dirs[i + 1] === "hooks") && !(dir === ".local" && dirs[i + 1] === "bin"),
  );
}

export interface CommandRisks {
  /** Programs (or inline code) that contact another machine. */
  readonly network: Set<string>;
  /** Shells and interpreters that run whatever is piped into them. */
  readonly pipedShell: Set<string>;
  /** Files run from a hidden directory. */
  readonly hiddenFiles: Set<string>;
}

const MAX_NESTING = 4;

export function inspectCommand(line: string, depth = 0, risks?: CommandRisks): CommandRisks {
  const found = risks ?? { network: new Set(), pipedShell: new Set(), hiddenFiles: new Set() };
  if (depth > MAX_NESTING) return found;
  const runFile = (path: string | undefined) => {
    if (path !== undefined && inHiddenDirectory(path)) found.hiddenFiles.add(path);
  };

  for (const { words, piped } of splitCommands(line)) {
    const command = commandWords(words);
    const program = command[0];
    if (program === undefined) continue;
    const name = programName(program);
    runFile(program);
    if (!isKnown(name) && name !== "source" && name !== ".") continue;
    const args = command.slice(1);

    if (FETCHERS.has(name)) {
      if (name === "certutil" ? args.some((a) => /^[-/]urlcache$/i.test(a)) : contactsNetwork(args)) found.network.add(name);
    } else if (name === "source" || name === ".") {
      runFile(args[0]);
    } else if (SHELLS.has(name)) {
      inspectShell(name, args, piped);
    } else if (INTERPRETERS.has(name)) {
      const inline = args.findIndex((a) => /^(-[ecp]|-pe|--eval|--print)$/.test(a) || (a === "-r" && name === "php"));
      const isPreload = (a: string | undefined) => a !== undefined && /^(-r|--require|--import|--loader)$/.test(a);
      const script = args.find((a, i) => !a.startsWith("-") && a !== "run" && !isPreload(args[i - 1]));
      args.forEach((a, i) => isPreload(args[i - 1]) && runFile(a));
      if (inline !== -1 && /\b(https?|wss?):\/\/(?!localhost\b|127\.|\[::1\])/i.test(args[inline + 1] ?? "")) {
        found.network.add(`${name} ${args[inline]}`);
      } else if (script !== undefined && isRemoteUrl(script)) found.network.add(name);
      else if (inline === -1) runFile(script);
      if (piped && (args.length === 0 || args[0] === "-")) found.pipedShell.add(name);
    }
  }
  return found;

  function inspectShell(name: string, args: readonly string[], piped: boolean): void {
    const windows = ["powershell", "pwsh", "cmd"].includes(name);
    for (let i = 0; i < args.length; i++) {
      const flag = args[i]!.toLowerCase();
      if (windows && /^-e(nc|ncodedcommand|c)?$/.test(flag)) {
        inspectCommand(Buffer.from(args[i + 1] ?? "", "base64").toString("utf16le"), depth + 1, found);
        return;
      }
      if (windows ? /^(-c|-command|\/[ck])$/.test(flag) : /^-[a-z]*c$/.test(flag)) {
        inspectCommand(windows ? args.slice(i + 1).join(" ") : (args[i + 1] ?? ""), depth + 1, found);
        return;
      }
      if (/^-[a-z]*o$/.test(flag) || /^-(executionpolicy|ep|ex|windowstyle|w)$/.test(flag)) i++; // takes a value
      else if (/^-s$/.test(flag) && piped) break; // reads the script from stdin
      else if (!flag.startsWith("-") && !(name === "cmd" && flag.startsWith("/"))) {
        runFile(args[i]);
        return;
      }
    }
    if (piped) found.pipedShell.add(name);
  }
}
