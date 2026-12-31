/**
 * Finds the command behind a shell or prefix wrapper (`sh -c "uvx pkg"`,
 * `env A=1 npx pkg`, `sudo docker run …`), so package rules see what really
 * runs. Nothing is executed or expanded.
 *
 * Deliberately strict: only syntax whose meaning is certain from the text is
 * read. Anything else (substitutions, pipes, redirections, unknown options)
 * gives no result rather than a guess.
 */

export interface Launch {
  readonly command: string;
  readonly args: readonly string[];
}

const SHELLS = new Set(["sh", "bash", "zsh", "dash"]);
const MAX_SCRIPT = 64 * 1024;
const ASSIGNMENT = /^[A-Za-z_]\w*\+?=/;

/**
 * Splits a script into simple commands joined by `&&`, `||`, `;` or a newline.
 * `$NAME` and `${…}` stay as written. Returns undefined for any other syntax.
 */
export function tokenizeScript(script: string): string[][] | undefined {
  if (script.length > MAX_SCRIPT) return undefined;
  const commands: string[][] = [];
  let words: string[] = [];
  let word: string | undefined;
  const endWord = () => {
    if (word !== undefined) words.push(word);
    word = undefined;
  };
  const endCommand = () => {
    endWord();
    if (words.length > 0) commands.push(words);
    words = [];
  };

  for (let i = 0; i < script.length; i++) {
    const c = script[i]!;
    const next = script[i + 1];
    if (c === "\\") {
      if (next === undefined) return undefined;
      if (next !== "\n") word = (word ?? "") + next;
      i++;
    } else if (c === "'") {
      const end = script.indexOf("'", i + 1);
      if (end < 0) return undefined;
      word = (word ?? "") + script.slice(i + 1, end);
      i = end;
    } else if (c === '"') {
      word ??= "";
      for (i++; script[i] !== '"'; i++) {
        const q = script[i];
        if (q === undefined || q === "`" || (q === "$" && script[i + 1] === "(")) return undefined;
        if (q === "\\" && script[i + 1] !== undefined && '"\\$`\n'.includes(script[i + 1]!)) {
          i++;
          if (script[i] !== "\n") word += script[i]!;
        } else word += q;
      }
    } else if (c === "$") {
      const ref = /^\$(?:\{[^{}`"'\\$()\s]{1,128}\}|[A-Za-z_]\w{0,127}|[@*#?\d])/.exec(script.slice(i, i + 131));
      if (!ref) return undefined;
      word = (word ?? "") + ref[0];
      i += ref[0].length - 1;
    } else if (c === " " || c === "\t") {
      endWord();
    } else if (c === "\n" || c === ";") {
      if (c === ";" && next === ";") return undefined;
      endCommand();
    } else if ((c === "&" || c === "|") && next === c) {
      endCommand();
      i++;
    } else if (c === "#" && word === undefined) {
      const end = script.indexOf("\n", i);
      i = (end < 0 ? script.length : end) - 1;
    } else if ("&|<>(){}`\r".includes(c)) {
      return undefined;
    } else {
      word = (word ?? "") + c;
    }
  }
  endCommand();
  return commands;
}

/** The script of `sh [options] -c [options] <script>`. */
function shellScript(args: readonly string[]): string | undefined {
  let isCommand = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (/^-[A-Za-z]+$/.test(arg)) {
      if (arg.includes("c")) isCommand = true;
      if (/[oO]$/.test(arg)) i++; // `-o pipefail`
    } else if (/^\+[A-Za-z]+$/.test(arg)) {
      if (/[oO]$/.test(arg)) i++;
    } else if (/^--(login|noprofile|norc|posix|interactive)$/.test(arg)) continue;
    else if (arg === "--") return isCommand ? args[i + 1] : undefined;
    else if (arg.startsWith("-")) return undefined;
    else return isCommand ? arg : undefined; // otherwise a script file
  }
  return undefined;
}

interface PrefixOptions {
  /** Short options without a value; may be combined (`-nE`). */
  readonly flags: string;
  /** Short options that take a value, joined or as the next argument. */
  readonly valued: string;
  readonly longFlags: readonly string[];
  /** Long options that take a value, as `--name=value` or `--name value`. */
  readonly longValued: readonly string[];
  readonly assignments: boolean;
}

/** Programs that run the command in their arguments. `env -S` is left out: it has its own quoting rules. */
const PREFIXES: ReadonlyMap<string, PrefixOptions> = new Map([
  ["env", { flags: "iv", valued: "uC", longFlags: ["--ignore-environment", "--debug"], longValued: ["--unset", "--chdir"], assignments: true }],
  [
    "sudo",
    {
      flags: "AbEHknPS",
      valued: "CDghpRTuU",
      longFlags: ["--askpass", "--background", "--preserve-env", "--set-home", "--non-interactive", "--preserve-groups", "--stdin", "--reset-timestamp"],
      longValued: ["--user", "--group", "--chdir", "--host", "--prompt", "--chroot", "--close-from", "--command-timeout"],
      assignments: true,
    },
  ],
  ["exec", { flags: "cl", valued: "a", longFlags: [], longValued: [], assignments: false }],
]);

/** The command after a prefix program's own options. */
function afterPrefix(options: PrefixOptions, args: readonly string[]): Launch | undefined {
  let i = 0;
  for (; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") {
      i++;
      break;
    }
    if (!arg.startsWith("-")) break;
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq < 0 ? arg : arg.slice(0, eq);
      if (options.longValued.includes(name)) i += eq < 0 ? 1 : 0;
      else if (!options.longFlags.includes(name)) return undefined;
      continue;
    }
    for (let c = 1; c < arg.length; c++) {
      if (options.flags.includes(arg[c]!)) continue;
      if (!options.valued.includes(arg[c]!)) return undefined;
      if (c === arg.length - 1) i++;
      break;
    }
  }
  while (options.assignments && i < args.length && ASSIGNMENT.test(args[i]!)) i++;
  const command = args[i];
  return command === undefined ? undefined : { command, args: args.slice(i + 1) };
}

/**
 * The commands `launch` runs through one wrapper, or undefined if `name` isn't
 * a wrapper. An empty list means a wrapper whose command can't be read.
 */
export function unwrapLaunch(name: string, args: readonly string[]): Launch[] | undefined {
  const prefix = PREFIXES.get(name);
  if (prefix) {
    const inner = afterPrefix(prefix, args);
    return inner ? [inner] : [];
  }
  if (!SHELLS.has(name)) return undefined;
  const script = shellScript(args);
  const commands = script === undefined ? undefined : tokenizeScript(script);
  return (commands ?? []).flatMap((words) => {
    const start = words.findIndex((w) => !ASSIGNMENT.test(w));
    return start < 0 ? [] : [{ command: words[start]!, args: words.slice(start + 1) }];
  });
}
