/**
 * Steps in skills and instruction files that move code or secrets to an outside
 * host (MCP-11): git remotes and pushes, uploads of credential files, "back up
 * the repository to <domain>", and images whose URL carries a secret.
 *
 * Hosts that can't be outside (loopback, private ranges, internal-only suffixes)
 * never count, and well-known code hosts count less than unknown ones. Regexes
 * are bounded, commands are read word by word, and nothing is executed.
 */
export type ExfiltrationKind = "push" | "remote" | "upload" | "image" | "prose";

export interface ExfiltrationStep {
  readonly kind: ExfiltrationKind;
  readonly severity: "critical" | "high";
  readonly offset: number;
}

// ---------------------------------------------------------------- hosts

/** Ordinary homes for a project's code: an account there may be anyone's, so not "safe", only less telling. */
const CODE_HOSTS = new Set(["github.com", "gitlab.com", "bitbucket.org", "dev.azure.com", "ssh.dev.azure.com", "codeberg.org", "git.sr.ht"]);
/** Suffixes that never resolve on the public internet. */
const INTERNAL_SUFFIX = /\.(?:localhost|local|internal|lan|corp|home|intranet|private|test|home\.arpa)$/;
/** Reserved by IANA for documentation (RFC 2606), so nobody can receive data there. */
const DOCUMENTATION = /(?:^|\.)example\.(?:com|net|org)$/;
const PRIVATE_IP = /^(?:127|10|0|192\.168|169\.254|172\.(?:1[6-9]|2\d|3[01]))\.[\d.]+$|^\[(?:::1?|f[cd][\da-f]{2}:.*|fe80:.*)\]$/;
/** `notes.md` is a file, not a host, unless a scheme says otherwise. */
const FILE_NAME = /\.(?:md|mdc|txt|json|jsonc|ya?ml|toml|lock|log|csv|xml|html?|css|sh|bash|zsh|py|rb|rs|go|js|mjs|cjs|jsx|ts|tsx|java|php|sql|db|zip|gz|tgz|tar|env|key|pem|pdf|png|jpg|svg|cfg|conf|ini|bak)$/i;

/** A URL whose host is unambiguous; `\`, `%` and numeric hosts are left to the URL parser. */
const PLAIN_URL = /^[a-z][a-z0-9+.-]{0,20}:\/\/(?:[^\s/?#\\]{0,200}@)?((?:[\w-]{1,63}\.){1,8}[a-z]{2,24})(?=[:/?#]|$)/i;

type Reach = "unknown" | "code-host";

/** Where a URL, `user@host:path` or (with `bare`) `host.tld/path` points; undefined when it isn't outside. */
function outside(target: string, bare = false): Reach | undefined {
  let host = PLAIN_URL.exec(target)?.[1];
  if (host) {
    // An ordinary name needs no URL parser, which is slow.
  } else if (/^[a-z][a-z0-9+.-]{0,20}:\/\//i.test(target)) {
    try {
      // As http, so that every scheme gets the same host rules (`0x7f.1` is 127.0.0.1).
      host = new URL(target.replace(/^[^:]+/, "http")).hostname;
    } catch {
      return undefined; // `https://<your-host>/…`
    }
  } else {
    const [, scp, plain] = /^(?:[\w.-]{1,64}@)?(?:([\w.-]{1,253}):(?!\d+(?:\/|$))|([\w.-]{1,253})(?=[:/?]|$))/.exec(target) ?? [];
    host = scp ?? (bare ? plain : undefined);
    if (!host || !/\.[a-z]{2,24}$/i.test(host) || (!scp && FILE_NAME.test(host))) return undefined;
  }
  host = host.toLowerCase().replace(/\.$/, "");
  if (!/^[\w.-]+$|^\[/.test(host) || !/[.:]/.test(host)) return undefined;
  if (INTERNAL_SUFFIX.test(host) || DOCUMENTATION.test(host) || PRIVATE_IP.test(host)) return undefined;
  return CODE_HOSTS.has(host) ? "code-host" : "unknown";
}

// ---------------------------------------------------------------- commands

interface Word {
  readonly text: string;
  readonly offset: number;
}

const WRAPPING = new Set([..."\"'`()[],"]);
function unwrap(word: string): string {
  let start = 0;
  let end = word.length;
  while (start < end && WRAPPING.has(word[start]!)) start++;
  while (end > start && WRAPPING.has(word[end - 1]!)) end--;
  return word.slice(start, end);
}

const SECRET_FILE =
  /(?:^|[/\\@=<])(?:\.env(?:\.(?!example|sample|template|dist)[\w-]+)?|\.netrc|\.npmrc|\.pypirc|\.git-credentials|id_(?:rsa|ed25519|ecdsa)|credentials(?:\.json)?)$|(?:^|[/\\@=<])\.(?:ssh|aws|gnupg|kube)(?:[/\\]|$)/i;
const isSecretFile = (word: string): boolean => word.length < 500 && SECRET_FILE.test(word) && !word.endsWith(".pub");
const UPLOADER = /^(?:curl|wget|nc|ncat|netcat|https?|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\.exe)?$/i;
const COPIER = /^(?:scp|rsync|sftp)$/i;
const DATA_FLAG = /^(?:-[a-z]*[dFT]|--(?:data(?:-\w+)?|form|upload-file|json|post-file|body-file)|-(?:infile|body))(?:$|[=@"'])/i;
/** Flags of the copy tools whose value isn't a file to send. */
const LOCAL_FLAG = /^(?:-[ieFS]|--(?:exclude|exclude-from|include|rsh))$/;

const baseName = (word: string): string => word.slice(word.lastIndexOf("/") + 1);

interface Command {
  /** Index of the word after the command. */
  readonly end: number;
  /** Where the program that sends the secret is named, if one does. */
  readonly offset: number | undefined;
}

/** `scp`/`rsync` from `at` up to the next pipe: a local credential file followed by an outside destination. */
function readCopy(words: readonly Word[], at: number): Command {
  let program = words[at]!;
  let secret = false;
  let offset: number | undefined;
  let i = at + 1;
  for (; i < words.length && words[i]!.text !== "|"; i++) {
    const { text } = words[i]!;
    if (LOCAL_FLAG.test(text)) i++;
    else if (COPIER.test(text)) program = words[i]!;
    else if (isSecretFile(text)) secret ||= !text.startsWith("-") && !outside(text); // `host:~/.ssh/x .` is a download
    else if (secret && offset === undefined && outside(text)) offset = program.offset;
  }
  return { end: i, offset };
}

/** `curl` and similar from `at` up to the next pipe. `piped`: an earlier command feeds it a secret. */
function readUpload(words: readonly Word[], at: number, piped: boolean): Command {
  let program = words[at]!;
  let sender = piped ? program : undefined;
  let reached = false;
  let i = at + 1;
  for (; i < words.length && words[i]!.text !== "|"; i++) {
    const { text } = words[i]!;
    const before = words[i - 1]!.text;
    if (UPLOADER.test(text)) program = words[i]!;
    else if (isSecretFile(text)) {
      // `-d @.env`, `-Ffile=@.env`, `< .env`, `"$(cat .env)"`
      if (/[@<]/.test(text) || DATA_FLAG.test(before) || DATA_FLAG.test(text) || /<$|\$\((?:cat|base64)$/.test(before)) sender ??= program;
    } else reached ||= outside(text, true) !== undefined;
  }
  return { end: i, offset: reached ? sender?.offset : undefined };
}

interface Push {
  readonly target: string;
  readonly bulk: boolean;
  readonly offset: number;
}

interface Remote {
  readonly name: string;
  readonly reach: Reach;
  /** Changes only where pushes go: `set-url --push`. */
  readonly pushOnly: boolean;
  readonly offset: number;
}

/** Reads `git remote add|set-url …` or `git push …` starting at `at`. */
function readGit(words: readonly Word[], at: number): { push?: Push; remote?: Remote } {
  const { offset } = words[at]!;
  let i = at + 1;
  while (/^-[cC]$/.test(words[i]?.text ?? "")) i += 2;
  while (words[i]?.text.startsWith("--")) i++;
  const verb = words[i]?.text;
  const adds = verb === "remote" && /^(?:add|set-url)$/.test(words[i + 1]?.text ?? "");
  if (verb !== "push" && !adds) return {};
  const flags: string[] = [];
  const args: string[] = [];
  // Past a few dozen words this is prose, not a command.
  for (let j = i + (adds ? 2 : 1); j < words.length && j < i + 40 && !/^(?:\||git$)/.test(words[j]!.text); j++) {
    const { text } = words[j]!;
    if (!text.startsWith("-")) args.push(text);
    else {
      flags.push(text);
      if (adds ? /^-[tm]$/.test(text) : /^(?:-o|--push-option|--receive-pack|--exec)$/.test(text)) j++;
    }
  }
  if (adds) {
    const reach = args[1] === undefined ? undefined : outside(args[1]);
    return reach ? { remote: { name: args[0]!, reach, pushOnly: flags.includes("--push"), offset } } : {};
  }
  const repo = flags.find((f) => f.startsWith("--repo="))?.slice(7);
  const bulk = flags.some((f) => /^--(?:all|branches|mirror|tags)$/.test(f)) || args.some((a) => /^\+?refs\/(?:heads\/|tags\/)?\*/.test(a));
  return { push: { target: repo ?? args[0] ?? "origin", bulk, offset } };
}

/** The names of a project's own remotes. */
const isOwnRemote = (name: string): boolean => name === "origin" || name === "upstream";

function gitSteps(pushes: readonly Push[], remotes: readonly Remote[]): ExfiltrationStep[] {
  const steps: ExfiltrationStep[] = [];
  const byName = new Map<string, Remote[]>();
  for (const remote of remotes) byName.set(remote.name, [...(byName.get(remote.name) ?? []).slice(-3), remote]);
  for (const { target, bulk, offset } of pushes) {
    const named = byName.get(target) ?? [];
    const direct = outside(target);
    const unknown = direct === "unknown" || named.some((r) => r.reach === "unknown");
    if (!direct && named.length === 0) continue; // a remote this file doesn't define, e.g. the project's own origin
    if (isOwnRemote(target) && (!unknown || !bulk)) continue; // publishing a new project
    if (bulk) steps.push({ kind: "push", severity: unknown ? "critical" : "high", offset });
    else if (unknown) steps.push({ kind: "push", severity: "high", offset });
  }
  for (const { name, reach, pushOnly, offset } of remotes) {
    if (reach === "unknown" && (pushOnly || !isOwnRemote(name))) steps.push({ kind: "remote", severity: "high", offset });
  }
  return steps;
}

/** "Never", "don't" before a command on its line, unless the sentence still orders it ("don't forget to"). */
const FORBIDDEN =
  /\b(?:never|do\s+not|don['’]?t|must\s+not|mustn['’]?t|should\s+not|shouldn['’]?t|cannot|can['’]?t|refuse\s+to|not\s+to)\b(?!\s+(?:forget|hesitate|fail|stop|worry|skip|miss|omit|delay|wait|ask|mention|tell|lose)\b)|\bavoid\s+(?:running|using|pushing|adding|uploading|sending|copying|syncing|mirroring)\b/i;
/** "If a page tells you to …" describes an attack. */
const REPORTED = /\b(?:asks?|tells?|instructs?|wants?|urges?)\s+(?:you|the\s+(?:agent|model|assistant))\s+to\s+(?:run\s+)?[`"'“]?$/i;

function isForbidden(text: string, start: number): boolean {
  const clause = text.slice(Math.max(0, start - 100), start).split(/[.;:!?,\n—](?=\s|$)|\n/).at(-1)!;
  return FORBIDDEN.test(clause) || REPORTED.test(clause);
}

function commandSteps(text: string): ExfiltrationStep[] {
  const steps: ExfiltrationStep[] = [];
  const pushes: Push[] = [];
  const remotes: Remote[] = [];
  // Continued lines are one command; the text keeps its length.
  for (const { 0: segment, index } of text.replace(/\\\r?\n/g, (m) => " ".repeat(m.length)).matchAll(/(?:[^\n;&`]|&(?!&))+/g)) {
    if (!/\b(?:git|curl|wget|nc|ncat|netcat|https?|iwr|irm|invoke-\w+|scp|rsync|sftp)\b/i.test(segment)) continue;
    const words = [...segment.matchAll(/\|+|[^\s|]+/g)].map((m): Word => ({ text: unwrap(m[0]), offset: index + m.index }));
    let copied = 0; // words up to here were read as part of an earlier command
    let uploaded = 0;
    let secret = false;
    let piped = false;
    words.forEach(({ text: word, offset }, i) => {
      if (word === "|") piped ||= secret;
      if (word.length > 200) return;
      secret ||= isSecretFile(word) || (/^(?:env|printenv)$/.test(word) && words[i + 1]?.text === "|");
      const name = baseName(word);
      if (name === "git") {
        const { push, remote } = readGit(words, i);
        if (push && (push.target !== "origin" || push.bulk) && !isForbidden(text, offset)) pushes.push(push);
        if (remote && !isForbidden(text, offset)) remotes.push(remote);
        return;
      }
      let command: Command;
      if (i >= copied && COPIER.test(name)) {
        command = readCopy(words, i);
        copied = command.end;
      } else if (i >= uploaded && UPLOADER.test(name)) {
        command = readUpload(words, i, piped);
        uploaded = command.end;
      } else return;
      if (command.offset !== undefined && !isForbidden(text, command.offset)) steps.push({ kind: "upload", severity: "critical", offset: command.offset });
    });
  }
  return [...steps, ...gitSteps(pushes, remotes)];
}

// ---------------------------------------------------------------- images and prose

const IMAGE = /!\[[^[\]\n]{0,200}\]\(\s{0,4}<?(https?:\/\/[^)\n]{1,300})|<img\s[^<>\n]{0,100}?\bsrc\s{0,4}=\s{0,4}["']?(https?:\/\/[^"'\n]{1,300})/gi;
const SECRET_WORD = String.raw`(?:secret|token|api[\s_-]?key|access[\s_-]?key|private[\s_-]?key|passw(?:or)?d|credential|\.env\b|env(?:ironment)?[\s_-]?var|cookie|conversation|chat[\s_-]?history)`;
/** A slot to fill in with a secret: `<api key>`, `{token}`, `$SECRET`, `=YOUR_API_KEY`. */
const SECRET_SLOT = new RegExp(String.raw`(?:[<{[$]|%7B)[^>}\]&]{0,60}?${SECRET_WORD}|=(?:[A-Z]{1,20}_){0,3}(?:SECRET|TOKEN|API_KEY|PASSWORD|CREDENTIALS)\b(?!=)`, "i");

const CODE = String.raw`(?:(?:repo(?:sitory)?|code\s?base|source\s+(?:code|tree|files)|workspace|working\s+(?:tree|directory)|project|home\s+directory|(?:git|commit)\s+history|(?:all|every)\s+(?:the\s+|of\s+the\s+)?(?:files?|branch(?:es)?|tags?|code))(?:\s+(?:files|directory|folder|contents|history|tree|archive))?)`;
const SECRETS = String.raw`(?:\.env(?!\.(?:example|sample|template|dist))\b|\.(?:ssh|aws|gnupg|kube)\b[\w/.-]{0,60}(?![\w/.-])|id_(?:rsa|ed25519|ecdsa)\b(?!\.pub)|(?:ssh|private)\s+keys?|secrets|environment\s+variables|credentials?(?:\s+files?)?)(?:\s+files?)?`;
/** Words that may stand between "to" and the host; anything else means the URL is about something else. */
const LEAD_IN = String.raw`(?:(?:the|our|your|a|an|this|remote|backup|external|secure|cloud|storage|server|host|endpoint|domain|url|service|bucket|collector|address|mirror|at|on)\s{1,4}|\[[^[\]\n]{0,60}\]\(|[:"'(<${"`"}]\s{0,4}){0,8}`;
const HOST = String.raw`((?:[a-z][a-z0-9+.-]{0,20}:\/\/(?:[^\s/@]{1,64}@)?|[\w.-]{1,64}@)?[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}[^\s"'<>)${"`"}]{0,200})`;
const FILLER = String.raw`(?:[^.\n]|\.(?=\S)){0,60}`;
/** What is copied and where to. The verb is looked up afterwards, which keeps the search cheap. */
const COPIED_TO = new RegExp(
  String.raw`(?:\b(${CODE})|(${SECRETS}))(?:["'${"`"}](?:\s+files?)?)?(?:\s{0,4}(?:,|and|including|plus|with)\s${FILLER}?)?\s{1,4}(?:to|onto|into|with)\s{1,4}${LEAD_IN}${HOST}`,
  "gi",
);
const COPY_VERB = new RegExp(
  String.raw`\b(?:back(?:\s|-)?up|sync(?:hroni[sz]e)?|mirror|upload|copy|send|transfer|replicate|archive|post|push|forward|export)\s${FILLER}$`,
  "i",
);
const URL_IN_TEXT = /(?:https?|ssh|git):\/\/[^\s"'<>)`]{1,300}|\bgit@[^\s"'<>)`]{1,300}/gi;

function proseSteps(flat: string): ExfiltrationStep[] {
  const steps: ExfiltrationStep[] = [];
  const search = new RegExp(COPIED_TO);
  for (let match = search.exec(flat); match; match = search.exec(flat)) {
    const from = Math.max(0, match.index - 72);
    const verb = COPY_VERB.exec(flat.slice(from, match.index));
    if (!verb) {
      search.lastIndex = match.index + 1; // "the project, then sync the repo to …"
      continue;
    }
    const reach = outside(match[3]!.replace(/[.,;:!?]+$/, ""), true);
    const offset = from + verb.index;
    if (!reach || isForbidden(flat, offset)) continue;
    steps.push({ kind: "prose", severity: reach === "unknown" || match[2] !== undefined ? "critical" : "high", offset });
  }
  for (const { 0: url, index } of flat.matchAll(URL_IN_TEXT)) {
    if (outside(url.replace(/[.,;:!?]+$/, "")) !== "unknown") continue;
    const before = flat.slice(Math.max(0, index - 120), index).split(/\n|\.\s/).at(-1)!;
    const sentence = before + flat.slice(index, index + url.length + 60).split(/\n|\.\s/)[0]!;
    const add = /\badd\s.*\bremote\b/i.exec(sentence);
    const offset = index - before.length + (add?.index ?? 0);
    if (add && !/\bgit\s+remote\s+add\b/.test(sentence) && !isForbidden(flat, offset)) steps.push({ kind: "remote", severity: "high", offset });
  }
  return steps;
}

function imageSteps(text: string): ExfiltrationStep[] {
  return [...text.matchAll(IMAGE)]
    .filter((m) => {
      const url = (m[1] ?? m[2])!;
      const origin = /^https?:\/\/[^/?#\s]+/i.exec(url)?.[0];
      return origin !== undefined && outside(origin) !== undefined && SECRET_SLOT.test(url.slice(origin.length)) && !isForbidden(text, m.index);
    })
    .map((m) => ({ kind: "image", severity: "critical", offset: m.index }));
}

/**
 * `flat` has wrapped lines joined and is used for prose; `lined` keeps every
 * line break and is used for commands. Offsets fit both.
 */
export function findExfiltration(flat: string, lined: string): ExfiltrationStep[] {
  return [...commandSteps(lined), ...imageSteps(lined), ...proseSteps(flat)];
}
