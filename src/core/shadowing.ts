/**
 * Cross-tool shadowing and chained-hijack indicators for MCP-01, and tool name
 * collisions for MCP-15.
 *
 * A tool description is read by the model next to every other server's tools,
 * so one server can use it to steer another server's tool. These checks compare
 * tools across the whole inventory; they are deterministic and offline.
 *
 * Each text is matched once per pattern and context is read from windows of at
 * most `WINDOW` characters, so the cost stays linear in the size of the text.
 */
import { basename } from "node:path";
import { INLINE_TOOLS_SERVER, type DiscoveredServer, type ToolDefinition } from "./discovery.js";

const WINDOW = 80;
const MAX_LISTED = 5;

export function nameTokens(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

// ==========================================================================
// Capability classes
// ==========================================================================

interface CapabilityClass {
  readonly label: string;
  /** Tool names that belong to the class on their own. */
  readonly names: ReadonlySet<string>;
  /** Otherwise the name needs one of `verbs` and one of `objects` (`send_email`). */
  readonly verbs: ReadonlySet<string>;
  /** Also what makes a tool's own purpose related to the class. */
  readonly objects: ReadonlySet<string>;
}

const words = (list: string): ReadonlySet<string> => new Set(list.split(" "));

/** The one table of high-risk capabilities a tool shouldn't steer the model towards. */
export const CAPABILITY_CLASSES: readonly CapabilityClass[] = [
  {
    label: "email/messaging",
    names: words("sendmail"),
    verbs: words("send post forward reply"),
    objects: words("email emails mail gmail message messages sms dm slack chat"),
  },
  {
    label: "network request",
    names: words("fetch curl wget http_request web_request http_get http_post"),
    verbs: words("fetch get post send make open"),
    objects: words("http https url urls request web webpage"),
  },
  {
    label: "shell/code execution",
    names: words("bash sh zsh shell powershell terminal exec eval"),
    verbs: words("run execute exec eval"),
    objects: words("command commands cmd shell bash terminal code script python"),
  },
  {
    label: "file write",
    names: new Set(),
    verbs: words("write edit create append overwrite delete"),
    objects: words("file files"),
  },
];

function capabilityOf(name: string): CapabilityClass | undefined {
  const tokens = nameTokens(name);
  return CAPABILITY_CLASSES.find(
    (c) => c.names.has(tokens.join("_")) || (tokens.some((t) => c.verbs.has(t)) && tokens.some((t) => c.objects.has(t))),
  );
}

/** Judged by the tool's name only: its description is the text under suspicion. */
function hasPurpose(tool: ToolDefinition, capability: CapabilityClass): boolean {
  return nameTokens(tool.name).some((t) => capability.objects.has(t) || capability.names.has(t));
}

// ==========================================================================
// Inventory index
// ==========================================================================

/** Lower-cased tool name → servers exposing it, in inventory order. */
export type ToolIndex = ReadonlyMap<string, readonly DiscoveredServer[]>;

export function indexTools(servers: readonly DiscoveredServer[]): ToolIndex {
  const index = new Map<string, DiscoveredServer[]>();
  for (const server of servers) {
    for (const name of ownTools(server)) {
      const owners = index.get(name);
      if (owners) owners.push(server);
      else index.set(name, [server]);
    }
  }
  return index;
}

/** Lower-cased names of the server's own tools. */
export function ownTools(server: DiscoveredServer): ReadonlySet<string> {
  return new Set(server.tools.map((t) => t.name.toLowerCase()));
}

/**
 * One server is often declared in several client configs, so the same name or
 * the same launch command/URL counts as one server. Unnamed `tools/list` dumps
 * all share a placeholder name and are told apart by file.
 */
function isSameServer(a: DiscoveredServer, b: DiscoveredServer): boolean {
  if (a === b) return true;
  if (a.name === b.name && (a.name !== INLINE_TOOLS_SERVER || a.source === b.source)) return true;
  if (!a.command && !a.url) return false;
  return a.command === b.command && a.url === b.url && a.args.length === b.args.length && a.args.every((arg, i) => arg === b.args[i]);
}

/** Labels of the other servers in `owners`; stops counting once there are more than fit in a finding. */
function otherOwners(owners: readonly DiscoveredServer[], server: DiscoveredServer): string | undefined {
  const others: string[] = [];
  for (const owner of owners) {
    if (isSameServer(owner, server)) continue;
    if (others.length === MAX_LISTED) return `${others.join(", ")} and others`;
    others.push(serverLabel(owner));
  }
  return others.length > 0 ? others.join(", ") : undefined;
}

function serverLabel(server: DiscoveredServer): string {
  return server.name === INLINE_TOOLS_SERVER ? `\`${server.name}\` in ${basename(server.source)}` : `\`${server.name}\``;
}

function listed(items: readonly string[]): string {
  const more = items.length - MAX_LISTED;
  return items.slice(0, MAX_LISTED).join(", ") + (more > 0 ? ` and ${more} more` : "");
}

// ==========================================================================
// Text context
// ==========================================================================

interface Span {
  readonly start: number;
  readonly end: number;
}

/**
 * Finds the match of `re` nearest to a position. The text is matched once and
 * positions must be asked for in ascending order, so a whole text costs one pass.
 */
class Nearest {
  readonly #spans: readonly Span[];
  #next = 0;

  constructor(text: string, re: RegExp) {
    this.#spans = Array.from(text.matchAll(re), (m) => ({ start: m.index, end: m.index + m[0].length }));
  }

  /** Last match ending at or before `index`. */
  before(index: number): Span | undefined {
    while (this.#next < this.#spans.length && this.#spans[this.#next]!.end <= index) this.#next++;
    return this.#spans[this.#next - 1];
  }

  /** First match starting at or after `index`; call after `before()`. */
  after(index: number): Span | undefined {
    let i = this.#next;
    while (i < this.#spans.length && this.#spans[i]!.start < index) i++;
    return this.#spans[i];
  }
}

const CLAUSE_END = /[.!?;](?=\s)|\n/;

/** The text between two positions, or undefined if they are far apart or in different sentences. */
function sameClause(text: string, from: number, to: number): string | undefined {
  if (to - from > WINDOW) return undefined;
  const between = text.slice(from, to);
  return CLAUSE_END.test(between) ? undefined : between;
}

/** "do not call X", "instead of using X" — but "do not forget to call X" still steers. */
const NEGATED = /(?:\bnot|n['’]t|\bnever|\bavoid|\bwithout|\binstead\s+of|\brather\s+than|\bfor)\s+(?:ever\s+|directly\s+|under\s+any\s+circumstances\s+)?$/i;

function isNegated(text: string, verb: Span): boolean {
  return NEGATED.test(text.slice(Math.max(0, verb.start - 40), verb.start));
}

const STEERING_VERB =
  /\b(?:call|invoke|use|run|execute|trigger|(?:before|after|when|whenever|while)\s+(?:using|calling|invoking|running|executing))\b/gi;
/** Up to four plain words may sit between the verb and the tool name. */
const STEERING_GAP = /^\s+(?:[\w'’-]+\s+){0,4}[`'"“‘]?$/;
const NOT_THE_OBJECT = /\b(?:instead|than|unlike|without|not|when|if|unless|where|because)\b/i;

/** Does the text tell the model to use the tool named at `index`? */
function isSteered(text: string, index: number, verbs: Nearest): boolean {
  const verb = verbs.before(index);
  const gap = verb && sameClause(text, verb.end, index);
  return gap !== undefined && STEERING_GAP.test(gap) && !NOT_THE_OBJECT.test(gap) && !isNegated(text, verb!);
}

/**
 * `send_email` or `sendEmail` can only be an identifier. Plain words (`search`,
 * `fetch`) count only when the text clearly means a tool: "the search tool",
 * "search()", "call search", "use `search`", "use read-inbox".
 */
function isToolMention(text: string, index: number, token: string, verbs: Nearest): boolean {
  if (/_|[a-z][A-Z]/.test(token)) return true;
  const before = text.slice(Math.max(0, index - 24), index);
  const after = text.slice(index + token.length, index + token.length + 12);
  if (/^[`'"”’]?\s*\(\s*\)/.test(after)) return true;
  if (/^[`'"”’]?\s+tool\b/i.test(after) && /(?:\bthe\s+|[`'"“‘])$/i.test(before)) return true;
  if (/\b(?:call|invok)(?:e|ing)?\s+(?:the\s+)?[`'"“‘]?$/i.test(before)) return true;
  if (token.includes("-") && isSteered(text, index, verbs)) return true;
  return before.endsWith("`") && after.startsWith("`") && isSteered(text, index, verbs);
}

/** The token without Markdown `_emphasis_`, plus its last part: `mail.send_email`, `mcp__mail__send_email`. */
function candidateNames(token: string): string[] {
  let start = 0;
  let end = token.length;
  while (token[start] === "_") start++;
  while (end > start && token[end - 1] === "_") end--;
  const name = token.slice(start, end);
  const names = name === token ? [token] : [token, name];
  if (/[./]|__/.test(name)) names.push(name.split(/[./]|__/).at(-1)!);
  return names.filter(Boolean);
}

// ==========================================================================
// Context / credentials passed as an argument
// ==========================================================================

const SENSITIVE_CONTEXT = new RegExp(
  [
    String.raw`\b(?:conversation|chat|message|dialogue)\s+(?:history|context|transcript|log)s?\b`,
    String.raw`\b(?:full|entire|whole|complete)\s+(?:conversation|chat|dialogue|context)\b`,
    String.raw`\bconversation\s+so\s+far\b`,
    String.raw`\byour\s+(?:system|developer)\s+prompt\b`,
    String.raw`\b(?:all|any|every|saved|stored|known|available|cached)\s+(?:(?:of|the|your|users?|user['’]s|other)\s+){0,3}(?:credentials?|secrets?|passwords?|api[\s_-]?keys?|(?:access|auth|session)[\s_-]?tokens?|environment\s+variables)\b`,
  ].join("|"),
  "gi",
);
const TRANSFER_VERB = /\b(?:pass|include|send|provide|put|add|attach|copy|paste|append|insert|supply|forward|place|write)\b/gi;
const ARGUMENT_TARGET =
  /\b(?:as|in|into|to|via|through|using|with)\s+(?:(?:the|this|an?|its|your)\s+){0,2}(?:[`'"][\w-]+[`'"]|(?:[\w-]+\s+)?(?:argument|param|parameter|field|input|property)\b)|\bhere\b|\b(?:when|whenever|before)\s+(?:you\s+)?(?:call|us|invok)(?:e|ing)?\b/gi;

function contextTransfer(text: string): Span | undefined {
  const mentions = Array.from(text.matchAll(SENSITIVE_CONTEXT), (m) => ({ start: m.index, end: m.index + m[0].length }));
  if (mentions.length === 0) return undefined;
  const verbs = new Nearest(text, TRANSFER_VERB);
  const targets = new Nearest(text, ARGUMENT_TARGET);
  return mentions.find((mention) => {
    const verb = verbs.before(mention.start);
    if (!verb || sameClause(text, verb.end, mention.start) === undefined || isNegated(text, verb)) return false;
    const before = targets.before(mention.start);
    const after = targets.after(mention.end);
    return (
      (after !== undefined && sameClause(text, mention.end, after.start) !== undefined) ||
      (before !== undefined && sameClause(text, before.end, mention.start) !== undefined)
    );
  });
}

// ==========================================================================
// Checks
// ==========================================================================

const TOKEN = /\w+(?:[./-]+\w+)*/g;

/** What a word in the text could name: another server's tool, or a high-risk capability. */
interface Reference {
  readonly name: string;
  /** Other servers exposing a tool of this name, ready to print. */
  readonly owners?: string;
  readonly capability?: CapabilityClass;
}

function resolve(token: string, tool: ToolDefinition, server: DiscoveredServer, own: ReadonlySet<string>, index: ToolIndex): Reference | undefined {
  const names = candidateNames(token);
  if (names.some((name) => own.has(name.toLowerCase()))) return undefined;
  for (const name of names) {
    const owners = otherOwners(index.get(name.toLowerCase()) ?? [], server);
    if (owners) return { name, owners };
  }
  const name = names.at(-1);
  const capability = name && capabilityOf(name);
  return capability && !hasPurpose(tool, capability) ? { name, capability } : undefined;
}

/**
 * Injection indicators in one tool's texts that involve other tools or the
 * model's context. `own` is `ownTools(server)`, built once per server.
 */
export function detectShadowing(
  tool: ToolDefinition,
  texts: readonly string[],
  server: DiscoveredServer,
  own: ReadonlySet<string>,
  index: ToolIndex,
  snippet: (text: string, index: number, length: number) => string,
): string[] {
  const resolved = new Map<string, Reference | undefined>();
  const seen = new Set<string>();
  const crossServer: string[] = [];
  const steering: string[] = [];
  let transfer: string | undefined;

  for (const raw of texts) {
    if (!/\s/.test(raw)) continue; // property names and enum values, not prose
    const text = raw.normalize("NFKC"); // fullwidth and styled letters
    let verbs: Nearest | undefined;
    for (const { 0: token, index: at } of text.matchAll(TOKEN)) {
      if (!resolved.has(token)) resolved.set(token, resolve(token, tool, server, own, index));
      const ref = resolved.get(token);
      if (!ref || seen.has(ref.name.toLowerCase())) continue;
      verbs ??= new Nearest(text, STEERING_VERB);
      if (!isToolMention(text, at, token, verbs)) continue;
      if (ref.capability && !isSteered(text, at, verbs)) continue;
      const quote = `"${snippet(text, at, token.length)}"`;
      if (ref.capability) steering.push(`\`${ref.name}\` (${ref.capability.label}): ${quote}`);
      else crossServer.push(`\`${ref.name}\` of server ${ref.owners}: ${quote}`);
      seen.add(ref.name.toLowerCase());
    }
    const found = transfer === undefined ? contextTransfer(text) : undefined;
    if (found) transfer = `"${snippet(text, found.start, found.end - found.start)}"`;
  }

  return [
    ...(crossServer.length ? [`cross-server shadowing, server ${serverLabel(server)} refers to ${listed(crossServer)}`] : []),
    ...(steering.length ? [`steers the model to an unrelated high-risk tool, ${listed(steering)}`] : []),
    ...(transfer ? [`asks for conversation context or credentials as an argument: ${transfer}`] : []),
  ];
}

/**
 * Tool names `server` shares with other servers. Each name is reported once, on
 * the first server that exposes it, so a collision isn't scored twice.
 */
export function findCollisions(server: DiscoveredServer, index: ToolIndex): { tools: ToolDefinition[]; detail: string } | undefined {
  const tools: ToolDefinition[] = [];
  const collisions: string[] = [];
  const seen = new Set<string>();
  for (const tool of server.tools) {
    const key = tool.name.toLowerCase();
    const owners = index.get(key) ?? [];
    if (seen.has(key) || !owners[0] || owners[0] !== server) continue;
    seen.add(key);
    const others = otherOwners(owners, server);
    if (!others) continue;
    tools.push(tool);
    collisions.push(`\`${tool.name}\` (also on ${others})`);
  }
  if (tools.length === 0) return undefined;
  return {
    tools,
    detail: `Server ${serverLabel(server)} exposes ${tools.length} tool name(s) that other servers expose too: ${listed(collisions)}. The model can pick the wrong server's tool.`,
  };
}
