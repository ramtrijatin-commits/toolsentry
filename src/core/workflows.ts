/**
 * GitHub Actions workflows that run an AI agent (MCP-12). This module only
 * normalizes them; `rules.ts` judges the result. Workflows without a listed
 * agent action are ignored.
 */
import { LineCounter, isNode, parseDocument, visit, type Document } from "yaml";
import { z } from "zod";

export const WORKFLOW_DIR = ".github/workflows";
const MAX_WORKFLOW_CHARS = 512 * 1024;
/** Billion-laughs guard: how many aliases a file may hold, and how many nodes they may expand to. */
const MAX_ALIASES = 100;
const TOO_COMPLEX = "YAML is nested too deeply or expands too many aliases, so it was not checked";

/** Actions that run an AI agent or model on the runner, lower case, without `@ref`. Each repository was checked on 2026-12-31. */
export const AI_AGENT_ACTIONS = [
  "actions/ai-inference",
  "anomalyco/opencode",
  "anthropics/claude-code-action",
  "anthropics/claude-code-base-action",
  "anthropics/claude-code-security-review",
  "augmentcode/augment-agent",
  "factory-ai/droid-action",
  "google-gemini/gemini-cli-action",
  "google-github-actions/run-gemini-cli",
  "openai/codex-action",
  "qodo-ai/pr-agent",
  "sst/opencode",
  "the-pr-agent/pr-agent",
  "warpdotdev/oz-agent-action",
  "warpdotdev/warp-agent-action",
] as const;

/** Events that people without write access can raise, and that run with the repository's secrets. */
const UNTRUSTED_TRIGGERS = new Set(["pull_request_target", "issues", "issue_comment", "discussion", "discussion_comment"]);

export const workflowJobSchema = z.object({
  name: z.string(),
  line: z.number().int().positive().optional(),
  /** Listed agent actions the job runs, without `@ref`. */
  agents: z.array(z.string()).min(1),
  /** Secret names the job or the workflow's `env` uses, except `GITHUB_TOKEN`. */
  secrets: z.array(z.string()),
  /** Outsider-controlled `github.event` text pasted into a prompt or a script. */
  injections: z.array(
    z.object({ into: z.string(), fields: z.array(z.string()), line: z.number().int().positive().optional() }),
  ),
  /** `GITHUB_TOKEN` scopes that apply to the job: none written down, `write-all`, or anything narrower. */
  permissions: z.enum(["missing", "write-all", "limited"]),
  /** Line of the `write-all`. */
  permissionsLine: z.number().int().positive().optional(),
  /** `uses:` of steps whose code can change without the workflow changing. */
  unpinned: z.array(z.string()),
  /** Line of the first unpinned step. */
  unpinnedLine: z.number().int().positive().optional(),
});

export const workflowSchema = z.object({
  /** `.github/workflows/triage.yml`-style name, used as the "server" in findings. */
  name: z.string(),
  source: z.string(),
  untrustedTriggers: z.array(z.string()),
  jobs: z.array(workflowJobSchema).min(1),
});
export type Workflow = z.infer<typeof workflowSchema>;
type WorkflowJob = z.infer<typeof workflowJobSchema>;

export type WorkflowResult =
  | { status: "agent"; workflow: Workflow }
  /** A workflow without a listed agent action. */
  | { status: "no-agent" }
  | { status: "not-a-workflow" }
  | { status: "unreadable"; message: string; line?: number; column?: number };

type Json = Record<string, unknown>;
const isRecord = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const record = (v: unknown): Json => (isRecord(v) ? v : {});

export function isYamlPath(source: string): boolean {
  return /\.ya?ml$/i.test(source);
}

/** Whether the text names a listed action, so skipping an unreadable file could hide a finding. */
export function mentionsAgentAction(text: string): boolean {
  const lower = text.toLowerCase();
  return AI_AGENT_ACTIONS.some((action) => lower.includes(action));
}

export function parseWorkflow(text: string, source: string): WorkflowResult {
  const unreadable = (message: string, at?: { line: number; col: number }): WorkflowResult => ({
    status: "unreadable",
    message,
    ...(at ? { line: at.line, column: at.col } : {}),
  });
  if (text.length > MAX_WORKFLOW_CHARS) return unreadable(`Workflow is larger than ${MAX_WORKFLOW_CHARS / 1024} KB, so it was not checked`);

  const lines = new LineCounter();
  let doc: Document;
  let root: unknown;
  try {
    doc = parseDocument(text, { lineCounter: lines, prettyErrors: false, logLevel: "silent" });
    const [error] = doc.errors;
    // The parser's own message can quote the file, so only its code is shown.
    if (error) return unreadable(`Invalid YAML (${error.code.toLowerCase().replaceAll("_", " ")})`, lines.linePos(error.pos[0]));
    // Resolving one alias searches the whole document, so count them first.
    let aliases = 0;
    visit(doc, { Alias: () => (++aliases > MAX_ALIASES ? visit.BREAK : undefined) });
    if (aliases > MAX_ALIASES) return unreadable(TOO_COMPLEX);
    root = doc.toJS({ maxAliasCount: MAX_ALIASES });
  } catch {
    return unreadable(TOO_COMPLEX);
  }
  if (!isRecord(root) || !isRecord(root.jobs)) return { status: "not-a-workflow" };

  /** Line of the closest node to `path` that exists in the source. */
  const lineOf = (path: readonly (string | number)[]): number | undefined => {
    for (let n = path.length; n > 0; n--) {
      const node = doc.getIn(path.slice(0, n), true);
      if (isNode(node) && node.range) return lines.linePos(node.range[0]).line;
    }
    return undefined;
  };
  const jobs = Object.entries(root.jobs).flatMap(([id, job]) => readJob(id, record(job), root, lineOf) ?? []);
  if (jobs.length === 0) return { status: "no-agent" };

  // Under a `%YAML 1.1` directive the key `on` is read as the boolean `true`.
  const on = root.on ?? root.true;
  const events = typeof on === "string" ? [on] : Array.isArray(on) ? on : Object.keys(record(on));
  const untrustedTriggers = [...new Set(events.map((e) => String(e).toLowerCase()))].filter((e) => UNTRUSTED_TRIGGERS.has(e));
  const file = source.replaceAll("\\", "/").split("/").at(-1)!;
  const name = source.replaceAll("\\", "/").endsWith(`${WORKFLOW_DIR}/${file}`) ? `${WORKFLOW_DIR}/${file}` : file;
  return { status: "agent", workflow: { name, source, untrustedTriggers, jobs } };
}

/** Action inputs that become part of what the model reads, across the listed actions. */
const PROMPT_INPUT = /prompt|instruction|message|input|args|system|context/i;

function readJob(
  id: string,
  job: Json,
  workflow: Json,
  lineOf: (path: readonly (string | number)[]) => number | undefined,
): WorkflowJob | undefined {
  const steps = (Array.isArray(job.steps) ? job.steps : []).map(record);
  const agentOf = (step: Json) => {
    const action = typeof step.uses === "string" ? step.uses.trim().toLowerCase().split("@")[0]! : "";
    return AI_AGENT_ACTIONS.find((known) => action === known || action.startsWith(`${known}/`));
  };
  const agents = [...new Set(steps.flatMap((step) => agentOf(step) ?? []))];
  if (agents.length === 0) return undefined;

  const outerEnv = taintedEnv(job.env, taintedEnv(workflow.env));
  const injections: WorkflowJob["injections"] = [];
  steps.forEach((step, i) => {
    const env = taintedEnv(step.env, outerEnv);
    const check = (into: string, value: unknown, path: readonly string[]) => {
      const fields = typeof value === "string" ? untrustedFields(value, env) : [];
      if (fields.length === 0) return;
      const line = lineOf(["jobs", id, "steps", i, ...path]);
      injections.push({ into, fields, ...(line !== undefined ? { line } : {}) });
    };
    check("a run script", step.run, ["run"]);
    const agent = agentOf(step);
    if (!agent) return;
    for (const [key, value] of Object.entries(record(step.with))) {
      if (PROMPT_INPUT.test(key)) check(`the "${key}" input of ${agent}`, value, ["with", key]);
    }
  });

  const line = lineOf(["jobs", id]);
  const { permissions, permissionsLine } = readPermissions(id, job, workflow, lineOf);
  const unpinned = steps.flatMap(({ uses }, i) => (typeof uses === "string" && !isPinned(uses.trim()) ? [{ uses: uses.trim(), i }] : []));
  const unpinnedLine = unpinned[0] && lineOf(["jobs", id, "steps", unpinned[0].i, "uses"]);
  return {
    name: id,
    ...(line !== undefined ? { line } : {}),
    agents,
    secrets: secretNames([workflow.env, job]),
    injections,
    permissions,
    ...(permissionsLine !== undefined ? { permissionsLine } : {}),
    unpinned: [...new Set(unpinned.map(({ uses }) => uses))],
    ...(unpinnedLine !== undefined ? { unpinnedLine } : {}),
  };
}

/** A job's own `permissions` replace the workflow's completely; an empty key sets nothing. */
function readPermissions(
  id: string,
  job: Json,
  workflow: Json,
  lineOf: (path: readonly (string | number)[]) => number | undefined,
): Pick<WorkflowJob, "permissions" | "permissionsLine"> {
  const inJob = job.permissions != null;
  const value = inJob ? job.permissions : workflow.permissions;
  if (value == null) return { permissions: "missing" };
  if (typeof value !== "string" || value.trim().toLowerCase() !== "write-all") return { permissions: "limited" };
  const permissionsLine = lineOf(inJob ? ["jobs", id, "permissions"] : ["permissions"]);
  return { permissions: "write-all", ...(permissionsLine !== undefined ? { permissionsLine } : {}) };
}

/** Full commit SHA or image digest. A local action (`./…`) is part of the checked-out repository. */
function isPinned(uses: string): boolean {
  if (/^\.\.?\//.test(uses)) return true;
  const ref = uses.slice(uses.lastIndexOf("@") + 1);
  return /^docker:/i.test(uses) ? /^sha256:[0-9a-f]{64}$/i.test(ref) : /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i.test(ref);
}

/** The contents of every `${{ … }}`, with `a['b']` written as `a.b`. Linear: stops at the first unclosed one. */
function expressions(text: string): string[] {
  const found: string[] = [];
  for (let start = text.indexOf("${{"); start !== -1; ) {
    const end = text.indexOf("}}", start + 3);
    if (end === -1) break;
    const expression = text.slice(start + 3, end);
    if (/[a-z]/i.test(expression)) found.push(expression.replace(/\[ *'([\w-]+)' *\]/g, ".$1").replace(/ *\. */g, "."));
    start = text.indexOf("${{", end + 2);
  }
  return found;
}

/**
 * Event text an outsider writes, after GitHub's list of untrusted contexts:
 * https://docs.github.com/en/actions/concepts/security/script-injections
 * IDs, numbers and SHAs are not text an outsider chooses.
 */
const UNTRUSTED_FIELD =
  /\bgithub\.(?:head_ref\b|event\.(?:[\w*-]+\.){0,8}(?:body|title|message|email|name|label|ref|head_ref|head_branch|default_branch|page_name)(?![\w.-]))/gi;
/** Payload fields with one of those names that only people with write access set. */
const TRUSTED_FIELD = 
  /^github\.event\.(?:(?:repository|organization|sender|label|milestone|inputs|release|client_payload|(?:issue|pull_request|discussion)\.(?:base|labels|milestone|type|category))\.|workflow_run\.name$|ref$)/i;
const WHOLE_EVENT = /\btojson\( *(github(?:\.event(?:\.[\w-]+)?)?) *\)/gi;
/** These return true or false, never the text itself. */
const BOOLEAN_CALL = /\b(?:contains|startswith|endswith)\([^()]*\)/gi;

function untrustedFields(text: string, env: ReadonlyMap<string, string> = new Map()): string[] {
  const fields = new Set<string>();
  for (const raw of expressions(text)) {
    if (!/github|env/i.test(raw)) continue;
    const expression = raw.replace(BOOLEAN_CALL, "");
    for (const [field] of expression.matchAll(UNTRUSTED_FIELD)) if (!TRUSTED_FIELD.test(field)) fields.add(field);
    for (const [, object] of expression.matchAll(WHOLE_EVENT)) fields.add(object!);
    for (const [, name] of expression.matchAll(/\benv\.([\w-]+)/gi)) {
      const field = env.get(name!.toLowerCase());
      if (field) fields.add(field);
    }
  }
  return [...fields];
}

/** Variables holding untrusted text. `$NAME` in a script is the safe way to use them; `${{ env.NAME }}` is not. */
function taintedEnv(env: unknown, outer: ReadonlyMap<string, string> = new Map()): Map<string, string> {
  const tainted = new Map(outer);
  for (const [name, value] of Object.entries(record(env))) {
    const [field] = typeof value === "string" ? untrustedFields(value, outer) : [];
    if (field) tainted.set(name.toLowerCase(), field);
    else tainted.delete(name.toLowerCase());
  }
  return tainted;
}

function secretNames(values: unknown[]): string[] {
  const names = new Set<string>();
  // Aliased nodes are shared objects: visiting each once keeps this linear.
  const seen = new Set<unknown>();
  const queue = [...values];
  while (queue.length > 0) {
    const value = queue.pop();
    if (typeof value === "string") {
      for (const expression of expressions(value)) {
        for (const [, name] of expression.matchAll(/\bsecrets\b(?:\.([\w-]+))?/gi)) {
          if (name?.toUpperCase() !== "GITHUB_TOKEN") names.add(name ?? "all secrets");
        }
      }
    } else if (typeof value === "object" && value !== null && !seen.has(value)) {
      seen.add(value);
      for (const item of Object.values(value)) queue.push(item);
    }
  }
  return [...names].sort();
}
