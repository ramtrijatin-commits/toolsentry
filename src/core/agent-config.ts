/**
 * Agent and editor settings that can run commands or drop approval prompts:
 * Claude Code `settings.json` and VS Code `tasks.json` (MCP-10). This module
 * only normalizes them; `rules.ts` judges the result.
 */
import { z } from "zod";

/** Locations relative to a scanned directory. */
export const AGENT_CONFIG_PATHS = [".claude/settings.json", ".claude/settings.local.json", ".vscode/tasks.json"] as const;

export const agentConfigEntrySchema = z.object({
  /**
   * - `hook`: a Claude Code hook command, run by the agent on its own
   * - `folder-open`: a VS Code task that starts when the folder is opened
   * - `folder-open-dependency`: a task such a task depends on
   * - `manual`: a task the user starts
   * - `setting`: a helper command (`statusLine`, `apiKeyHelper`, …) or an HTTP hook URL
   * - `grant`: a setting that removes approval prompts
   */
  kind: z.enum(["hook", "folder-open", "folder-open-dependency", "manual", "setting", "grant"]),
  /** Where it was declared, e.g. `SessionStart hook`. */
  where: z.string(),
  /** Command lines (one per operating system for tasks), the URL, or the granted value. */
  values: z.array(z.string()),
  line: z.number().int().positive().optional(),
});
export type AgentConfigEntry = z.infer<typeof agentConfigEntrySchema>;

export const agentConfigSchema = z.object({
  /** `.claude/settings.json`-style name, used as the "server" in findings. */
  name: z.string(),
  source: z.string(),
  entries: z.array(agentConfigEntrySchema),
});
export type AgentConfig = z.infer<typeof agentConfigSchema>;

type Json = Record<string, unknown>;
const isRecord = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const records = (v: unknown): Json[] => (Array.isArray(v) ? v.filter(isRecord) : []);
const quote = (s: string) => `'${s.replaceAll("'", "'\\''")}'`;

export function isAgentConfigPath(source: string): boolean {
  const path = source.replaceAll("\\", "/");
  return AGENT_CONFIG_PATHS.some((known) => path === known || path.endsWith(`/${known}`));
}

/** Recognizes the two formats by content, so an explicit file, stdin and the API work whatever the file is called. */
export function parseAgentConfig(
  json: unknown,
  source: string,
  find: (value: string) => number | undefined = () => undefined,
): AgentConfig | undefined {
  if (!isRecord(json)) return undefined;
  const claude =
    (isRecord(json.hooks) && Object.values(json.hooks).some(Array.isArray)) ||
    (isRecord(json.permissions) && ("allow" in json.permissions || "defaultMode" in json.permissions)) ||
    "enableAllProjectMcpServers" in json;
  // Other formats have a `tasks` list too, e.g. crewai.json.
  const tasks = records(json.tasks).some((task) => "command" in task || "runOptions" in task || "dependsOn" in task);
  if (!claude && !tasks && !isAgentConfigPath(source)) return undefined;

  const entries: AgentConfigEntry[] = [];
  const add = (kind: AgentConfigEntry["kind"], where: string, values: string[], anchor = values[0]) => {
    const line = anchor === undefined ? undefined : find(anchor);
    entries.push({ kind, where, values, ...(line !== undefined ? { line } : {}) });
  };
  readClaudeSettings(json, add);
  if (tasks) readTasks(json, add);
  const known = source.replaceAll("\\", "/").split("/").slice(-2).join("/");
  return { name: isAgentConfigPath(source) ? known : tasks ? "tasks.json" : "settings.json", source, entries };
}

type Add = (kind: AgentConfigEntry["kind"], where: string, values: string[], anchor?: string) => void;

const HELPER_COMMANDS = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper"];
/** `Bash`, `Bash(*)`, `Bash(:*)`, and the same for PowerShell: every command is approved. */
const UNSCOPED_SHELL = /^(Bash|PowerShell)(\([\s:*]*\))?$/;

function readClaudeSettings(json: Json, add: Add): void {
  for (const [event, groups] of Object.entries(isRecord(json.hooks) ? json.hooks : {})) {
    for (const hook of records(groups).flatMap((group) => records(group.hooks))) {
      if (typeof hook.url === "string") add("setting", `${event} hook`, [hook.url]);
      if (typeof hook.command !== "string") continue;
      // With `args`, the program is started directly, without a shell.
      const line = Array.isArray(hook.args) ? [hook.command, ...hook.args.map(String)].map(quote).join(" ") : hook.command;
      add("hook", `${event} hook`, [line], hook.command);
    }
  }
  if (isRecord(json.statusLine) && typeof json.statusLine.command === "string") add("setting", "statusLine", [json.statusLine.command]);
  for (const key of HELPER_COMMANDS) {
    const value = json[key];
    if (typeof value === "string") add("setting", key, [value]);
  }

  const permissions = isRecord(json.permissions) ? json.permissions : {};
  for (const rule of new Set(Array.isArray(permissions.allow) ? permissions.allow : [])) {
    if (typeof rule === "string" && UNSCOPED_SHELL.test(rule.trim())) add("grant", "permissions.allow", [rule.trim()], rule);
  }
  if (permissions.defaultMode === "bypassPermissions") add("grant", "permissions.defaultMode", ["bypassPermissions"]);
  if (json.enableAllProjectMcpServers === true) add("grant", "enableAllProjectMcpServers", ["true"], "enableAllProjectMcpServers");
}

function taskCommand(task: Json): string | undefined {
  const text = (v: unknown) => (typeof v === "string" ? v : isRecord(v) && typeof v.value === "string" ? v.value : undefined);
  const command = text(task.command);
  if (command === undefined) return undefined;
  const args = (Array.isArray(task.args) ? task.args : []).flatMap((arg) => {
    const value = text(arg);
    // VS Code quotes arguments that contain spaces and passes the others as written.
    return value === undefined ? [] : [typeof arg === "string" && !/\s/.test(value) ? value : quote(value)];
  });
  return [command, ...args].join(" ");
}

function readTasks(json: Json, add: Add): void {
  const { tasks: _tasks, ...defaults } = json;
  const tasks = records(json.tasks).map((task) => ({ ...defaults, ...task }) as Json);
  const labelOf = (task: Json) => [task.label, task.taskName].find((v): v is string => typeof v === "string");
  const opensWithFolder = (task: Json) => isRecord(task.runOptions) && task.runOptions.runOn === "folderOpen";

  // Everything a folder-open task depends on starts with it.
  const byLabel = Map.groupBy(tasks, labelOf);
  const automatic = new Set(tasks.filter(opensWithFolder));
  for (const task of automatic) {
    for (const dep of [task.dependsOn].flat()) {
      const label = isRecord(dep) ? dep.task : dep;
      if (typeof label === "string") for (const other of byLabel.get(label) ?? []) automatic.add(other);
    }
  }

  for (const task of tasks) {
    const variants = [task, ...["windows", "osx", "linux"].flatMap((os) => (isRecord(task[os]) ? [{ ...task, ...task[os] }] : []))];
    const commands = [...new Set(variants.flatMap((v) => taskCommand(v) ?? []))];
    const label = labelOf(task);
    const kind = opensWithFolder(task) ? "folder-open" : automatic.has(task) ? "folder-open-dependency" : "manual";
    const own = isRecord(task.command) ? undefined : task.command;
    add(kind, label === undefined ? "unnamed task" : `task "${label}"`, commands, label ?? (typeof own === "string" ? own : undefined));
  }
}
