/**
 * Static network-exposure checks behind MCP-09: does a server's config make it
 * listen on every network interface?
 *
 * Pure string analysis: nothing is resolved, opened or contacted. Every value
 * is cut to `MAX_VALUE` characters and every regex is anchored or bounded, so
 * the cost stays linear in the size of the config.
 */
import type { DiscoveredServer } from "./discovery.js";

const MAX_VALUE = 2048;
const MAX_NAME = 64;
/** Stands in for an unresolvable `${VAR}`; never a valid host, accepted as a port. */
const UNKNOWN = "X";

// ---------------------------------------------------------------- values

/** `${VAR:-default}` becomes its default; any other reference becomes UNKNOWN. */
function resolveRefs(value: string): string {
  const text = value.slice(0, MAX_VALUE).trim().replace(/^["']|["']$/g, "");
  if (!/[${%]/.test(text)) return text;
  return text
    .replace(/\$\{[A-Za-z_]\w{0,63}:-([^${}]{0,255})\}/g, "$1")
    .replace(/\$\{[^${}]{1,128}\}|\$[A-Za-z_]\w{0,63}|\{\{[^{}]{1,128}\}\}|%[A-Za-z_]\w{0,63}%/g, UNKNOWN);
}

/** Canonical form of an IP literal (`0:0:0:0:0:0:0:0` → `::`), lower-cased hostname otherwise. */
function canonicalHost(raw: string): string {
  const host = raw.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host.includes(":") && !/^[0-9a-fx]+(\.[0-9a-fx]+){1,3}$/.test(host)) return host;
  try {
    return new URL(`http://${host.includes(":") ? `[${host}]` : host}/`).hostname.replace(/^\[|\]$/g, "");
  } catch {
    return host;
  }
}

/** `0.0.0.0` in any spelling the URL parser accepts (`0.0`, `0x0.0.0.0`), without the cost of parsing a URL. */
const ZERO_IPV4 = /^(?:0+|0x0*)(?:\.(?:0+|0x0*)){1,3}$/i;
/** The only characters in a spelling of `::` or `::ffff:0.0.0.0`. */
const ZERO_IPV6 = /^[0fx:.[\]]+$/i;

function isWildcardIp(host: string): boolean {
  if (!host.includes(":")) return ZERO_IPV4.test(host.replace(/^\[|\]$/g, ""));
  return host === "::" || (ZERO_IPV6.test(host) && ["::", "::ffff:0:0"].includes(canonicalHost(host)));
}

function isLoopback(host: string): boolean {
  const canonical = canonicalHost(host);
  return canonical === "localhost" || canonical === "::1" || /^(127\.|::ffff:7f[0-9a-f]{2}:)/.test(canonical);
}

interface Address {
  readonly scheme?: string;
  readonly host: string;
  readonly port?: string;
}

/** Splits `host`, `host:port`, `[v6]:port`, bare IPv6 or a URL. CIDR ranges are not addresses. */
function parseAddress(piece: string): Address | undefined {
  const scheme = /^([a-z][a-z0-9+.-]{0,30}):\/\//i.exec(piece);
  let rest = scheme ? piece.slice(scheme[0].length) : piece;
  if (!scheme && /\/\d{1,3}$/.test(rest)) return undefined;
  rest = rest.split(/[/?#]/, 1)[0]!;
  rest = rest.slice(rest.lastIndexOf("@") + 1);
  const withScheme = scheme ? { scheme: scheme[1]!.toLowerCase() } : {};
  const colons = rest.split(":").length - 1;
  if (!rest.startsWith("[") && colons > 1) return { ...withScheme, host: rest };
  const m = /^(\[[^[\]]*\]|[^:[\]]*)(?::([\dX*]{1,16}))?$/.exec(rest);
  if (!m) return undefined;
  return { ...withScheme, host: m[1]!, ...(m[2] !== undefined ? { port: m[2] } : {}) };
}

// ---------------------------------------------------------------- names

/** Settings that list who may connect, not where the server listens. */
const ACCESS_LIST_WORDS = new Set(["allow", "allowed", "trust", "trusted", "cors", "origin", "origins", "deny", "block", "blocked", "exclude"]);
/** `<word>_HOST` names a service the server connects to, not its own address. */
const CLIENT_WORDS = new Set([
  "db", "database", "sql", "mysql", "mariadb", "postgres", "postgresql", "pg", "redis", "valkey", "mongo", "mongodb",
  "elastic", "elasticsearch", "opensearch", "clickhouse", "kafka", "rabbitmq", "amqp", "smtp", "imap", "mail", "ldap",
  "ollama", "qdrant", "milvus", "weaviate", "chroma", "neo4j", "memcached", "influx", "minio", "docker",
  "remote", "upstream", "target", "backend",
]);

type NameKind = "listen" | "host";

/** Classifies a flag or variable name as a listen-address setting. */
function listenSetting(name: string): NameKind | undefined {
  if (name.length > MAX_NAME) return undefined;
  const words = name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (words.some((w) => ACCESS_LIST_WORDS.has(w))) return undefined;
  if (words.some((w) => w.startsWith("bind") || w.startsWith("listen"))) return "listen";
  if (words.some((w) => CLIENT_WORDS.has(w))) return undefined;
  const last = words.at(-1) ?? "";
  if (["addr", "address", "urls"].includes(last)) return "listen";
  return ["host", "hostname", "interface", "iface", "ip"].includes(last) ? "host" : undefined;
}

/** The wildcard address in the value of a listen setting, for display. */
function wildcardIn(value: string, kind: NameKind): string | undefined {
  for (const piece of resolveRefs(value).split(/[,;\s]+/)) {
    const address = piece ? parseAddress(piece) : undefined;
    if (!address) continue;
    if (isWildcardIp(address.host)) return canonicalHost(address.host);
    if (address.host === "*" || address.host === "+") return address.host;
    if (address.host === "" && address.port !== undefined && kind === "listen") return `:${address.port}`; // Go-style ":8080"
  }
  return undefined;
}

/** Cheap first look, run on every word: zeros joined by dots, `::` or `0:0`, or a reference that may resolve to one. */
const MAY_BE_WILDCARD = /(?:^|[^\w.])(?:0x?0*\.){1,3}0x?0*(?![\w.])|::|0:0|[$%{]/i;

/** A literal `0.0.0.0` / `::` address whose meaning doesn't come from a setting name. */
function literalWildcard(value: string): (Address & { shown: string }) | undefined {
  if (!MAY_BE_WILDCARD.test(value.slice(0, MAX_VALUE))) return undefined;
  const address = parseAddress(resolveRefs(value));
  return address && isWildcardIp(address.host) ? { ...address, shown: canonicalHost(address.host) } : undefined;
}

// ---------------------------------------------------------------- command line

const programName = (token: string): string =>
  (token.split(/[\\/]/).at(-1) ?? "").toLowerCase().replace(/\.(cmd|exe|bat)$/, "");

/** Drops one quote at each end; most words have none, so the regex rarely runs. */
const unquote = (word: string): string => (word.includes('"') || word.includes("'") ? word.replace(/^["']|["']$/g, "") : word);

/** Command plus args, with `sh -c "<script>"` scripts split into words. */
function commandTokens(server: DiscoveredServer): string[] {
  const args = server.args.flatMap((arg, i) =>
    i > 0 && /^(-[a-z]{0,4}c|\/c|-command)$/i.test(server.args[i - 1]!) && /\s/.test(arg)
      ? arg.split(/[\s;&|]+/).filter(Boolean).map(unquote)
      : [arg],
  );
  return [server.command ?? "", ...args];
}

const ASSIGNMENT = /^([A-Za-z_]\w{0,63})=/;

function assignment(token: string): [name: string, value: string] | undefined {
  if (!token.includes("=")) return undefined;
  const m = ASSIGNMENT.exec(token);
  return m ? [m[1]!, token.slice(m[0].length)] : undefined;
}

function envExposure(name: string, value: string): string[] {
  const kind = listenSetting(name);
  const wildcard = kind && wildcardIn(value, kind);
  return wildcard ? [`env \`${name}\` binds to \`${wildcard}\``] : [];
}

function argExposures(tokens: readonly string[]): string[] {
  const out: string[] = [];
  let afterFlag = false; // the previous token was a flag that may own this one
  tokens.forEach((token, i) => {
    const ownedByFlag = afterFlag;
    afterFlag = false;
    if (token.startsWith("-")) {
      const eq = token.indexOf("=");
      const name = eq > 0 ? token.slice(0, eq) : token;
      afterFlag = eq < 0;
      if (name.length > MAX_NAME || !/^--?[A-Za-z][\w.-]*$/.test(name)) return;
      const value = eq > 0 ? token.slice(eq + 1) : tokens[i + 1];
      if (value === undefined || (eq < 0 && value.startsWith("-"))) return;
      const kind = listenSetting(name);
      // `-b`, `-H`, `-h`, `-S` … differ per tool, but an all-interfaces address after one is a bind.
      const wildcard = kind ? wildcardIn(value, kind) : /^-[A-Za-z]$/.test(name) ? literalWildcard(value)?.shown : undefined;
      if (wildcard) out.push(`argument \`${name}\` binds to \`${wildcard}\``);
      return;
    }
    const assigned = assignment(token);
    if (assigned) {
      out.push(...envExposure(...assigned));
      return;
    }
    if (ownedByFlag) return;
    // `manage.py runserver 0.0.0.0:8000`, `mcp-remote http://0.0.0.0:3000/mcp`
    const literal = literalWildcard(token);
    if (!literal) return;
    if (literal.scheme ? /^(https?|wss?)$/.test(literal.scheme) : literal.port !== undefined) {
      out.push(`argument #${i + 1} uses the all-interfaces address \`${literal.shown}\``);
    }
  });
  return out;
}

// ---------------------------------------------------------------- containers

interface ContainerRun {
  readonly publish: string[];
  readonly publishAll: boolean;
  readonly hostNetwork: boolean;
  readonly env: Array<[name: string, value: string]>;
  /** Everything after the image: the container's own command line. */
  readonly inner: string[];
}

const BOOLEAN_LONG = new Set([
  "--detach", "--init", "--interactive", "--no-healthcheck", "--oom-kill-disable", "--privileged", "--publish-all",
  "--quiet", "--read-only", "--replace", "--rm", "--sig-proxy", "--disable-content-trust", "--tty", "--use-api-socket",
]);
const BOOLEAN_SHORT = "ditqP";

/** Parses `docker run` options up to the image. Unknown long options are assumed to take a value. */
function parseContainerRun(tokens: readonly string[]): ContainerRun {
  const publish: string[] = [];
  const env: Array<[string, string]> = [];
  let publishAll = false;
  let hostNetwork = false;
  const option = (name: string, value: string) => {
    if (name === "-p" || name === "--publish") publish.push(value);
    else if (name === "-e" || name === "--env") {
      const assigned = assignment(value);
      if (assigned) env.push(assigned);
    } else if (name === "--network" || name === "--net") hostNetwork ||= value === "host";
  };
  let i = 0;
  for (; i < tokens.length; i++) {
    const token = tokens[i]!;
    if (!token.startsWith("-")) break; // the image
    if (token.startsWith("--")) {
      const eq = token.indexOf("=");
      const name = eq > 0 ? token.slice(0, eq) : token;
      if (BOOLEAN_LONG.has(name)) {
        if (name === "--publish-all") publishAll = eq < 0 || token.slice(eq + 1) !== "false";
      } else option(name, eq > 0 ? token.slice(eq + 1) : (tokens[++i] ?? ""));
      continue;
    }
    // Short cluster: `-it`, `-p8080:80`, `-dp 8080:80`
    for (let c = 1; c < token.length; c++) {
      if (BOOLEAN_SHORT.includes(token[c]!)) {
        if (token[c] === "P") publishAll = true;
        continue;
      }
      const glued = token.slice(c + 1).replace(/^=/, "");
      option(`-${token[c]}`, glued || (tokens[++i] ?? ""));
      break;
    }
  }
  return { publish, publishAll, hostNetwork, env, inner: tokens.slice(i + 1) };
}

/** `-p [host:]hostPort:containerPort`: exposed unless the host part is loopback (or unknown). */
function publishExposure(spec: string): string | undefined {
  const value = resolveRefs(spec).replace(/\/(tcp|udp|sctp)$/i, "");
  if (value === "" || value === UNKNOWN) return undefined;
  const v6 = /^(\[[^[\]]*\]):/.exec(value);
  const parts = value.split(":");
  const host = v6 ? v6[1]! : parts.length > 2 ? parts.slice(0, -2).join(":") : undefined;
  if (host !== undefined && (host.includes(UNKNOWN) || isLoopback(host))) return undefined;
  // Quote the value only when it looks like a port mapping, so a misplaced secret is never echoed.
  const shown = /^[\d.:[\]-]{1,64}$/.test(spec) ? ` \`-p ${spec}\`` : " a port";
  return host === undefined || host === "" || isWildcardIp(host)
    ? `container publishes${shown} on all interfaces`
    : `container publishes${shown} on a non-loopback address`;
}

const WRAPPERS = new Set(["sudo", "env", "exec", "cmd", "sh", "bash", "zsh", "dash", "powershell", "pwsh", "/c"]);

/** Tokens after `docker`/`podman`, when that is the program being launched. */
function containerCli(tokens: readonly string[]): string[] | undefined {
  const start = tokens.findIndex((t) => !(t.startsWith("-") || t.toLowerCase() === "/c" || ASSIGNMENT.test(t) || WRAPPERS.has(programName(t))));
  if (start < 0 || !["docker", "podman", "nerdctl"].includes(programName(tokens[start]!))) return undefined;
  const rest = tokens.slice(start + 1);
  return rest[0] === "mcp" ? undefined : rest; // `docker mcp gateway run` runs on the host
}

/**
 * Every way this server's config exposes it beyond the local machine, as short
 * phrases that name the setting and the address, never any other value.
 */
export function networkExposures(server: DiscoveredServer): string[] {
  const found = new Set<string>();
  const add = (items: string[]) => items.forEach((item) => found.add(item));

  if (server.url) {
    const literal = literalWildcard(server.url);
    if (literal) found.add(`server URL uses the all-interfaces address \`${literal.shown}\``);
  }

  const tokens = commandTokens(server);
  const container = containerCli(tokens);
  if (!container) {
    add(Object.entries(server.env).flatMap(([name, value]) => envExposure(name, value)));
    add(argExposures(tokens.slice(1)));
    return [...found];
  }

  // Inside a container, 0.0.0.0 is normal: what matters is which host address the port is published on.
  const run = container.indexOf("run");
  if (run < 0) return [...found];
  const parsed = parseContainerRun(container.slice(run + 1));
  if (parsed.hostNetwork) {
    // Host networking ignores -p, and the container's bind address is the host's.
    add(parsed.env.flatMap(([name, value]) => envExposure(name, value)));
    add(argExposures(parsed.inner));
    return [...found];
  }
  if (parsed.publishAll) found.add("container publishes every exposed port on all interfaces (`-P`)");
  for (const spec of parsed.publish) {
    const exposure = publishExposure(spec);
    if (exposure) found.add(exposure);
  }
  return [...found];
}
