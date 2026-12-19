/**
 * `toolsentry start` helpers: where to listen, what the settings are, and
 * one-line messages for listen errors (never a Node stack trace).
 */
import { DEFAULT_HOST, DEFAULT_PORT, HOST_RULE, LOG_LEVELS, parseHost, parsePort, PORT_RULE, type AppConfig } from "../config.js";

export const START_SETTINGS_HELP = `
Settings (a flag beats its environment variable; a .env file in the directory
you start in is read too, but variables already set in the environment win):
  --port <n>      PORT       port to listen on, 1-65535 (default: ${DEFAULT_PORT})
  --host <addr>   HOST       address to listen on (default: ${DEFAULT_HOST}, this machine
                             only; 0.0.0.0 accepts connections from other machines,
                             and the API has no authentication)
                  DATA_DIR   where scan history (app.db) is kept (default:
                             $XDG_DATA_HOME/toolsentry or ~/.local/share/toolsentry;
                             %LOCALAPPDATA%\\toolsentry on Windows)
                  SCAN_ROOT  the only directory POST /v1/scan {"path"} may read
                             (default: the directory you start in)
                  LOG_LEVEL  ${LOG_LEVELS.join(" | ")} (default: info)

Examples:
  toolsentry start --port 9090
  PORT=9090 HOST=0.0.0.0 toolsentry start`;

/**
 * True when listening on `host` accepts connections from this machine only.
 * (Not `isLoopbackHost` from the rules: for a URL, `0.0.0.0` means "this
 * machine", but as a listen address it means every interface.)
 */
export function listensLocallyOnly(host: string): boolean {
  const h = host.toLowerCase();
  return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

/** `http://host:port`, with IPv6 addresses in brackets. */
export function serverUrl(host: string, port: number): string {
  return `http://${host.includes(":") ? `[${host}]` : host}:${port}`;
}

/** A listen error as one line: what went wrong, and how to fix it. Never a stack trace. */
export function listenErrorMessage(err: NodeJS.ErrnoException, host: string, port: number): string {
  const other = port === 65535 ? port - 1 : port + 1;
  switch (err.code) {
    case "EADDRINUSE":
      return `port ${port} on ${host} is already in use. Stop the program using it, or choose another port: --port ${other} or PORT=${other}.`;
    case "EACCES":
      return `not allowed to listen on port ${port} on ${host} (ports below 1024 usually need extra privileges). Choose another port: --port ${port < 1024 ? DEFAULT_PORT : other} or PORT=${port < 1024 ? DEFAULT_PORT : other}.`;
    case "EADDRNOTAVAIL":
      return `can't listen on ${host}: that address doesn't belong to this machine. Use --host ${DEFAULT_HOST} (this machine only) or --host 0.0.0.0 (all interfaces).`;
    case "ENOTFOUND":
    case "EAI_AGAIN":
      return `can't resolve the host name ${JSON.stringify(host)}. Use an IP address, e.g. --host ${DEFAULT_HOST}.`;
    default:
      return `could not start the server on ${serverUrl(host, port)} (${err.code ?? "unknown error"}).`;
  }
}

/** Quotes a flag value for an error message, shortened so a huge value can't flood stderr. */
function quoteFlag(value: string): string {
  return JSON.stringify(value.length > 80 ? `${value.slice(0, 77)}...` : value);
}

/** `--port` / `--host` beat `PORT` / `HOST` (already validated in `config`). */
export function resolveListenAddress(
  flags: { port?: string | undefined; host?: string | undefined },
  config: Pick<AppConfig, "PORT" | "HOST">,
): { host: string; port: number } | { error: string } {
  const port = flags.port === undefined ? config.PORT : parsePort(flags.port);
  if (port === undefined) return { error: `--port ${PORT_RULE} (got ${quoteFlag(flags.port!)})` };
  const host = flags.host === undefined ? config.HOST : parseHost(flags.host);
  if (host === undefined) return { error: `--host ${HOST_RULE} (got ${quoteFlag(flags.host!)})` };
  return { host, port };
}
