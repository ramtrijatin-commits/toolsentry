/**
 * SQLite connection + Drizzle wiring for toolsentry scan history.
 *
 * Uses Node's built-in `node:sqlite` module via `drizzle-orm/node-sqlite`.
 * Node 26.11 introduces an async-capable `Database` class alongside the
 * original `DatabaseSync`; we prefer `Database` when present and fall back
 * to `DatabaseSync`, which is all that Node 24 has. The engines floor
 * (24.15.0 / 26.0.0) is the first release whose `node:sqlite` no longer prints
 * an ExperimentalWarning on use; drizzle also needs
 * `StatementSync.setReturnArrays` (22.16.0 / 24.0.0+). CI tests the floor.
 *
 * Boots with "zero config": the configured `DATA_DIR` (by default a per-user
 * directory outside the scanned project, see `defaultDataDir`) is created
 * automatically if missing, and the `scans` / `findings` tables are
 * created on first connect if they don't already exist.
 */
import { existsSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import * as sqlite from "node:sqlite";
import { drizzle, type NodeSQLiteDatabase } from "drizzle-orm/node-sqlite";
import { getConfig } from "../config.js";

// `Database` does not exist in @types/node yet; fall back to `DatabaseSync`
// (the only class the current type declarations know about) at both the
// type and runtime level.
const SqliteCtor: typeof sqlite.DatabaseSync =
  (sqlite as unknown as { Database?: typeof sqlite.DatabaseSync }).Database ?? sqlite.DatabaseSync;

export interface Database {
  readonly db: NodeSQLiteDatabase;
  readonly path: string;
  /** True when this call created the database file. */
  readonly created: boolean;
  close(): void;
}

/**
 * Opens (creating if necessary) the SQLite database file under `DATA_DIR`
 * and returns a Drizzle-wrapped handle with the schema initialized.
 */
export function createDatabase(dataDir: string = getConfig().DATA_DIR): Database {
  mkdirSync(dataDir, { recursive: true });
  const path = join(dataDir, "app.db");
  const created = !existsSync(path);

  const client = new SqliteCtor(path);
  client.exec("PRAGMA journal_mode = WAL;");
  client.exec("PRAGMA foreign_keys = ON;");
  client.exec(`
    CREATE TABLE IF NOT EXISTS scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      target TEXT NOT NULL,
      score INTEGER NOT NULL,
      grade TEXT NOT NULL,
      critical_count INTEGER NOT NULL DEFAULT 0,
      high_count INTEGER NOT NULL DEFAULT 0,
      medium_count INTEGER NOT NULL DEFAULT 0,
      low_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE TABLE IF NOT EXISTS findings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      rule_id TEXT NOT NULL,
      severity TEXT NOT NULL,
      server_name TEXT NOT NULL,
      title TEXT NOT NULL,
      detail TEXT NOT NULL,
      remediation TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS findings_scan_id_idx ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS scans_created_at_idx ON scans(created_at);
  `);

  const db = drizzle({ client });

  return {
    db,
    path,
    created,
    close: () => client.close(),
  };
}
