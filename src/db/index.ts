/**
 * SQLite connection + Drizzle wiring for the chassis.
 *
 * Uses Node's built-in `node:sqlite` module via `drizzle-orm/node-sqlite`.
 * Node 26.11 introduces an async-capable `Database` class alongside the
 * original `DatabaseSync`; we prefer `Database` when present and fall back
 * to `DatabaseSync` so this keeps working on earlier Node 26 patch releases.
 *
 * Boots with "zero config": the configured `DATA_DIR` is created
 * automatically if missing, and the `events` audit table is created on
 * first connect if it doesn't already exist.
 */
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import * as sqlite from "node:sqlite";
import { drizzle, type NodeSQLiteDatabase } from "drizzle-orm/node-sqlite";
import { config } from "../config.js";

// `Database` does not exist in @types/node yet; fall back to `DatabaseSync`
// (the only class the current type declarations know about) at both the
// type and runtime level.
const SqliteCtor: typeof sqlite.DatabaseSync =
  (sqlite as unknown as { Database?: typeof sqlite.DatabaseSync }).Database ?? sqlite.DatabaseSync;

export interface Database {
  readonly db: NodeSQLiteDatabase;
  readonly path: string;
  close(): void;
}

/**
 * Opens (creating if necessary) the SQLite database file under `DATA_DIR`
 * and returns a Drizzle-wrapped handle with the schema initialized.
 */
export function createDatabase(dataDir: string = config.DATA_DIR): Database {
  mkdirSync(dataDir, { recursive: true });
  const path = join(dataDir, "app.db");

  const client = new SqliteCtor(path);
  client.exec("PRAGMA journal_mode = WAL;");
  client.exec(`
    CREATE TABLE IF NOT EXISTS events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      type TEXT NOT NULL,
      payload TEXT,
      created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
  `);

  const db = drizzle({ client });

  return {
    db,
    path,
    close: () => client.close(),
  };
}
