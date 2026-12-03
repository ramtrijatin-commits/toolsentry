/**
 * Drizzle schema for the open-core chassis.
 *
 * Kept deliberately small: a single `events` table used as an append-only
 * audit log for anything the core engine or API does. `ee/` extensions may
 * read from this table but must never be required for `src/` to boot.
 */
import { sql } from "drizzle-orm";
import { sqliteTable, text, integer } from "drizzle-orm/sqlite-core";

export const events = sqliteTable("events", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  type: text("type").notNull(),
  /** JSON-encoded payload. Never store raw secrets or tokens here. */
  payload: text("payload"),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
});

export type EventRow = typeof events.$inferSelect;
export type NewEventRow = typeof events.$inferInsert;
