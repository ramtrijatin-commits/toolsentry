/**
 * Drizzle schema: one row per scan, plus the findings it produced.
 *
 * Findings store only redacted detail text (see `redact()` in
 * `src/core/rules.ts`) — raw secrets must never reach this database.
 */
import { sql } from "drizzle-orm";
import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const scans = sqliteTable("scans", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  /** Scanned path, or a label such as `inline` / `stdin`. */
  target: text("target").notNull(),
  score: integer("score").notNull(),
  grade: text("grade").notNull(),
  criticalCount: integer("critical_count").notNull().default(0),
  highCount: integer("high_count").notNull().default(0),
  mediumCount: integer("medium_count").notNull().default(0),
  lowCount: integer("low_count").notNull().default(0),
  createdAt: text("created_at")
    .notNull()
    .default(sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`),
});

export const findings = sqliteTable("findings", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  scanId: integer("scan_id")
    .notNull()
    .references(() => scans.id, { onDelete: "cascade" }),
  ruleId: text("rule_id").notNull(),
  severity: text("severity").notNull(),
  serverName: text("server_name").notNull(),
  title: text("title").notNull(),
  detail: text("detail").notNull(),
  remediation: text("remediation").notNull(),
});

export type ScanRow = typeof scans.$inferSelect;
export type NewScanRow = typeof scans.$inferInsert;
export type FindingRow = typeof findings.$inferSelect;
export type NewFindingRow = typeof findings.$inferInsert;
