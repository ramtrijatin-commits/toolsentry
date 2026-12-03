/**
 * Core domain engine (open-source).
 *
 * This is a clean placeholder: swap `execute()`'s body for real domain
 * logic. `ee/` may extend behavior by injecting a richer engine at startup
 * (see `src/cli/index.ts`), but `src/` must never import from `ee/` to do
 * so — dependency injection only.
 */
import { z } from "zod";
import type { Database } from "../db/index.js";
import { events } from "../db/schema.js";

export const executeInputSchema = z.object({
  input: z.string().min(1, "input must not be empty"),
});

export type ExecuteInput = z.infer<typeof executeInputSchema>;

export interface ExecuteResult {
  readonly ok: true;
  readonly output: string;
  readonly receivedAt: string;
}

export interface HealthStatus {
  readonly healthy: boolean;
  readonly checkedAt: string;
}

export class Engine {
  constructor(private readonly database?: Database) {}

  /** Lightweight self-check; extend with real dependency checks as needed. */
  healthCheck(): HealthStatus {
    return {
      healthy: true,
      checkedAt: new Date().toISOString(),
    };
  }

  /**
   * Placeholder domain operation. Validates input, records an audit event
   * (best-effort, when a database handle is available), and echoes a
   * result shape real implementations can build on.
   */
  async execute(input: ExecuteInput): Promise<ExecuteResult> {
    const parsed = executeInputSchema.parse(input);
    const result: ExecuteResult = {
      ok: true,
      output: `processed: ${parsed.input}`,
      receivedAt: new Date().toISOString(),
    };

    if (this.database) {
      await this.database.db.insert(events).values({
        type: "engine.execute",
        payload: JSON.stringify({ inputLength: parsed.input.length }),
      });
    }

    return result;
  }
}
