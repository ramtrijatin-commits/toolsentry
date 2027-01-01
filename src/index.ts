/**
 * Public library entrypoint (open-source). Re-exports the pieces that are
 * useful to consume programmatically, e.g. from `ee/` feature loaders.
 */
export { ConfigError, getConfig, loadConfig, type AppConfig } from "./config.js";
export { AGENT_CONFIG_PATHS, type AgentConfig } from "./core/agent-config.js";
export { AI_AGENT_ACTIONS, type Workflow } from "./core/workflows.js";
export {
  discover,
  discoverFromJson,
  discoverFromText,
  createExcluder,
  excludePatternSchema,
  KNOWN_CONFIG_PATHS,
  type DiscoveredInventory,
  type DiscoveredServer,
  type ToolDefinition,
  type Transport,
} from "./core/discovery.js";
export { isInstructionPath } from "./core/instruction-files.js";
export { type InstructionFile } from "./core/instructions.js";
export { RULES, getRule, runRules, redact, type Finding, type Rule, type ScanNote, type Severity } from "./core/rules.js";
export { OWASP_CATALOG, owaspIds, owaspLabels, type OwaspMapping, type OwaspTaxonomy } from "./core/owasp.js";
export { score, gradeFor, exceedsThreshold, toSarif, type Grade, type ScoreResult, type SeverityCounts } from "./core/scorer.js";
export {
  CONFIG_FILENAME,
  policyConfigSchema,
  ruleOverrideSchema,
  parsePolicyConfig,
  loadPolicyConfig,
  resolvePolicy,
  policyWarnings,
  PolicyConfigError,
  type PolicyConfig,
  type RuleOverride,
  type EffectivePolicy,
  type LoadedPolicyConfig,
} from "./core/policy-config.js";
export {
  Engine,
  scanInputSchema,
  type ScanInput,
  type ScanOptions,
  type ScanResult,
  type ScanSummary,
} from "./core/engine.js";
export { createDatabase, type Database } from "./db/index.js";
export { scans, findings, type ScanRow, type FindingRow } from "./db/schema.js";
export { createApp, type App, type CreateAppOptions } from "./api/server.js";
export { VERSION } from "./version.js";
