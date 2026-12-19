/**
 * OWASP taxonomies that toolsentry rules map to (TS-04).
 *
 * The IDs and titles are data, kept here in one place so that a renamed or
 * renumbered entry (the OWASP MCP Top 10 is still in beta) is a one-line
 * change to this table, not an edit to rule logic. Rules reference IDs only;
 * `tests/owasp.test.ts` checks that every referenced ID exists here.
 *
 * Primary sources (read 2026-12-19):
 * - OWASP MCP Top 10 (beta per its roadmap): https://owasp.org/www-project-mcp-top-10/
 * - OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/top-10-for-agentic-applications-2026/
 * - OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
 */

export type OwaspTaxonomy = "mcp" | "asi" | "llm";

export interface OwaspCatalogEntry {
  readonly name: string;
  readonly url: string;
  /** `beta` marks a list whose IDs may still change. */
  readonly status: "beta" | "final";
  readonly entries: Readonly<Record<string, string>>;
}

/**
 * Which OWASP entries a rule maps to. Every detection rule (`RULES`) maps to at
 * least one ASI entry; POLICY-01, which audits the policy file, maps to none.
 */
export interface OwaspMapping {
  readonly mcp?: readonly string[];
  readonly asi: readonly string[];
  readonly llm?: readonly string[];
}

export const OWASP_CATALOG: Readonly<Record<OwaspTaxonomy, OwaspCatalogEntry>> = {
  mcp: {
    name: "OWASP MCP Top 10",
    url: "https://owasp.org/www-project-mcp-top-10/",
    status: "beta",
    entries: {
      "MCP01:2025": "Token Mismanagement & Secret Exposure",
      "MCP02:2025": "Privilege Escalation via Scope Creep",
      "MCP03:2025": "Tool Poisoning",
      "MCP04:2025": "Software Supply Chain Attacks & Dependency Tampering",
      "MCP05:2025": "Command Injection & Execution",
      "MCP06:2025": "Prompt Injection via Contextual Payloads",
      "MCP07:2025": "Insufficient Authentication & Authorization",
      "MCP08:2025": "Lack of Audit and Telemetry",
      "MCP09:2025": "Shadow MCP Servers",
      "MCP10:2025": "Context Injection & Over-Sharing",
    },
  },
  asi: {
    name: "OWASP Top 10 for Agentic Applications 2026",
    url: "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
    status: "final",
    entries: {
      ASI01: "Agent Goal Hijack",
      ASI02: "Tool Misuse and Exploitation",
      ASI03: "Identity and Privilege Abuse",
      ASI04: "Agentic Supply Chain Vulnerabilities",
      ASI05: "Unexpected Code Execution (RCE)",
      ASI06: "Memory & Context Poisoning",
      ASI07: "Insecure Inter-Agent Communication",
      ASI08: "Cascading Failures",
      ASI09: "Human-Agent Trust Exploitation",
      ASI10: "Rogue Agents",
    },
  },
  llm: {
    name: "OWASP Top 10 for LLM Applications 2025",
    url: "https://genai.owasp.org/llm-top-10/",
    status: "final",
    entries: {
      "LLM01:2025": "Prompt Injection",
      "LLM02:2025": "Sensitive Information Disclosure",
      "LLM03:2025": "Supply Chain",
      "LLM04:2025": "Data and Model Poisoning",
      "LLM05:2025": "Improper Output Handling",
      "LLM06:2025": "Excessive Agency",
      "LLM07:2025": "System Prompt Leakage",
      "LLM08:2025": "Vector and Embedding Weaknesses",
      "LLM09:2025": "Misinformation",
      "LLM10:2025": "Unbounded Consumption",
    },
  },
};

const TAXONOMY_ORDER: readonly OwaspTaxonomy[] = ["mcp", "asi", "llm"];

/** All mapped IDs in a stable order: MCP, then ASI, then LLM. */
export function owaspIds(mapping: OwaspMapping): string[] {
  return TAXONOMY_ORDER.flatMap((taxonomy) => mapping[taxonomy] ?? []);
}

/** `"ASI02 Tool Misuse and Exploitation"`-style labels, for help text. */
export function owaspLabels(mapping: OwaspMapping): string[] {
  return TAXONOMY_ORDER.flatMap((taxonomy) =>
    (mapping[taxonomy] ?? []).map((id) => {
      const title = OWASP_CATALOG[taxonomy].entries[id];
      return title === undefined ? id : `${id} ${title}`;
    }),
  );
}
