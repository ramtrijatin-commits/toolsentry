/**
 * Detection benchmark: scans a labelled corpus and works out precision, recall
 * and false-positive rate per rule. Offline and deterministic: the report holds
 * no dates, timings or versions, so the same corpus and rules give the same bytes.
 *
 * `corpus/<rule>.yml` holds the samples aimed at one rule. Labels say what is
 * true of the sample, not what toolsentry reports, so misses stay visible.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";
import { z } from "zod";
import { Engine } from "../src/core/engine.js";
import { getRule } from "../src/core/rules.js";

export const CORPUS_DIR = fileURLToPath(new URL("./corpus", import.meta.url));
export const BASELINE_FILE = fileURLToPath(new URL("./baseline.json", import.meta.url));
export const REPORT_FILE = fileURLToPath(new URL("../docs/benchmark.md", import.meta.url));

const ruleId = z.string().refine((id) => getRule(id) !== undefined, "unknown rule ID");
const origin = { source: z.string().min(1), licence: z.string().min(1) };
const corpusFileSchema = z
  .object({
    rule: ruleId,
    ...origin,
    samples: z.array(
      z
        .object({
          id: z.string().regex(/^[a-z0-9-]+$/),
          /** Every rule that should report this sample. */
          expect: z.array(ruleId),
          /** An MCP config or `tools/list` result, as it would be in the JSON file. */
          config: z.record(z.string(), z.unknown()),
          /** Only for a sample that doesn't come from the file's own source. */
          source: origin.source.optional(),
          licence: origin.licence.optional(),
        })
        .strict(),
    ),
  })
  .strict();

export const baselineSchema = z.record(ruleId, z.number().min(0).max(1));

export interface Sample {
  readonly id: string;
  /** The rule this sample was written for; a look-alike if `expect` doesn't name it. */
  readonly rule: string;
  readonly expect: readonly string[];
  readonly config: Record<string, unknown>;
}

export interface SampleResult extends Sample {
  readonly reported: readonly string[];
}

export interface RuleScore {
  readonly rule: string;
  readonly positives: number;
  readonly lookalikes: number;
  /** Share of the samples that should be reported that are. */
  readonly recall: number;
  /** Share of the reported samples that should be; undefined if none are reported. */
  readonly precision: number | undefined;
  /** Share of the rule's own look-alikes that are reported. */
  readonly falsePositiveRate: number;
  readonly missed: readonly string[];
  readonly falseAlarms: readonly string[];
}

export function loadCorpus(dir = CORPUS_DIR): Sample[] {
  const samples = readdirSync(dir)
    .filter((name) => name.endsWith(".yml"))
    .sort()
    .flatMap((name) => {
      const file = corpusFileSchema.parse(parse(readFileSync(join(dir, name), "utf8")));
      return file.samples.map(({ id, expect, config }) => ({ id: `${file.rule.toLowerCase()}/${id}`, rule: file.rule, expect, config }));
    });
  const ids = new Set(samples.map((s) => s.id));
  if (ids.size !== samples.length) throw new Error("The corpus has two samples with the same ID");
  return samples;
}

export async function scanCorpus(samples: readonly Sample[]): Promise<SampleResult[]> {
  const engine = new Engine();
  const results: SampleResult[] = [];
  for (const sample of samples) {
    const { findings, inventory } = await engine.scan({ config: sample.config });
    // A sample that isn't read would otherwise count as a correct "no finding".
    if (inventory.serverCount === 0 || inventory.errors.length > 0) throw new Error(`Sample ${sample.id} can't be scanned`);
    results.push({ ...sample, reported: [...new Set(findings.map((f) => f.ruleId))].sort() });
  }
  return results;
}

/** One score per rule that has its own samples, in rule order. */
export function scoreRules(results: readonly SampleResult[]): RuleScore[] {
  return [...new Set(results.map((r) => r.rule))].sort().map((rule) => {
    const positives = results.filter((r) => r.expect.includes(rule));
    const lookalikes = results.filter((r) => r.rule === rule && !r.expect.includes(rule));
    const missed = positives.filter((r) => !r.reported.includes(rule));
    const falseAlarms = results.filter((r) => r.reported.includes(rule) && !r.expect.includes(rule));
    const found = positives.length - missed.length;
    if (positives.length === 0 || lookalikes.length === 0) throw new Error(`${rule} needs both positive samples and look-alikes`);
    return {
      rule,
      positives: positives.length,
      lookalikes: lookalikes.length,
      recall: found / positives.length,
      precision: found + falseAlarms.length === 0 ? undefined : found / (found + falseAlarms.length),
      falsePositiveRate: lookalikes.filter((r) => falseAlarms.includes(r)).length / lookalikes.length,
      missed: missed.map((r) => r.id),
      falseAlarms: falseAlarms.map((r) => r.id),
    };
  });
}

const percent = (value: number | undefined) => (value === undefined ? "n/a" : `${(value * 100).toFixed(1)}%`);

export function renderReport(scores: readonly RuleScore[]): string {
  const rows = scores.map(
    (s) =>
      `| ${s.rule} | ${getRule(s.rule)!.title} | ${s.positives} | ${s.lookalikes} | ${percent(s.precision)} | ${percent(s.recall)} | ${percent(s.falsePositiveRate)} |`,
  );
  const list = (pick: (s: RuleScore) => readonly string[]) => {
    const lines = scores.filter((s) => pick(s).length > 0).map((s) => `- **${s.rule}:** ${pick(s).map((id) => `\`${id}\``).join(", ")}`);
    return lines.length > 0 ? lines : ["None."];
  };
  return [
    "# Detection benchmark",
    "",
    "<!-- Generated by `npm run bench`. Don't edit by hand. -->",
    "",
    "How often each rule is right on a small labelled corpus ([`bench/corpus/`](../bench/corpus)).",
    "",
    "**What these numbers don't show:** the samples are synthetic and were written by this project, so the",
    "results describe this corpus, not configs in the wild. Some samples were picked because they are hard for",
    "the rule. With so few samples per rule, one sample moves a percentage a lot. Use the table to compare",
    "versions of toolsentry, not to predict results on your own files.",
    "",
    "| Rule | Checks for | Should report | Look-alikes | Precision | Recall | False-positive rate |",
    "|---|---|---:|---:|---:|---:|---:|",
    ...rows,
    "",
    "- **Recall:** of the samples the rule should report, the share it reports.",
    "- **Precision:** of the samples the rule reports, the share it should.",
    "- **False-positive rate:** of the safe samples written to resemble this rule's problem, the share it reports.",
    "",
    "Rules not in the table have no samples yet.",
    "",
    "## Missed",
    "",
    ...list((s) => s.missed),
    "",
    "## Reported by mistake",
    "",
    ...list((s) => s.falseAlarms),
    "",
    "## Run it",
    "",
    "`npm run bench` scans the corpus offline and rewrites this page. `npm test` fails if a rule's recall drops",
    "below [`bench/baseline.json`](../bench/baseline.json) or if this page is out of date.",
    "",
    "Samples are labelled with what is true of them, not with what toolsentry reports. To add one, put it in the",
    "file of the rule it is aimed at. Use made-up hosts and packages, and put `FAKE` or `EXAMPLE` in every secret.",
    "A sample from elsewhere needs its own `source` and `licence`, and the licence must allow redistribution.",
    "",
  ].join("\n");
}
