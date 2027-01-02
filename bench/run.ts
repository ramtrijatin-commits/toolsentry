/** `npm run bench`: scan the corpus and rewrite docs/benchmark.md. */
import { writeFileSync } from "node:fs";
import { loadCorpus, renderReport, REPORT_FILE, scanCorpus, scoreRules } from "./benchmark.js";

const report = renderReport(scoreRules(await scanCorpus(loadCorpus())));
writeFileSync(REPORT_FILE, report);
process.stdout.write(report);
