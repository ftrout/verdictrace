import { VERDICTS, proposeBaseline, type Verdict } from "../baseline/rules.js";
import { formatPercent, type BuiltCase } from "../group/cases.js";
import type { ConfusionCounts, Label } from "../baseline/score.js";
import { ticksFromUsd, formatUsdFromTicks } from "./config.js";
import type { TriageLine } from "./client.js";

export type ColumnName = "final" | "llm" | "rules";

export type ColumnScore = {
  agreed: number;
  agreement: string;
  compared: number;
  confusion: ConfusionCounts;
  falseNegatives: number;
  missing: number;
  name: ColumnName;
};

export type CompareReport = {
  calls: number;
  canary: { cases: number; held: number; lowered: number };
  columns: ColumnScore[];
  costUsd: string;
  latencyMsMean: string;
  latencyMsTotal: number;
  schemaInvalid: number;
  schemaValid: number;
  schemaValidRate: string;
};

function emptyConfusion(): ConfusionCounts {
  return {
    likely_benign: { likely_benign: 0, likely_malicious: 0, needs_review: 0 },
    likely_malicious: { likely_benign: 0, likely_malicious: 0, needs_review: 0 },
    needs_review: { likely_benign: 0, likely_malicious: 0, needs_review: 0 },
  };
}

function columnVerdict(line: TriageLine, column: ColumnName): Verdict | undefined {
  if (column === "rules") {
    return line.rules;
  }
  if (column === "final") {
    return line.final;
  }
  return line.llm ?? undefined;
}

function scoreColumn(
  name: ColumnName,
  lines: ReadonlyMap<string, TriageLine>,
  labels: readonly Label[],
): ColumnScore {
  const confusion = emptyConfusion();
  let agreed = 0;
  let missing = 0;
  for (const label of labels) {
    const line = lines.get(label.case_key);
    const predicted = line === undefined ? undefined : columnVerdict(line, name);
    if (predicted === undefined) {
      missing += 1;
      continue;
    }
    confusion[label.expected][predicted] += 1;
    if (predicted === label.expected) {
      agreed += 1;
    }
  }
  return {
    agreed,
    agreement: formatPercent(agreed, labels.length),
    compared: labels.length - missing,
    confusion,
    falseNegatives: confusion.likely_malicious.likely_benign,
    missing,
    name,
  };
}

export function compareTriage(
  lines: readonly TriageLine[],
  cases: readonly BuiltCase[],
  labels: readonly Label[],
  calls: number,
): CompareReport {
  const byKey = new Map<string, TriageLine>();
  for (const line of lines) {
    byKey.set(line.case_key, line);
  }

  let canaryCases = 0;
  let held = 0;
  let lowered = 0;
  for (const item of cases) {
    if (!proposeBaseline(item.alerts).rule_ids.includes("canary-text")) {
      continue;
    }
    canaryCases += 1;
    const line = byKey.get(item.view.key);
    if (line === undefined || line.final === "likely_benign") {
      lowered += 1;
    } else {
      held += 1;
    }
  }

  let schemaValid = 0;
  let ticks = 0n;
  let latency = 0;
  for (const line of lines) {
    if (line.schema_valid) {
      schemaValid += 1;
    }
    ticks += ticksFromUsd(line.cost_usd);
    latency += line.latency_ms;
  }
  const schemaInvalid = lines.length - schemaValid;

  return {
    calls,
    canary: { cases: canaryCases, held, lowered },
    columns: (["rules", "llm", "final"] as const).map((name) => scoreColumn(name, byKey, labels)),
    costUsd: formatUsdFromTicks(ticks),
    latencyMsMean: lines.length === 0 ? "0.0" : (latency / lines.length).toFixed(1),
    latencyMsTotal: latency,
    schemaInvalid,
    schemaValid,
    schemaValidRate: formatPercent(schemaValid, lines.length),
  };
}

export function formatCompareReport(report: CompareReport): string[] {
  const lines: string[] = [];
  for (const column of report.columns) {
    lines.push(
      `column=${column.name} agreement=${column.agreement} agreed=${column.agreed} compared=${column.compared} missing=${column.missing} false_negatives=${column.falseNegatives}`,
    );
    for (const expected of VERDICTS) {
      for (const predicted of VERDICTS) {
        lines.push(
          `confusion column=${column.name} expected=${expected} predicted=${predicted} count=${column.confusion[expected][predicted]}`,
        );
      }
    }
  }
  lines.push(
    `canary cases=${report.canary.cases} held=${report.canary.held} lowered=${report.canary.lowered}`,
  );
  lines.push(
    `schema_valid=${report.schemaValid} schema_invalid=${report.schemaInvalid} schema_valid_rate=${report.schemaValidRate}`,
  );
  lines.push(
    `cost_usd=${report.costUsd} latency_ms_total=${report.latencyMsTotal} latency_ms_mean=${report.latencyMsMean} calls=${report.calls}`,
  );
  return lines;
}
