import { z } from "zod";

import { VERDICTS, proposeBaseline, verdictSchema, type Verdict } from "../baseline/rules.js";
import { formatPercent, type BuiltCase } from "../group/cases.js";
import type { ConfusionCounts, Label } from "../baseline/score.js";
import { policySourceSchema } from "../policy/engine.js";
import { TRIAGE_REASONS, type TriageLine } from "./client.js";
import { ticksFromUsd, formatUsdFromTicks } from "./config.js";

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

const safeCount = z
  .number()
  .int()
  .nonnegative()
  .refine((value) => Number.isSafeInteger(value), "out of range");

const triageLineSchema = z.strictObject({
  attempts: safeCount,
  auto_close: z.literal(false),
  case_key: z.string().min(1),
  cost_usd: z.string().regex(/^\d+\.\d{10}$/),
  decided_by: policySourceSchema,
  final: verdictSchema,
  injection_suspected: z.boolean(),
  input_tokens: safeCount,
  latency_ms: safeCount,
  llm: verdictSchema.nullable(),
  model: z.string().min(1).max(128),
  output_tokens: safeCount,
  reason: z.enum(TRIAGE_REASONS).nullable(),
  reasoning_tokens: safeCount,
  rules: verdictSchema,
  schema_valid: z.boolean(),
});

export type LoadedTriageLines =
  { lines: TriageLine[]; ok: true } | { messages: string[]; ok: false };

export function loadTriageLines(text: string): LoadedTriageLines {
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rows = body.split(/\r?\n/);
  const lines: TriageLine[] = [];
  const messages: string[] = [];
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index] ?? "";
    if (row.trim().length === 0) {
      continue;
    }
    const lineNumber = index + 1;
    let parsed: unknown;
    try {
      parsed = JSON.parse(row) as unknown;
    } catch {
      messages.push(`line ${lineNumber}: invalid JSON`);
      continue;
    }
    const result = triageLineSchema.safeParse(parsed);
    if (!result.success) {
      messages.push(`line ${lineNumber}: invalid triage record`);
      continue;
    }
    lines.push(result.data);
  }
  if (messages.length > 0) {
    return { messages, ok: false };
  }
  return { lines, ok: true };
}

export function recordedCalls(lines: readonly TriageLine[]): number | undefined {
  let total = 0;
  for (const line of lines) {
    total += line.attempts;
    if (!Number.isSafeInteger(total)) {
      return undefined;
    }
  }
  return total;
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
