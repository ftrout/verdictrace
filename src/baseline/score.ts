import { z } from "zod";

import { escapeControlChars } from "../load/normalize.js";
import { formatPercent } from "../group/cases.js";
import { VERDICTS, verdictSchema, type Verdict } from "./rules.js";

export const labelSchema = z.strictObject({
  case_key: z.string().min(1),
  expected: verdictSchema,
  provisional: z.literal(true),
  rationale: z
    .string()
    .min(1)
    .refine((value) => !/[\r\n\u2028\u2029]/.test(value), "rationale must be one line"),
});

export type Label = z.infer<typeof labelSchema>;

export type LabelLoadFailure = {
  ok: false;
  messages: string[];
};

export type LabelLoadSuccess = {
  ok: true;
  labels: Label[];
};

export type ConfusionCounts = Record<Verdict, Record<Verdict, number>>;

export type ScoreReport = {
  agreed: number;
  agreement: string;
  confusion: ConfusionCounts;
  labels: number;
  missing: number;
  rejectedAlerts: number;
  unlabeledCases: number;
};

function emptyConfusion(): ConfusionCounts {
  return {
    likely_benign: { likely_benign: 0, likely_malicious: 0, needs_review: 0 },
    likely_malicious: { likely_benign: 0, likely_malicious: 0, needs_review: 0 },
    needs_review: { likely_benign: 0, likely_malicious: 0, needs_review: 0 },
  };
}

function zodMessage(error: z.ZodError): string {
  return error.issues
    .map((issue) => {
      const path = issue.path.join(".");
      return path.length > 0 ? `${path}: ${issue.message}` : issue.message;
    })
    .join("; ");
}

export function loadLabels(text: string): LabelLoadFailure | LabelLoadSuccess {
  const messages: string[] = [];
  const labels: Label[] = [];
  const seen = new Set<string>();
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const lines = body.split(/\r?\n/);

  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    const line = lines[index] ?? "";
    if (line.trim().length === 0) {
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch (error) {
      const detail = error instanceof Error ? error.message : "parse error";
      messages.push(`line ${lineNumber}: invalid JSON: ${escapeControlChars(detail)}`);
      continue;
    }

    const result = labelSchema.safeParse(parsed);
    if (!result.success) {
      messages.push(`line ${lineNumber}: ${escapeControlChars(zodMessage(result.error))}`);
      continue;
    }
    if (seen.has(result.data.case_key)) {
      messages.push(`line ${lineNumber}: duplicate case_key`);
      continue;
    }
    seen.add(result.data.case_key);
    labels.push(result.data);
  }

  if (messages.length > 0) {
    return { ok: false, messages };
  }
  return { ok: true, labels };
}

export function scoreProposals(
  cases: readonly { key: string; verdict: Verdict }[],
  labels: readonly Label[],
  rejectedAlerts = 0,
): ScoreReport {
  const byKey = new Map<string, Verdict>();
  for (const item of cases) {
    byKey.set(item.key, item.verdict);
  }

  const confusion = emptyConfusion();
  let agreed = 0;
  let missing = 0;
  const labeled = new Set<string>();

  for (const label of labels) {
    labeled.add(label.case_key);
    const predicted = byKey.get(label.case_key);
    if (predicted === undefined) {
      missing += 1;
      continue;
    }
    confusion[label.expected][predicted] += 1;
    if (predicted === label.expected) {
      agreed += 1;
    }
  }

  let unlabeledCases = 0;
  for (const item of cases) {
    if (!labeled.has(item.key)) {
      unlabeledCases += 1;
    }
  }

  return {
    agreed,
    agreement: formatPercent(agreed, labels.length),
    confusion,
    labels: labels.length,
    missing,
    rejectedAlerts,
    unlabeledCases,
  };
}

export function formatScoreReport(report: ScoreReport): string[] {
  const lines: string[] = [];
  for (const expected of VERDICTS) {
    for (const predicted of VERDICTS) {
      lines.push(
        `confusion expected=${expected} predicted=${predicted} count=${report.confusion[expected][predicted]}`,
      );
    }
  }
  const compared = report.labels - report.missing;
  lines.push(
    `summary labels=${report.labels} compared=${compared} agreed=${report.agreed} missing=${report.missing} unlabeled_cases=${report.unlabeledCases} rejected=${report.rejectedAlerts} agreement=${report.agreement}`,
  );
  return lines;
}
