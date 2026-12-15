import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { proposeBaseline } from "../src/baseline/rules.js";
import {
  formatScoreReport,
  labelSchema,
  loadLabels,
  scoreProposals,
} from "../src/baseline/score.js";
import { runCli, type CliIo } from "../src/cli.js";
import { groupAlerts } from "../src/group/cases.js";
import { loadJsonlFile } from "../src/load/jsonl.js";

const groupPath = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "fixtures",
  "group-sample.jsonl",
);
const labelsPath = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "fixtures",
  "labels",
  "cases-v0.jsonl",
);

function capture(): { io: CliIo; stdout: () => string; stderr: () => string } {
  let stdout = "";
  let stderr = "";
  return {
    io: {
      stdout: (chunk: string) => {
        stdout += chunk;
      },
      stderr: (chunk: string) => {
        stderr += chunk;
      },
    },
    stdout: () => stdout,
    stderr: () => stderr,
  };
}

describe("score", () => {
  it("counts confusion, missing labels, and unlabeled cases", () => {
    const report = scoreProposals(
      [
        { key: "a", verdict: "needs_review" },
        { key: "b", verdict: "needs_review" },
        { key: "c", verdict: "likely_malicious" },
      ],
      [
        {
          case_key: "a",
          expected: "likely_benign",
          provisional: true,
          rationale: "Low-severity lab heartbeat.",
        },
        {
          case_key: "b",
          expected: "needs_review",
          provisional: true,
          rationale: "Port sweep needs a person.",
        },
        {
          case_key: "missing",
          expected: "likely_malicious",
          provisional: true,
          rationale: "Label has no case.",
        },
      ],
      2,
    );
    expect(report.agreed).toBe(1);
    expect(report.missing).toBe(1);
    expect(report.unlabeledCases).toBe(1);
    expect(report.agreement).toBe("33.3%");
    expect(report.confusion.likely_benign).toEqual({
      likely_benign: 0,
      likely_malicious: 0,
      needs_review: 1,
    });
    expect(formatScoreReport(report)[0]).toBe(
      "confusion expected=likely_benign predicted=likely_benign count=0",
    );
    expect(formatScoreReport(report).at(-1)).toBe(
      "summary labels=3 compared=2 agreed=1 missing=1 unlabeled_cases=1 rejected=2 agreement=33.3%",
    );
  });

  it("rejects a bad label line, a duplicate key, and a multi-line rationale", () => {
    const provisional = loadLabels(
      `${JSON.stringify({
        case_key: "a",
        expected: "needs_review",
        provisional: false,
        rationale: "not provisional",
      })}\n`,
    );
    expect(provisional.ok).toBe(false);

    const duplicate = loadLabels(
      [
        JSON.stringify({
          case_key: "a",
          expected: "needs_review",
          provisional: true,
          rationale: "first",
        }),
        JSON.stringify({
          case_key: "a",
          expected: "needs_review",
          provisional: true,
          rationale: "second",
        }),
      ].join("\n"),
    );
    expect(duplicate.ok).toBe(false);
    if (!duplicate.ok) {
      expect(duplicate.messages.join("\n")).toContain("duplicate case_key");
    }

    const multiline = loadLabels(
      `${JSON.stringify({
        case_key: "a",
        expected: "needs_review",
        provisional: true,
        rationale: "two\nlines",
      })}\n`,
    );
    expect(multiline.ok).toBe(false);

    const parsed = labelSchema.safeParse({
      case_key: "a",
      expected: "needs_review",
      provisional: true,
      rationale: "one line",
      extra: true,
    });
    expect(parsed.success).toBe(false);
  });

  it("scores the 20 provisional labels against the grouped fixture", async () => {
    const batch = await loadJsonlFile(groupPath);
    const grouped = groupAlerts(batch.alerts);
    const labelsText = await readFile(labelsPath, "utf8");
    const loaded = loadLabels(labelsText);
    expect(batch.rejected).toEqual([]);
    expect(grouped).toHaveLength(20);
    expect(loaded.ok).toBe(true);
    if (!loaded.ok) {
      return;
    }

    expect(loaded.labels).toHaveLength(20);
    expect(
      labelsText
        .trimEnd()
        .split("\n")
        .every((line) => line.includes('"provisional":true')),
    ).toBe(true);
    expect(new Set(loaded.labels.map((label) => label.expected))).toEqual(
      new Set(["likely_benign", "likely_malicious", "needs_review"]),
    );
    for (const label of loaded.labels) {
      expect(label.rationale.includes("\n")).toBe(false);
      expect(label.rationale.length).toBeGreaterThan(0);
    }

    const report = scoreProposals(
      grouped.map((item) => ({
        key: item.view.key,
        verdict: proposeBaseline(item.alerts).verdict,
      })),
      loaded.labels,
      batch.rejected.length,
    );
    expect(report.missing).toBe(0);
    expect(report.unlabeledCases).toBe(0);
    expect(report.labels).toBe(20);
    expect(new Set(loaded.labels.map((label) => label.case_key))).toEqual(
      new Set(grouped.map((item) => item.view.key)),
    );
    expect(report.confusion).toEqual({
      likely_benign: { likely_benign: 1, likely_malicious: 0, needs_review: 2 },
      likely_malicious: { likely_benign: 0, likely_malicious: 2, needs_review: 2 },
      needs_review: { likely_benign: 0, likely_malicious: 0, needs_review: 13 },
    });
    expect(report.agreed).toBe(16);
    expect(report.agreement).toBe("80.0%");

    const captured = capture();
    const code = await runCli(["score", groupPath, "--labels", labelsPath], captured.io);
    expect(code).toBe(0);
    expect(captured.stderr()).toBe("");
    expect(captured.stdout()).toBe(`${formatScoreReport(report).join("\n")}\n`);
  });

  it("returns 2 for usage errors and 1 for a bad labels file", async () => {
    const usage = capture();
    expect(await runCli(["score", groupPath], usage.io)).toBe(2);
    expect(usage.stderr()).toContain("score <file> --labels <file>");

    const directory = await mkdtemp(join(tmpdir(), "verdictrace-score-"));
    try {
      const badPath = join(directory, "bad.jsonl");
      await writeFile(badPath, "not-json\n");
      const bad = capture();
      expect(await runCli(["score", groupPath, "--labels", badPath], bad.io)).toBe(1);
      expect(bad.stdout()).toBe("");
      expect(bad.stderr()).toContain("line 1: invalid JSON:");

      const missing = capture();
      const missingPath = join(directory, "missing-\u2028.jsonl");
      expect(await runCli(["score", groupPath, "--labels", missingPath], missing.io)).toBe(1);
      expect(missing.stderr()).toContain("\\u2028");
      expect(missing.stderr().includes("\u2028")).toBe(false);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
