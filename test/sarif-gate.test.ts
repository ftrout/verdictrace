import { spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { countErrorResults, effectiveLevel } from "./sarif-gate.js";

const scriptPath = join(dirname(fileURLToPath(import.meta.url)), "sarif-gate.ts");

function driverRun(rules: unknown[]) {
  return { tool: { driver: { name: "CodeQL", rules } } };
}

describe("effective SARIF level", () => {
  it("uses an explicit error result level", () => {
    const run = driverRun([{ id: "js/xss", defaultConfiguration: { level: "warning" } }]);
    const result = { ruleId: "js/xss", ruleIndex: 0, level: "error" };
    expect(effectiveLevel(run, result)).toBe("error");
    expect(countErrorResults({ runs: [{ ...run, results: [result] }] })).toBe(1);
  });

  it("keeps an explicit warning even when the rule default is error", () => {
    const run = driverRun([{ id: "js/xss", defaultConfiguration: { level: "error" } }]);
    expect(effectiveLevel(run, { ruleIndex: 0, level: "warning" })).toBe("warning");
  });

  it("inherits error from the rule when the result omits level", () => {
    const run = driverRun([{ id: "js/xss", defaultConfiguration: { level: "error" } }]);
    const result = { ruleId: "js/xss", ruleIndex: 0 };
    expect(effectiveLevel(run, result)).toBe("error");
    expect(countErrorResults({ runs: [{ ...run, results: [result] }] })).toBe(1);
  });

  it("inherits warning from the rule when the result omits level", () => {
    const run = driverRun([
      { id: "js/angular/disabling-sce", defaultConfiguration: { level: "warning" } },
    ]);
    const result = { ruleId: "js/angular/disabling-sce", ruleIndex: 0 };
    expect(effectiveLevel(run, result)).toBe("warning");
    expect(countErrorResults({ runs: [{ ...run, results: [result] }] })).toBe(0);
  });

  it("defaults to warning when the result and rule have no level", () => {
    expect(effectiveLevel(driverRun([]), {})).toBe("warning");
    expect(effectiveLevel({}, { ruleId: "missing" })).toBe("warning");
    expect(
      effectiveLevel(
        driverRun([{ id: "js/summary/lines-of-user-code", defaultConfiguration: {} }]),
        {
          ruleIndex: 0,
        },
      ),
    ).toBe("warning");
    expect(countErrorResults({ runs: [{ results: [{}] }] })).toBe(0);
  });

  it("inherits error from an extension rule selected by toolComponent", () => {
    const run = {
      tool: {
        driver: {
          name: "CodeQL",
          rules: [{ id: "driver-rule", defaultConfiguration: { level: "warning" } }],
        },
        extensions: [
          {
            name: "codeql/javascript-queries",
            rules: [{ id: "js/xss", defaultConfiguration: { level: "error" } }],
          },
        ],
      },
    };
    const result = {
      ruleId: "js/xss",
      rule: { id: "js/xss", index: 0, toolComponent: { index: 0 } },
    };
    expect(effectiveLevel(run, result)).toBe("error");
    expect(countErrorResults({ runs: [{ ...run, results: [result] }] })).toBe(1);
  });

  it("looks up ruleIndex before ruleId", () => {
    const run = driverRun([
      { id: "js/xss", defaultConfiguration: { level: "error" } },
      { id: "other", defaultConfiguration: { level: "warning" } },
    ]);
    expect(effectiveLevel(run, { ruleId: "js/xss", ruleIndex: 1 })).toBe("warning");
    expect(effectiveLevel(run, { ruleId: "js/xss", ruleIndex: 9 })).toBe("error");
    expect(effectiveLevel(run, { rule: { id: "other", index: 0 } })).toBe("error");
  });
});

describe("sarif-gate CLI", () => {
  async function withDir(body: (dir: string) => Promise<void> | void): Promise<void> {
    const dir = await mkdtemp(join(tmpdir(), "sarif-gate-"));
    try {
      await body(dir);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  function runGate(dir: string): { status: number; stdout: string; stderr: string } {
    const result = spawnSync(process.execPath, [scriptPath, dir], { encoding: "utf8" });
    return {
      status: result.status ?? 1,
      stdout: result.stdout,
      stderr: result.stderr,
    };
  }

  it("prints a zero count and exits 0 when nothing is error level", async () => {
    await withDir(async (dir) => {
      const run = driverRun([{ id: "js/note", defaultConfiguration: { level: "warning" } }]);
      await writeFile(
        join(dir, "javascript.sarif"),
        JSON.stringify({ runs: [{ ...run, results: [{ ruleIndex: 0 }] }] }),
        "utf8",
      );
      const outcome = runGate(dir);
      expect(outcome.status).toBe(0);
      expect(outcome.stdout).toContain("javascript.sarif error-level results: 0");
      expect(outcome.stdout).toContain("error-level results: 0");
      expect(outcome.stdout).not.toContain("CodeQL reported");
    });
  });

  it("prints the count and exits 1 when an effective level is error", async () => {
    await withDir(async (dir) => {
      const inherited = {
        runs: [
          {
            tool: {
              driver: { name: "CodeQL", rules: [] },
              extensions: [
                {
                  name: "codeql/javascript-queries",
                  rules: [{ id: "js/xss", defaultConfiguration: { level: "error" } }],
                },
              ],
            },
            results: [{ rule: { index: 0, toolComponent: { index: 0 } } }],
          },
        ],
      };
      const clean = { runs: [{ results: [{ level: "warning" }] }] };
      await writeFile(join(dir, "b.sarif"), JSON.stringify(inherited), "utf8");
      await writeFile(join(dir, "a.sarif"), JSON.stringify(clean), "utf8");
      const outcome = runGate(dir);
      expect(outcome.status).toBe(1);
      expect(outcome.stdout).toContain("a.sarif error-level results: 0");
      expect(outcome.stdout).toContain("b.sarif error-level results: 1");
      expect(outcome.stdout).toContain("error-level results: 1");
      expect(outcome.stdout).toContain("CodeQL reported 1 error-level result(s)");
    });
  });

  it("exits 1 when the directory has no SARIF files", async () => {
    await withDir((dir) => {
      const outcome = runGate(dir);
      expect(outcome.status).toBe(1);
      expect(outcome.stderr).toContain(`No SARIF files in ${dir}`);
    });
  });
});
