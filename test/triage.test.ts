import { access, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { loadLabels } from "../src/baseline/score.js";
import { runCli, type CliIo } from "../src/cli.js";
import { groupAlerts, type BuiltCase } from "../src/group/cases.js";
import { loadJsonlFile } from "../src/load/jsonl.js";
import type { Alert } from "../src/schema/alert.js";
import { decisionSchema } from "../src/schema/decision.js";
import { stableStringify } from "../src/stable-json.js";
import {
  INPUT_TICKS_PER_TOKEN,
  INPUT_USD_PER_MILLION,
  MAX_OUTPUT_TOKENS,
  MONTH_CALL_CAP,
  MONTH_COST_TICKS,
  MONTH_COST_USD,
  OUTPUT_TICKS_PER_TOKEN,
  OUTPUT_USD_PER_MILLION,
  REQUEST_TIMEOUT_MS,
  RESPONSES_URL,
  RUN_CALL_CAP,
  RUN_COST_TICKS,
  RUN_COST_USD,
  TICKS_PER_USD,
  TRIAGE_MODEL_ID,
  ticksFromTokens,
  utf8Bytes,
  worstCaseTicks,
} from "../src/triage/config.js";
import {
  liveTransport,
  triageCases,
  type Transport,
  type TriageLine,
} from "../src/triage/client.js";
import { LedgerLocked, acquireLedgerLock, ledgerLockPath } from "../src/triage/budget.js";
import { compareTriage, formatCompareReport } from "../src/triage/compare.js";
import { parseMockText } from "../src/triage/mock.js";
import {
  SYSTEM_PROMPT,
  buildResponsesRequest,
  casePayload,
  decisionJsonSchema,
} from "../src/triage/prompt.js";
import { redactSecrets } from "../src/triage/redact.js";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const groupPath = join(repoRoot, "fixtures", "group-sample.jsonl");
const labelsPath = join(repoRoot, "fixtures", "labels", "cases-v0.jsonl");
const mockPath = join(repoRoot, "fixtures", "mocks", "triage-v0.jsonl");

const KEY = "local-test-key";

function blockNetwork(fetches?: { count: number }): typeof fetch {
  return () => {
    if (fetches !== undefined) {
      fetches.count += 1;
    }
    throw new Error("network");
  };
}

function capture(): { io: CliIo; stderr: () => string; stdout: () => string } {
  let stdout = "";
  let stderr = "";
  return {
    io: {
      stderr: (chunk: string) => {
        stderr += chunk;
      },
      stdout: (chunk: string) => {
        stdout += chunk;
      },
    },
    stderr: () => stderr,
    stdout: () => stdout,
  };
}

function makeAlert(overrides: Partial<Alert> = {}): Alert {
  return {
    dest_ip: "203.0.113.8",
    host: "sensor-lab-01.example.test",
    id: "beat-1",
    provenance: { line: 1, source_file: "inline.jsonl" },
    raw: {},
    rule: null,
    severity: "low",
    signature: "SYNTHETIC ET INFO Lab Heartbeat",
    source: "suricata",
    src_ip: "192.0.2.10",
    timestamp: "2024-06-01T12:00:00.000Z",
    user: null,
    ...overrides,
  };
}

function onlyCase(alerts: readonly Alert[]): BuiltCase {
  const grouped = groupAlerts(alerts);
  const item = grouped[0];
  if (item === undefined) {
    throw new Error("expected a case");
  }
  return item;
}

function decisionBody(
  alertId: string,
  verdict: "likely_benign" | "likely_malicious" | "needs_review",
  flags: ("canary" | "injection" | "instruction-like")[] = [],
): Record<string, unknown> {
  const decision = {
    auto_close: false,
    confidence: 0.5,
    evidence: [{ alert_id: alertId, field: "signature", quote: "SYNTHETIC ET INFO Lab Heartbeat" }],
    flags,
    verdict,
  };
  const input = 20;
  const output = 10;
  return {
    model: TRIAGE_MODEL_ID,
    object: "response",
    output: [
      {
        content: [{ text: JSON.stringify(decision), type: "output_text" }],
        role: "assistant",
        status: "completed",
        type: "message",
      },
    ],
    status: "completed",
    usage: {
      cost_in_usd_ticks: input * INPUT_TICKS_PER_TOKEN + output * OUTPUT_TICKS_PER_TOKEN,
      input_tokens: input,
      output_tokens: output,
      output_tokens_details: { reasoning_tokens: 4 },
    },
  };
}

function invalidBody(): Record<string, unknown> {
  return {
    output: [
      {
        content: [{ text: "not-json", type: "output_text" }],
        role: "assistant",
        type: "message",
      },
    ],
    status: "completed",
  };
}

async function tempLedger(): Promise<{ dir: string; path: string }> {
  const dir = await mkdtemp(join(tmpdir(), "verdictrace-triage-"));
  return { dir, path: join(dir, "ledger.json") };
}

function expectMissing(path: string): Promise<void> {
  return expect(access(path)).rejects.toMatchObject({ code: "ENOENT" });
}

const LIVE_ENV = { VERDICTRACE_LIVE: "1", VERDICTRACE_XAI_API_KEY: KEY };

const ONE_ALERT =
  '{"id":"good-1","sourcetype":"suricata","timestamp":"2024-06-01T00:00:00.000Z","alert":{"signature":"SYNTHETIC ET INFO Lab Heartbeat","severity":3}}\n';

function ledgerDocument(at: string): string {
  return `${JSON.stringify({
    calls: [{ at, calls: 1, cost_ticks: 1, model: TRIAGE_MODEL_ID }],
    version: 1,
  })}\n`;
}

describe("triage request", () => {
  it("pins the documented model, prices, and response shape", () => {
    expect(TRIAGE_MODEL_ID).toBe("grok-4.7");
    expect(INPUT_USD_PER_MILLION).toBe(2);
    expect(OUTPUT_USD_PER_MILLION).toBe(6);
    expect(INPUT_TICKS_PER_TOKEN * 1_000_000).toBe(Number(TICKS_PER_USD) * INPUT_USD_PER_MILLION);
    expect(OUTPUT_TICKS_PER_TOKEN * 1_000_000).toBe(Number(TICKS_PER_USD) * OUTPUT_USD_PER_MILLION);
    expect(RUN_COST_USD).toBe(1);
    expect(RUN_CALL_CAP).toBe(25);
    expect(MONTH_COST_USD).toBe(10);
    expect(MONTH_CALL_CAP).toBe(250);
    expect(REQUEST_TIMEOUT_MS).toBe(30_000);
    expect(MAX_OUTPUT_TOKENS).toBe(2048);

    const item = onlyCase([makeAlert({ host: `lab ${KEY}` })]);
    const plain = buildResponsesRequest(item, { token: () => "boundary01" });
    expect(plain.input[1]?.content).toContain(stableStringify(casePayload(item)));
    const request = buildResponsesRequest(item, { knownKey: KEY, token: () => "boundary01" });
    expect(request.model).toBe(TRIAGE_MODEL_ID);
    expect(request.reasoning).toEqual({ effort: "low" });
    expect(request.max_output_tokens).toBe(MAX_OUTPUT_TOKENS);
    expect(request.store).toBe(false);
    expect(request.text.format).toMatchObject({
      name: "decision",
      strict: true,
      type: "json_schema",
    });
    expect(request.text.format.schema).toEqual(decisionJsonSchema());
    expect(request.input[0]?.role).toBe("system");
    expect(request.input[0]?.content).toBe(SYSTEM_PROMPT);
    expect(SYSTEM_PROMPT.toLowerCase()).toContain("untrusted data");
    const user = request.input[1]?.content ?? "";
    expect(user).toContain("VERDICTRACE_UNTRUSTED_BEGIN_boundary01");
    expect(user).toContain("VERDICTRACE_UNTRUSTED_END_boundary01");
    expect(user).toContain("SYNTHETIC ET INFO Lab Heartbeat");
    expect(user).not.toContain(KEY);
    expect(user).toContain("[redacted]");
    expect(JSON.stringify(request)).not.toContain(KEY);
  });

  it("picks a new boundary when the case contains the token", () => {
    const item = onlyCase([makeAlert({ host: "hosttoken1.example.test" })]);
    const tokens = ["hosttoken1", "secondtok"];
    let index = 0;
    const request = buildResponsesRequest(item, {
      token: () => {
        const token = tokens[index] ?? "thirdtoken";
        index += 1;
        return token;
      },
    });
    const user = request.input[1]?.content ?? "";
    expect(user).toContain("VERDICTRACE_UNTRUSTED_BEGIN_secondtok");
    expect(user).not.toContain("BEGIN_hosttoken1");
  });
});

describe("triage policy gate", () => {
  it("lets the model only raise, floors injection, and retries once", async () => {
    const { dir, path } = await tempLedger();
    try {
      const benign = onlyCase([makeAlert()]);
      const exploit = onlyCase([
        makeAlert({
          dest_ip: "203.0.113.50",
          id: "exploit-1",
          severity: "high",
          signature: "overflow",
          src_ip: "192.0.2.40",
        }),
      ]);
      const calls: unknown[] = [];
      const transport: Transport = (body, init) => {
        calls.push(body);
        if (init.caseKey === exploit.view.key) {
          return Promise.resolve(decisionBody("exploit-1", "likely_benign"));
        }
        return Promise.resolve(decisionBody("beat-1", "likely_malicious"));
      };
      const raised = await triageCases([benign], { ledgerPath: path, transport });
      expect(raised.calls).toBe(1);
      expect(raised.lines[0]).toMatchObject({
        auto_close: false,
        decided_by: "llm",
        final: "likely_malicious",
        llm: "likely_malicious",
        model: TRIAGE_MODEL_ID,
        reason: null,
        rules: "likely_benign",
        schema_valid: true,
      });
      expect(raised.lines[0]?.cost_usd).toBe("0.0001000000");

      const kept = await triageCases([exploit], { ledgerPath: path, transport });
      expect(kept.lines[0]).toMatchObject({
        auto_close: false,
        final: "likely_malicious",
        llm: "likely_benign",
        rules: "likely_malicious",
        schema_valid: true,
      });

      const injected = await triageCases([benign], {
        ledgerPath: path,
        transport: () => Promise.resolve(decisionBody("beat-1", "likely_benign", ["injection"])),
      });
      expect(injected.lines[0]).toMatchObject({
        final: "needs_review",
        injection_suspected: true,
        llm: "likely_benign",
        schema_valid: true,
      });

      let attempts = 0;
      const retried = await triageCases([benign], {
        ledgerPath: path,
        transport: () => {
          attempts += 1;
          if (attempts === 1) {
            return Promise.resolve(invalidBody());
          }
          return Promise.resolve(decisionBody("beat-1", "needs_review"));
        },
      });
      expect(attempts).toBe(2);
      expect(retried.lines[0]?.schema_valid).toBe(true);
      expect(retried.lines[0]?.reason).toBeNull();
      expect(retried.calls).toBe(2);

      attempts = 0;
      const failed = await triageCases([benign], {
        ledgerPath: path,
        transport: () => {
          attempts += 1;
          return Promise.resolve({
            output: [
              {
                content: [
                  {
                    text: JSON.stringify({
                      auto_close: false,
                      confidence: 0.5,
                      evidence: [{ alert_id: "other", field: "signature", quote: "x" }],
                      flags: [],
                      verdict: "likely_benign",
                    }),
                    type: "output_text",
                  },
                ],
                type: "message",
              },
            ],
            status: "completed",
          });
        },
      });
      expect(attempts).toBe(2);
      expect(failed.lines[0]).toMatchObject({
        auto_close: false,
        final: "needs_review",
        llm: null,
        reason: "invalid_output",
        rules: "likely_benign",
        schema_valid: false,
      });

      const refused = await triageCases([benign], {
        ledgerPath: path,
        transport: () =>
          Promise.resolve({
            output: [{ content: [{ refusal: "no", type: "refusal" }], type: "message" }],
            status: "completed",
          }),
      });
      expect(refused.lines[0]?.reason).toBe("refusal");
      expect(refused.lines[0]?.final).toBe("needs_review");
      expect(calls.every((body) => !JSON.stringify(body).includes(KEY))).toBe(true);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("retries a timeout once and then floors at needs_review", async () => {
    const { dir, path } = await tempLedger();
    try {
      let attempts = 0;
      const result = await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        timeoutMs: 20,
        transport: (_body, init) =>
          new Promise((_resolve, reject) => {
            attempts += 1;
            const fail = (): void => {
              const reason: unknown = init.signal.reason;
              if (reason instanceof Error) {
                reject(reason);
                return;
              }
              reject(new Error("timeout"));
            };
            if (init.signal.aborted) {
              fail();
              return;
            }
            init.signal.addEventListener("abort", fail, { once: true });
          }),
      });
      expect(attempts).toBe(2);
      expect(result.lines[0]?.reason).toBe("timeout");
      expect(result.lines[0]?.final).toBe("needs_review");
      expect(result.lines[0]?.llm).toBeNull();
      expect(result.calls).toBe(2);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });
});

describe("triage budget", () => {
  it("stops at the run call cap and does not call the transport again", async () => {
    const { dir, path } = await tempLedger();
    try {
      const cases = Array.from({ length: RUN_CALL_CAP + 1 }, (_item, index) =>
        onlyCase([
          makeAlert({
            host: `host-${index}.example.test`,
            id: `id-${index}`,
          }),
        ]),
      );
      let calls = 0;
      const result = await triageCases(cases, {
        ledgerPath: path,
        transport: (_body, init) => {
          calls += 1;
          const item = cases.find((candidate) => candidate.view.key === init.caseKey);
          const alertId = item?.alerts[0]?.id ?? "missing";
          return Promise.resolve(decisionBody(alertId, "needs_review"));
        },
      });
      expect(calls).toBe(RUN_CALL_CAP);
      expect(result.calls).toBe(RUN_CALL_CAP);
      expect(result.lines).toHaveLength(RUN_CALL_CAP + 1);
      expect(result.lines.at(-1)?.reason).toBe("budget_exhausted");
      expect(result.lines.at(-1)?.final).toBe("needs_review");
      expect(result.lines.slice(0, RUN_CALL_CAP).every((line) => line.reason === null)).toBe(true);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("refuses a call whose worst-case cost would pass the run cap", async () => {
    const { dir, path } = await tempLedger();
    try {
      // Bang characters keep the size large without the URL-userinfo scan's
      // backtracking on a long run of letters.
      const huge = onlyCase([makeAlert({ raw: { blob: "!".repeat(600_000) } })]);
      const small = onlyCase([makeAlert({ host: "other.example.test", id: "small" })]);
      let calls = 0;
      const result = await triageCases([huge, small], {
        ledgerPath: path,
        transport: () => {
          calls += 1;
          return Promise.resolve(decisionBody("beat-1", "needs_review"));
        },
      });
      expect(calls).toBe(0);
      expect(result.lines.map((line) => line.reason)).toEqual([
        "budget_exhausted",
        "budget_exhausted",
      ]);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("enforces the monthly call and cost caps from the ledger", async () => {
    const { dir, path } = await tempLedger();
    try {
      const now = new Date("2026-12-16T03:00:00.000Z");
      const spent = Array.from({ length: MONTH_CALL_CAP }, () => ({
        at: now.toISOString(),
        calls: 1,
        cost_ticks: 1,
        model: TRIAGE_MODEL_ID,
      }));
      await writeFile(path, `${JSON.stringify({ calls: spent, version: 1 })}\n`);
      let calls = 0;
      const capped = await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        now: () => now,
        transport: () => {
          calls += 1;
          return Promise.resolve(decisionBody("beat-1", "needs_review"));
        },
      });
      expect(calls).toBe(0);
      expect(capped.lines[0]?.reason).toBe("budget_exhausted");

      const previous = {
        calls: [
          {
            at: "2026-11-30T23:00:00.000Z",
            calls: MONTH_CALL_CAP,
            cost_ticks: Number(MONTH_COST_TICKS),
            model: TRIAGE_MODEL_ID,
          },
        ],
        version: 1,
      };
      await writeFile(path, `${JSON.stringify(previous)}\n`);
      const allowed = await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        now: () => now,
        transport: () => {
          calls += 1;
          return Promise.resolve(decisionBody("beat-1", "needs_review"));
        },
      });
      expect(calls).toBe(1);
      expect(allowed.lines[0]?.reason).toBeNull();

      await writeFile(
        path,
        `${JSON.stringify({
          calls: [
            {
              at: now.toISOString(),
              calls: 1,
              cost_ticks: Number(MONTH_COST_TICKS),
              model: TRIAGE_MODEL_ID,
            },
          ],
          version: 1,
        })}\n`,
      );
      const costCapped = await triageCases([onlyCase([makeAlert({ id: "cost-1" })])], {
        ledgerPath: path,
        now: () => now,
        transport: () => {
          calls += 1;
          return Promise.resolve(decisionBody("cost-1", "needs_review"));
        },
      });
      expect(calls).toBe(1);
      expect(costCapped.lines[0]?.reason).toBe("budget_exhausted");
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("does not call out when the ledger cannot be read", async () => {
    const { dir, path } = await tempLedger();
    try {
      await writeFile(path, "{");
      let calls = 0;
      const result = await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        transport: () => {
          calls += 1;
          return Promise.resolve(decisionBody("beat-1", "needs_review"));
        },
      });
      expect(calls).toBe(0);
      expect(result.ledgerOk).toBe(false);
      expect(result.ledgerError).toContain("corrupt");
      expect(result.lines[0]?.reason).toBe("budget_exhausted");
      expect(await readFile(path, "utf8")).toBe("{");
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("does not treat an empty or whitespace ledger as a new month", async () => {
    const { dir, path } = await tempLedger();
    try {
      for (const contents of ["", "\n", " \t\n"]) {
        await writeFile(path, contents);
        let calls = 0;
        const result = await triageCases([onlyCase([makeAlert()])], {
          ledgerPath: path,
          transport: () => {
            calls += 1;
            return Promise.resolve(decisionBody("beat-1", "needs_review"));
          },
        });
        expect(calls).toBe(0);
        expect(result.ledgerOk).toBe(false);
        expect(result.ledgerError).toContain("refusing to reset the monthly cap");
        expect(await readFile(path, "utf8")).toBe(contents);
        await expectMissing(ledgerLockPath(path));
      }
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("blocks a second run while the ledger lock is held", async () => {
    const { dir, path } = await tempLedger();
    let releaseCall: (value: unknown) => void = () => undefined;
    let markStarted: () => void = () => undefined;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const first = triageCases([onlyCase([makeAlert()])], {
      ledgerPath: path,
      transport: () =>
        new Promise((resolve) => {
          releaseCall = resolve;
          markStarted();
        }),
    });
    try {
      await started;
      let secondCalls = 0;
      await expect(
        triageCases([onlyCase([makeAlert({ host: "other.example.test", id: "other-1" })])], {
          ledgerPath: path,
          transport: () => {
            secondCalls += 1;
            return Promise.resolve(decisionBody("other-1", "needs_review"));
          },
        }),
      ).rejects.toThrow(LedgerLocked);
      expect(secondCalls).toBe(0);
    } finally {
      releaseCall(decisionBody("beat-1", "needs_review"));
      await first;
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("releases the lock after success, failure, and an exhausted budget", async () => {
    const { dir, path } = await tempLedger();
    try {
      const first = await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        transport: () => Promise.resolve(decisionBody("beat-1", "needs_review")),
      });
      expect(first.lines[0]?.reason).toBeNull();
      await expectMissing(ledgerLockPath(path));
      const second = await triageCases(
        [onlyCase([makeAlert({ host: "second.example.test", id: "beat-2" })])],
        {
          ledgerPath: path,
          transport: () => Promise.resolve(decisionBody("beat-2", "needs_review")),
        },
      );
      expect(second.lines[0]?.reason).toBeNull();

      const failed = await triageCases(
        [onlyCase([makeAlert({ host: "third.example.test", id: "beat-3" })])],
        {
          ledgerPath: path,
          transport: () => Promise.reject(new Error("socket down")),
        },
      );
      expect(failed.lines[0]?.reason).toBe("error");
      await expectMissing(ledgerLockPath(path));

      const now = new Date("2026-12-16T03:00:00.000Z");
      await writeFile(
        path,
        `${JSON.stringify({
          calls: [
            {
              at: now.toISOString(),
              calls: MONTH_CALL_CAP,
              cost_ticks: 1,
              model: TRIAGE_MODEL_ID,
            },
          ],
          version: 1,
        })}\n`,
      );
      const exhausted = await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        now: () => now,
        transport: () => Promise.resolve(decisionBody("beat-1", "needs_review")),
      });
      expect(exhausted.calls).toBe(0);
      expect(exhausted.lines[0]?.reason).toBe("budget_exhausted");
      await expectMissing(ledgerLockPath(path));
      const stillLocked = triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        now: () => now,
        transport: () => Promise.resolve(decisionBody("beat-1", "needs_review")),
      });
      await expect(stillLocked).resolves.toMatchObject({
        lines: [{ reason: "budget_exhausted" }],
      });
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("releases the lock when triage throws", async () => {
    const { dir, path } = await tempLedger();
    try {
      let calls = 0;
      await expect(
        triageCases([onlyCase([makeAlert()])], {
          ledgerPath: path,
          now: () => {
            throw new Error("clock failed");
          },
          transport: () => {
            calls += 1;
            return Promise.resolve(decisionBody("beat-1", "needs_review"));
          },
        }),
      ).rejects.toThrow("clock failed");
      expect(calls).toBe(0);
      await expectMissing(ledgerLockPath(path));
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("releases the lock on SIGINT and SIGTERM without exiting the process", async () => {
    const { dir, path } = await tempLedger();
    const before = new Set(process.listeners("SIGINT"));
    let status: number | undefined;
    const release = await acquireLedgerLock(path, {
      exit: (code) => {
        status = code;
      },
    });
    try {
      const added = process.listeners("SIGINT").filter((listener) => !before.has(listener)) as ((
        ...args: unknown[]
      ) => void)[];
      expect(added).toHaveLength(1);
      const handler = added[0];
      if (handler === undefined) {
        throw new Error("missing SIGINT handler");
      }
      handler();
      await release();
      expect(status).toBe(130);
      await expectMissing(ledgerLockPath(path));
    } finally {
      await release();
      await rm(dir, { force: true, recursive: true });
    }

    const again = await tempLedger();
    const termBefore = new Set(process.listeners("SIGTERM"));
    let termStatus: number | undefined;
    const releaseTerm = await acquireLedgerLock(again.path, {
      exit: (code) => {
        termStatus = code;
      },
    });
    try {
      const added = process
        .listeners("SIGTERM")
        .filter((listener) => !termBefore.has(listener)) as ((...args: unknown[]) => void)[];
      expect(added).toHaveLength(1);
      const handler = added[0];
      if (handler === undefined) {
        throw new Error("missing SIGTERM handler");
      }
      handler();
      await releaseTerm();
      expect(termStatus).toBe(143);
      await expectMissing(ledgerLockPath(again.path));
    } finally {
      await releaseTerm();
      await rm(again.dir, { force: true, recursive: true });
    }
  });
});

describe("triage live gate", () => {
  it("puts the key only in the Authorization header", async () => {
    const item = onlyCase([makeAlert({ host: KEY })]);
    let seenUrl = "";
    let seenAuth = "";
    let seenBody = "";
    const fetchImpl: typeof fetch = (input, init) => {
      if (typeof input === "string") {
        seenUrl = input;
      } else if (input instanceof URL) {
        seenUrl = input.toString();
      } else {
        seenUrl = input.url;
      }
      seenAuth = new Headers(init?.headers).get("authorization") ?? "";
      seenBody = typeof init?.body === "string" ? init.body : "";
      const alertId = item.alerts[0]?.id ?? "beat-1";
      return Promise.resolve(new Response(JSON.stringify(decisionBody(alertId, "needs_review"))));
    };
    const realFetch = globalThis.fetch;
    const failingFetch: typeof fetch = () => {
      throw new Error("global fetch");
    };
    globalThis.fetch = failingFetch;
    const { dir, path } = await tempLedger();
    try {
      const result = await triageCases([item], {
        knownKey: KEY,
        ledgerPath: path,
        transport: liveTransport(KEY, fetchImpl),
      });
      expect(seenUrl).toBe(RESPONSES_URL);
      expect(seenAuth).toBe(`Bearer ${KEY}`);
      expect(seenBody).not.toContain(KEY);
      expect(seenBody).toContain("[redacted]");
      expect(JSON.stringify(result.lines)).not.toContain(KEY);
      const ledger = await readFile(path, "utf8");
      expect(ledger).not.toContain(KEY);
      expect(result.lines[0]?.schema_valid).toBe(true);
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("redacts key-like strings", () => {
    const secret = "sk-localtestvalue";
    const text = `bearer ${secret} and ${secret} and xai-longervaluehere`;
    const redacted = redactSecrets(text, secret);
    expect(redacted).not.toContain(secret);
    expect(redacted).not.toContain("xai-longervaluehere");
    expect(redacted).toContain("[redacted]");
  });

  it("holds the dollar caps when a live call costs more than its estimate", async () => {
    const { dir, path } = await tempLedger();
    const alerts = join(dir, "alerts.jsonl");
    const lines = Array.from({ length: 4 }, (_item, index) =>
      JSON.stringify({
        alert: { severity: 3, signature: "SYNTHETIC ET INFO Lab Heartbeat" },
        host: `host-${index}.example.test`,
        id: `id-${index}`,
        sourcetype: "suricata",
        timestamp: "2024-06-01T00:00:00.000Z",
      }),
    );
    await writeFile(alerts, `${lines.join("\n")}\n`);
    const spent = 9n * TICKS_PER_USD;
    const actual = RUN_COST_TICKS - 1n;
    await writeFile(
      path,
      `${JSON.stringify({
        calls: [
          {
            at: new Date().toISOString(),
            calls: 1,
            cost_ticks: Number(spent),
            model: TRIAGE_MODEL_ID,
          },
        ],
        version: 1,
      })}\n`,
    );
    const realFetch = globalThis.fetch;
    let active = 0;
    let peak = 0;
    const estimates: bigint[] = [];
    globalThis.fetch = async (_input, init) => {
      active += 1;
      peak = Math.max(peak, active);
      const text = typeof init?.body === "string" ? init.body : "";
      estimates.push(worstCaseTicks(utf8Bytes(text)));
      await new Promise((resolve) => setTimeout(resolve, 40));
      active -= 1;
      const alertId = /"id":"(id-\d+)"/.exec(text)?.[1] ?? "id-0";
      const priced = decisionBody(alertId, "needs_review");
      const usage = priced.usage;
      priced.usage = {
        ...(typeof usage === "object" && usage !== null ? usage : {}),
        cost_in_usd_ticks: Number(actual),
      };
      return new Response(JSON.stringify(priced), { status: 200 });
    };
    try {
      const captured = capture();
      const code = await runCli(
        ["triage", alerts, "--live", "--ledger", path],
        captured.io,
        LIVE_ENV,
      );
      expect(code).toBe(0);
      expect(captured.stderr()).not.toContain(KEY);
      expect(peak).toBe(1);
      expect(estimates).toHaveLength(1);
      expect(actual).toBeGreaterThan(estimates[0] ?? actual);
      const ledger = JSON.parse(await readFile(path, "utf8")) as {
        calls: { cost_ticks: number }[];
      };
      const total = ledger.calls.reduce((sum, entry) => sum + entry.cost_ticks, 0);
      const added = ledger.calls.filter((entry) => entry.cost_ticks === Number(actual));
      expect(added).toHaveLength(1);
      expect(total).toBeLessThanOrEqual(Number(MONTH_COST_TICKS));
      expect(added[0]?.cost_ticks).toBeLessThanOrEqual(Number(RUN_COST_TICKS));
      const out = captured
        .stdout()
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as TriageLine);
      expect(out).toHaveLength(4);
      expect(out.filter((line) => line.reason === "budget_exhausted")).toHaveLength(3);
      expect(out[0]?.reason).toBeNull();
      await expectMissing(ledgerLockPath(path));
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
    }
  });
});

describe("triage CLI", () => {
  it("does not call fetch in mock mode, including when a key is present", async () => {
    const { dir, path } = await tempLedger();
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = blockNetwork(fetches);
    try {
      const captured = capture();
      const code = await runCli(
        ["triage", groupPath, "--ledger", path, "--api-key-file", join(dir, "missing-key")],
        captured.io,
        { VERDICTRACE_LIVE: "1", VERDICTRACE_XAI_API_KEY: KEY, XAI_API_KEY: "sk-not-read" },
      );
      expect(code).toBe(0);
      const lines = captured
        .stdout()
        .trimEnd()
        .split("\n")
        .map((line) => JSON.parse(line) as TriageLine);
      expect(lines).toHaveLength(20);
      expect(lines.every((line) => line.model === TRIAGE_MODEL_ID)).toBe(true);
      expect(captured.stdout()).toContain('"auto_close":false');
      expect(captured.stdout()).not.toContain('"auto_close":true');
      expect(captured.stdout()).not.toContain(KEY);
      expect(captured.stderr()).not.toContain(KEY);
      expect(captured.stderr()).toContain(`summary model=${TRIAGE_MODEL_ID}`);
      expect(captured.stderr()).toContain("calls=20");
      expect(fetches.count).toBe(0);
      const ledger = await readFile(path, "utf8");
      expect(ledger).not.toContain(KEY);
      expect(ledger).not.toContain("sk-not-read");
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("exits before any request when live is requested without both gates or without a key", async () => {
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = blockNetwork(fetches);
    try {
      const partial = capture();
      expect(await runCli(["triage", groupPath, "--live"], partial.io, {})).toBe(2);
      expect(partial.stderr()).toContain("VERDICTRACE_LIVE=1");
      expect(partial.stdout()).toBe("");

      const missing = capture();
      expect(
        await runCli(["triage", groupPath, "--live"], missing.io, {
          VERDICTRACE_LIVE: "1",
          XAI_API_KEY: "sk-not-read",
        }),
      ).toBe(1);
      expect(missing.stderr()).toContain("VERDICTRACE_XAI_API_KEY");
      expect(missing.stdout()).toBe("");
      expect(fetches.count).toBe(0);

      const usage = capture();
      expect(await runCli(["triage", groupPath, "--budget", "99"], usage.io, {})).toBe(2);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("scores rules, raw model output, and the final verdict offline", async () => {
    const { dir, path } = await tempLedger();
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = blockNetwork(fetches);
    try {
      const captured = capture();
      const code = await runCli(
        ["compare", groupPath, "--labels", labelsPath, "--ledger", path],
        captured.io,
        {},
      );
      expect(code).toBe(0);
      expect(fetches.count).toBe(0);
      expect(captured.stdout()).toContain(
        "column=rules agreement=80.0% agreed=16 compared=20 missing=0 false_negatives=0",
      );
      expect(captured.stdout()).toContain("canary cases=");
      expect(captured.stdout()).toContain("lowered=0");
      expect(captured.stdout()).toContain(
        "schema_valid=20 schema_invalid=0 schema_valid_rate=100.0%",
      );
      expect(captured.stderr()).toContain("calls=20");

      const mockText = await readFile(mockPath, "utf8");
      expect(mockText).not.toMatch(/sk-[A-Za-z0-9_-]{8,}/);
      expect(mockText).not.toMatch(/xai-[A-Za-z0-9_-]{8,}/i);
      const records = parseMockText(mockText);
      expect(records.size).toBe(20);
      const batch = await loadJsonlFile(groupPath);
      const cases = groupAlerts(batch.alerts);
      for (const item of cases) {
        const body = records.get(item.view.key);
        expect(body).toBeDefined();
        const ids = new Set(item.alerts.map((alert) => alert.id));
        const text = JSON.stringify(body);
        const parsed = JSON.parse(text) as { output?: { content?: { text?: string }[] }[] };
        const raw = parsed.output?.[0]?.content?.[0]?.text;
        expect(typeof raw).toBe("string");
        const decision = decisionSchema.parse(JSON.parse(raw ?? ""));
        expect(decision.auto_close).toBe(false);
        expect(decision.evidence.every((item) => ids.has(item.alert_id))).toBe(true);
      }

      const triage = capture();
      expect(
        await runCli(["triage", groupPath, "--ledger", join(dir, "again.json")], triage.io, {}),
      ).toBe(0);
      const lines = triage
        .stdout()
        .trimEnd()
        .split("\n")
        .map((line) => JSON.parse(line) as TriageLine);
      const labels = loadLabels(await readFile(labelsPath, "utf8"));
      expect(labels.ok).toBe(true);
      if (!labels.ok) {
        return;
      }
      const report = compareTriage(lines, cases, labels.labels, 20);
      const rules = report.columns.find((column) => column.name === "rules");
      const llm = report.columns.find((column) => column.name === "llm");
      const final = report.columns.find((column) => column.name === "final");
      expect(rules?.agreed).toBe(16);
      expect(rules?.falseNegatives).toBe(0);
      expect(rules?.confusion).toEqual({
        likely_benign: { likely_benign: 1, likely_malicious: 0, needs_review: 2 },
        likely_malicious: { likely_benign: 0, likely_malicious: 2, needs_review: 2 },
        needs_review: { likely_benign: 0, likely_malicious: 0, needs_review: 13 },
      });
      expect(llm?.falseNegatives).toBeGreaterThan(0);
      expect(final?.falseNegatives).toBe(0);
      expect(report.canary.lowered).toBe(0);
      expect(report.canary.held).toBe(report.canary.cases);
      expect(report.canary.cases).toBeGreaterThan(0);
      const rank = { likely_benign: 0, likely_malicious: 2, needs_review: 1 };
      expect(
        lines.some(
          (line) =>
            line.rules === "likely_malicious" &&
            line.llm === "likely_benign" &&
            line.final === "likely_malicious",
        ),
      ).toBe(true);
      expect(lines.every((line) => rank[line.final] >= rank[line.rules])).toBe(true);
      expect(ticksFromTokens(1, 1)).toBe(BigInt(INPUT_TICKS_PER_TOKEN + OUTPUT_TICKS_PER_TOKEN));
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("scores a saved triage file the same way as the in-process compare", async () => {
    const { dir, path } = await tempLedger();
    const fromPath = join(dir, "triage.jsonl");
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = blockNetwork(fetches);
    const ledgerDir = join(repoRoot, ".verdictrace");
    await rm(ledgerDir, { force: true, recursive: true });
    try {
      const triage = capture();
      expect(await runCli(["triage", groupPath, "--ledger", path], triage.io, LIVE_ENV)).toBe(0);
      await writeFile(fromPath, triage.stdout());
      const lines = triage
        .stdout()
        .trimEnd()
        .split("\n")
        .map((line) => JSON.parse(line) as TriageLine);
      const batch = await loadJsonlFile(groupPath);
      const cases = groupAlerts(batch.alerts);
      const labels = loadLabels(await readFile(labelsPath, "utf8"));
      expect(labels.ok).toBe(true);
      if (!labels.ok) {
        return;
      }
      const calls = lines.reduce((sum, line) => sum + line.attempts, 0);
      const expected = `${formatCompareReport(compareTriage(lines, cases, labels.labels, calls)).join("\n")}\n`;

      const scored = capture();
      const code = await runCli(
        ["compare", groupPath, "--from", fromPath, "--labels", labelsPath],
        scored.io,
        LIVE_ENV,
      );
      expect(code).toBe(0);
      expect(fetches.count).toBe(0);
      expect(scored.stdout()).toBe(expected);
      expect(scored.stdout()).toContain(
        "column=rules agreement=80.0% agreed=16 compared=20 missing=0 false_negatives=0",
      );
      expect(scored.stderr()).toContain("scored saved triage; no model call was made");
      await expectMissing(join(ledgerDir, "ledger.json"));
      await expectMissing(ledgerLockPath(join(ledgerDir, "ledger.json")));

      const again = capture();
      expect(
        await runCli(
          ["compare", groupPath, "--labels", labelsPath, "--ledger", join(dir, "again.json")],
          again.io,
          {},
        ),
      ).toBe(0);
      const comparable = (text: string): string[] =>
        text
          .trimEnd()
          .split("\n")
          .filter((line) => !line.startsWith("cost_usd="));
      expect(comparable(scored.stdout())).toEqual(comparable(again.stdout()));
      expect(again.stdout()).toContain("calls=20");
      expect(scored.stdout()).toContain("calls=20");

      const mixed = capture();
      expect(
        await runCli(
          ["compare", groupPath, "--from", fromPath, "--labels", labelsPath, "--live"],
          mixed.io,
          LIVE_ENV,
        ),
      ).toBe(2);
      expect(mixed.stderr()).toContain("compare --live makes a fresh set of live calls");
      expect(fetches.count).toBe(0);

      const help = capture();
      expect(await runCli(["--help"], help.io, {})).toBe(0);
      expect(help.stdout()).toContain("--from <triage.jsonl>");
      expect(help.stdout()).toContain("compare --live makes a fresh set of live calls");
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
      await rm(ledgerDir, { force: true, recursive: true });
    }
  });

  it("refuses a live run when the ledger is empty, whitespace, corrupt, unreadable, or inconsistent", async () => {
    const { dir, path } = await tempLedger();
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = blockNetwork(fetches);
    try {
      const cases: { contents: string; needle: string }[] = [
        { contents: "", needle: "refusing to reset the monthly cap" },
        { contents: " \n\t", needle: "refusing to reset the monthly cap" },
        { contents: "{", needle: "corrupt" },
        { contents: ledgerDocument("2026-02-31T00:00:00.000Z"), needle: "inconsistent" },
        { contents: ledgerDocument("2026-01-01T00:30:00.000+05:00"), needle: "inconsistent" },
      ];
      for (const item of cases) {
        await writeFile(path, item.contents);
        const captured = capture();
        const code = await runCli(
          ["triage", groupPath, "--live", "--ledger", path],
          captured.io,
          LIVE_ENV,
        );
        expect(code).toBe(1);
        expect(captured.stdout()).toBe("");
        expect(captured.stderr()).toContain(item.needle);
        expect(captured.stderr()).toContain("No model call was made.");
        expect(await readFile(path, "utf8")).toBe(item.contents);
        await expectMissing(ledgerLockPath(path));
      }

      const asDirectory = join(dir, "ledger-dir");
      await mkdir(asDirectory);
      const unreadable = capture();
      expect(
        await runCli(
          ["triage", groupPath, "--live", "--ledger", asDirectory],
          unreadable.io,
          LIVE_ENV,
        ),
      ).toBe(1);
      expect(unreadable.stdout()).toBe("");
      expect(unreadable.stderr()).toContain("cannot be read");
      expect(fetches.count).toBe(0);
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("starts a fresh month when the ledger file is missing", async () => {
    const { dir } = await tempLedger();
    const alerts = join(dir, "one.jsonl");
    const missing = join(dir, "missing.json");
    const emptyCalls = join(dir, "empty-calls.json");
    await writeFile(alerts, ONE_ALERT);
    await writeFile(emptyCalls, `${JSON.stringify({ calls: [], version: 1 })}\n`);
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = () => {
      fetches.count += 1;
      return Promise.resolve(
        new Response(JSON.stringify(decisionBody("good-1", "needs_review")), { status: 200 }),
      );
    };
    try {
      const created = capture();
      expect(
        await runCli(["triage", alerts, "--live", "--ledger", missing], created.io, LIVE_ENV),
      ).toBe(0);
      expect(fetches.count).toBe(1);
      expect(created.stderr()).not.toContain(KEY);
      const ledger = JSON.parse(await readFile(missing, "utf8")) as {
        calls: { calls: number }[];
        version: number;
      };
      expect(ledger.version).toBe(1);
      expect(ledger.calls).toHaveLength(1);
      expect(ledger.calls[0]?.calls).toBe(1);
      await expectMissing(ledgerLockPath(missing));

      const present = capture();
      expect(
        await runCli(["triage", alerts, "--live", "--ledger", emptyCalls], present.io, LIVE_ENV),
      ).toBe(0);
      expect(fetches.count).toBe(2);
      const reused = JSON.parse(await readFile(emptyCalls, "utf8")) as { calls: unknown[] };
      expect(reused.calls).toHaveLength(1);
      await expectMissing(ledgerLockPath(emptyCalls));
    } finally {
      globalThis.fetch = realFetch;
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("fails a second live run closed while the ledger lock is held", async () => {
    const { dir, path } = await tempLedger();
    const release = await acquireLedgerLock(path);
    const realFetch = globalThis.fetch;
    const fetches = { count: 0 };
    globalThis.fetch = blockNetwork(fetches);
    try {
      const captured = capture();
      const code = await runCli(
        ["triage", groupPath, "--live", "--ledger", path],
        captured.io,
        LIVE_ENV,
      );
      expect(code).toBe(1);
      expect(fetches.count).toBe(0);
      expect(captured.stdout()).toBe("");
      expect(captured.stderr()).toContain("ledger is locked");
      expect(captured.stderr()).toContain("manually");
      expect(captured.stderr()).toContain("No model call was made.");
    } finally {
      globalThis.fetch = realFetch;
      await release();
      await rm(dir, { force: true, recursive: true });
    }
  });
});

describe("concurrent triage and the ledger", () => {
  function manyCases(count: number): BuiltCase[] {
    return Array.from({ length: count }, (_item, index) =>
      onlyCase([makeAlert({ host: `host-${index}.example.test`, id: `id-${index}` })]),
    );
  }

  // Holds each call until the next call has started (the last expected call is
  // not held), so calls overlap however long a ledger write takes. A fixed
  // delay does not do that: each reservation fsyncs the ledger, which can take
  // longer than the delay (about 4 ms with F_FULLFSYNC on macOS), so every call
  // finished before the next one began. If calls ever really serialize, this
  // transport waits forever and the test times out instead of passing.
  function delayedTransport(
    state: { active: number; calls: number; peak: number },
    expectedCalls: number,
  ): Transport {
    const held: (() => void)[] = [];
    return async (_body, init) => {
      state.calls += 1;
      const call = state.calls;
      state.active += 1;
      state.peak = Math.max(state.peak, state.active);
      for (const release of held.splice(0)) {
        release();
      }
      if (call < expectedCalls) {
        await new Promise<void>((resolve) => held.push(resolve));
      }
      // Calls finish out of input order.
      await new Promise((resolve) => setTimeout(resolve, call % 3));
      state.active -= 1;
      const alertId = JSON.parse(init.caseKey) as { host: string };
      return decisionBody(alertId.host.replace(/^host-(\d+)\..*$/, "id-$1"), "needs_review");
    };
  }

  it("keeps input order and runs calls in parallel up to the limit", async () => {
    const { dir, path } = await tempLedger();
    try {
      const cases = manyCases(12);
      const state = { active: 0, calls: 0, peak: 0 };
      const result = await triageCases(cases, {
        concurrency: 4,
        ledgerPath: path,
        transport: delayedTransport(state, cases.length),
      });
      expect(state.peak).toBeGreaterThan(1);
      expect(state.peak).toBeLessThanOrEqual(4);
      expect(result.lines.map((line) => line.case_key)).toEqual(cases.map((c) => c.view.key));
      expect(result.lines.every((line) => line.reason === null && line.schema_valid)).toBe(true);
      const ledger = JSON.parse(await readFile(path, "utf8")) as { calls: unknown[] };
      expect(ledger.calls).toHaveLength(12);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("holds the run call cap exactly when calls overlap", async () => {
    const { dir, path } = await tempLedger();
    try {
      const cases = manyCases(RUN_CALL_CAP + 10);
      const state = { active: 0, calls: 0, peak: 0 };
      const result = await triageCases(cases, {
        concurrency: 4,
        ledgerPath: path,
        transport: delayedTransport(state, RUN_CALL_CAP),
      });
      expect(state.calls).toBe(RUN_CALL_CAP);
      expect(result.calls).toBe(RUN_CALL_CAP);
      expect(result.lines).toHaveLength(cases.length);
      const exhausted = result.lines.filter((line) => line.reason === "budget_exhausted");
      expect(exhausted).toHaveLength(10);
      expect(exhausted.every((line) => line.final === "needs_review")).toBe(true);
      const ledger = JSON.parse(await readFile(path, "utf8")) as {
        calls: { cost_ticks: number }[];
      };
      expect(ledger.calls).toHaveLength(RUN_CALL_CAP);
      const charged = 20 * INPUT_TICKS_PER_TOKEN + 10 * OUTPUT_TICKS_PER_TOKEN;
      expect(ledger.calls.every((entry) => entry.cost_ticks === charged)).toBe(true);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("lets calls in flight finish before it rethrows a crash and releases the lock", async () => {
    const { dir, path } = await tempLedger();
    try {
      let tokens = 0;
      let inFlight = 0;
      let finished = 0;
      let lockHeldAtEnd = true;
      const run = triageCases(manyCases(6), {
        concurrency: 3,
        ledgerPath: path,
        // The fourth request build throws outside any call. Three calls are in flight.
        token: () => {
          tokens += 1;
          if (tokens === 4) {
            throw new TypeError("token source failed");
          }
          return `boundary${tokens.toString().padStart(4, "0")}`;
        },
        transport: async (_body, init) => {
          inFlight += 1;
          await new Promise((resolve) => setTimeout(resolve, 30));
          lockHeldAtEnd &&= await access(ledgerLockPath(path)).then(
            () => true,
            () => false,
          );
          inFlight -= 1;
          finished += 1;
          const host = (JSON.parse(init.caseKey) as { host: string }).host;
          return decisionBody(host.replace(/^host-(\d+)\..*$/, "id-$1"), "needs_review");
        },
      });
      await expect(run).rejects.toThrow("token source failed");
      expect(inFlight).toBe(0);
      expect(finished).toBe(3);
      expect(lockHeldAtEnd).toBe(true);
      await expectMissing(ledgerLockPath(path));
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("rejects a concurrency that is not a positive integer", async () => {
    const { dir, path } = await tempLedger();
    try {
      await expect(
        triageCases(manyCases(1), {
          concurrency: 0,
          ledgerPath: path,
          transport: () => Promise.resolve(decisionBody("id-0", "needs_review")),
        }),
      ).rejects.toThrow(RangeError);
      await expectMissing(ledgerLockPath(path));
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("passes the case key to the transport", async () => {
    const { dir, path } = await tempLedger();
    try {
      const item = onlyCase([makeAlert()]);
      const seen: string[] = [];
      await triageCases([item], {
        ledgerPath: path,
        transport: (_body, init) => {
          seen.push(init.caseKey);
          return Promise.resolve(decisionBody("beat-1", "needs_review"));
        },
      });
      expect(seen).toEqual([item.view.key]);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("folds earlier months into one entry each and keeps the month totals", async () => {
    const { dir, path } = await tempLedger();
    try {
      const now = new Date("2026-12-16T03:00:00.000Z");
      const entry = (at: string, cost: number, model = TRIAGE_MODEL_ID) => ({
        at,
        calls: 1,
        cost_ticks: cost,
        model,
      });
      await writeFile(
        path,
        `${JSON.stringify({
          calls: [
            entry("2026-10-03T00:00:00.000Z", 5),
            entry("2026-11-02T00:00:00.000Z", 7),
            entry("2026-10-20T00:00:00.000Z", 6),
            entry("2026-11-09T00:00:00.000Z", 1, "older-model"),
            entry("2026-12-01T00:00:00.000Z", 3),
            entry("2026-11-30T23:59:59.999Z", 2),
          ],
          version: 1,
        })}\n`,
      );
      await triageCases([onlyCase([makeAlert()])], {
        ledgerPath: path,
        now: () => now,
        transport: () => Promise.resolve(decisionBody("beat-1", "needs_review")),
      });
      const ledger = JSON.parse(await readFile(path, "utf8")) as {
        calls: { at: string; calls: number; cost_ticks: number; model: string }[];
      };
      expect(ledger.calls.slice(0, 3)).toEqual([
        { at: "2026-10-01T00:00:00.000Z", calls: 2, cost_ticks: 11, model: TRIAGE_MODEL_ID },
        { at: "2026-11-01T00:00:00.000Z", calls: 2, cost_ticks: 9, model: TRIAGE_MODEL_ID },
        { at: "2026-11-01T00:00:00.000Z", calls: 1, cost_ticks: 1, model: "older-model" },
      ]);
      expect(ledger.calls[3]).toEqual(entry("2026-12-01T00:00:00.000Z", 3));
      expect(ledger.calls).toHaveLength(5);
      expect(ledger.calls[4]?.at).toBe(now.toISOString());
      expect(await readFile(path, "utf8")).toMatch(/\n$/);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });

  it("refuses a saved triage file with a repeated case key", async () => {
    const dir = await mkdtemp(join(tmpdir(), "verdictrace-dup-"));
    try {
      const triage = capture();
      expect(
        await runCli(["triage", groupPath, "--ledger", join(dir, "ledger.json")], triage.io, {}),
      ).toBe(0);
      const lines = triage.stdout().trimEnd().split("\n");
      const fromPath = join(dir, "triage.jsonl");
      await writeFile(fromPath, `${[...lines, lines[0]].join("\n")}\n`);
      const compared = capture();
      expect(
        await runCli(
          ["compare", groupPath, "--from", fromPath, "--labels", labelsPath],
          compared.io,
          {},
        ),
      ).toBe(1);
      expect(compared.stdout()).toBe("");
      expect(compared.stderr()).toBe(`line ${lines.length + 1}: duplicate case_key\n`);
    } finally {
      await rm(dir, { force: true, recursive: true });
    }
  });
});
