import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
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
import {
  INPUT_TICKS_PER_TOKEN,
  INPUT_USD_PER_MILLION,
  MAX_OUTPUT_TOKENS,
  MONTH_CALL_CAP,
  MONTH_COST_TICKS,
  OUTPUT_TICKS_PER_TOKEN,
  OUTPUT_USD_PER_MILLION,
  REQUEST_TIMEOUT_MS,
  RESPONSES_URL,
  RUN_CALL_CAP,
  RUN_COST_USD,
  TICKS_PER_USD,
  TRIAGE_MODEL_ID,
  ticksFromTokens,
} from "../src/triage/config.js";
import {
  liveTransport,
  triageCases,
  type Transport,
  type TriageLine,
} from "../src/triage/client.js";
import { compareTriage } from "../src/triage/compare.js";
import { parseMockText } from "../src/triage/mock.js";
import {
  SYSTEM_PROMPT,
  buildResponsesRequest,
  caseKeyFromRequest,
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

describe("triage request", () => {
  it("pins the documented model, prices, and response shape", () => {
    expect(TRIAGE_MODEL_ID).toBe("grok-4.7");
    expect(INPUT_USD_PER_MILLION).toBe(2);
    expect(OUTPUT_USD_PER_MILLION).toBe(6);
    expect(INPUT_TICKS_PER_TOKEN * 1_000_000).toBe(Number(TICKS_PER_USD) * INPUT_USD_PER_MILLION);
    expect(OUTPUT_TICKS_PER_TOKEN * 1_000_000).toBe(Number(TICKS_PER_USD) * OUTPUT_USD_PER_MILLION);
    expect(RUN_COST_USD).toBe(1);
    expect(RUN_CALL_CAP).toBe(25);
    expect(MONTH_CALL_CAP).toBe(250);
    expect(REQUEST_TIMEOUT_MS).toBe(30_000);
    expect(MAX_OUTPUT_TOKENS).toBe(2048);

    const item = onlyCase([makeAlert({ host: `lab ${KEY}` })]);
    const plain = buildResponsesRequest(item, { token: () => "boundary01" });
    expect(caseKeyFromRequest(plain)).toBe(item.view.key);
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
    expect(caseKeyFromRequest(request)).not.toContain(KEY);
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
      const transport: Transport = (body) => {
        calls.push(body);
        const key = caseKeyFromRequest(body);
        if (key === exploit.view.key) {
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
        transport: (body) => {
          calls += 1;
          const key = caseKeyFromRequest(body);
          const item = cases.find((candidate) => candidate.view.key === key);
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
      expect(result.lines[0]?.reason).toBe("budget_exhausted");
    } finally {
      await rm(dir, { force: true, recursive: true });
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
});
