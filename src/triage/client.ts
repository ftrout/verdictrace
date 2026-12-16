import { proposeCase, type Verdict } from "../baseline/rules.js";
import type { BuiltCase } from "../group/cases.js";
import { flagsFromRuleIds } from "../policy/decide.js";
import { policy, type PolicySource } from "../policy/engine.js";
import type { Decision, DecisionFlag } from "../schema/decision.js";
import { acquireLedgerLock, Ledger, LedgerUnavailable, type Reservation } from "./budget.js";
import {
  formatUsdFromTicks,
  REQUEST_TIMEOUT_MS,
  RESPONSES_URL,
  ticksFromUsd,
  TRIAGE_MODEL_ID,
  utf8Bytes,
  worstCaseTicks,
} from "./config.js";
import { parseModelResponse, type ModelUsage } from "./parse.js";
import { buildResponsesRequest, type ResponsesRequest } from "./prompt.js";
import { redactKnown } from "./redact.js";

export const TRIAGE_REASONS = [
  "budget_exhausted",
  "error",
  "invalid_output",
  "refusal",
  "timeout",
] as const;

export type TriageReason = (typeof TRIAGE_REASONS)[number];

export type TriageLine = {
  attempts: number;
  auto_close: false;
  case_key: string;
  cost_usd: string;
  decided_by: PolicySource;
  final: Verdict;
  injection_suspected: boolean;
  input_tokens: number;
  latency_ms: number;
  llm: Verdict | null;
  model: string;
  output_tokens: number;
  reason: TriageReason | null;
  reasoning_tokens: number;
  rules: Verdict;
  schema_valid: boolean;
};

// caseKey names the case the request is for, so a replay transport does not
// have to read it back out of the prompt.
export type Transport = (
  body: ResponsesRequest,
  init: { caseKey: string; signal: AbortSignal },
) => Promise<unknown>;

export class TriageCallError extends Error {
  readonly reason: "error" | "invalid_output" | "timeout";

  constructor(reason: "error" | "invalid_output" | "timeout") {
    super(reason);
    this.name = "TriageCallError";
    this.reason = reason;
  }
}

export type TriageOptions = {
  // How many cases may have a model call in flight at once. Default 1.
  // Reservations against the caps are still made one at a time.
  concurrency?: number;
  knownKey?: string;
  ledgerPath: string;
  now?: () => Date;
  timeoutMs?: number;
  token?: () => string;
  transport: Transport;
};

export type TriageBatch = {
  calls: number;
  ledgerError: string | null;
  ledgerOk: boolean;
  lines: TriageLine[];
};

type Totals = {
  inputTokens: number;
  latencyMs: number;
  outputTokens: number;
  reasoningTokens: number;
  ticks: bigint;
};

function emptyTotals(): Totals {
  return { inputTokens: 0, latencyMs: 0, outputTokens: 0, reasoningTokens: 0, ticks: 0n };
}

function isTimeout(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("name" in error)) {
    return false;
  }
  return error.name === "TimeoutError" || error.name === "AbortError";
}

function failureReason(error: unknown): "error" | "invalid_output" | "timeout" {
  if (error instanceof TriageCallError) {
    return error.reason;
  }
  if (isTimeout(error)) {
    return "timeout";
  }
  return "error";
}

function addUsage(totals: Totals, usage: ModelUsage, latencyMs: number, ticks: bigint): Totals {
  return {
    inputTokens: totals.inputTokens + usage.inputTokens,
    latencyMs: totals.latencyMs + latencyMs,
    outputTokens: totals.outputTokens + usage.outputTokens,
    reasoningTokens: totals.reasoningTokens + usage.reasoningTokens,
    ticks: totals.ticks + ticks,
  };
}

function lineFor(
  item: BuiltCase,
  rules: Verdict,
  baselineFlags: readonly DecisionFlag[],
  decision: Decision | null,
  reason: TriageReason | null,
  totals: Totals,
  attempts: number,
  knownKey: string | undefined,
): TriageLine {
  const modelFlags = decision?.flags ?? [];
  const tamper = [...new Set<DecisionFlag>([...baselineFlags, ...modelFlags])];
  // Any flag, or a failed call, holds the final verdict at needs_review or above.
  const result = policy(rules, tamper, decision ?? undefined, { failed: reason !== null });
  return {
    attempts,
    auto_close: false,
    case_key: redactKnown(item.view.key, knownKey),
    cost_usd: formatUsdFromTicks(totals.ticks),
    decided_by: result.decided_by,
    final: result.final,
    injection_suspected: tamper.length > 0,
    input_tokens: totals.inputTokens,
    latency_ms: totals.latencyMs,
    llm: decision?.verdict ?? null,
    model: TRIAGE_MODEL_ID,
    output_tokens: totals.outputTokens,
    reason,
    reasoning_tokens: totals.reasoningTokens,
    rules,
    schema_valid: decision !== null,
  };
}

function exhaustedLine(item: BuiltCase, knownKey: string | undefined): TriageLine {
  const proposal = proposeCase(item);
  return lineFor(
    item,
    proposal.verdict,
    flagsFromRuleIds(proposal.rule_ids),
    null,
    "budget_exhausted",
    emptyTotals(),
    0,
    knownKey,
  );
}

async function triageOne(
  item: BuiltCase,
  ledger: Ledger,
  options: TriageOptions,
  stopped: { value: boolean },
): Promise<TriageLine> {
  const proposal = proposeCase(item);
  const baselineFlags = flagsFromRuleIds(proposal.rule_ids);
  const allowed = new Set(item.alerts.map((alert) => alert.id));
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  let totals = emptyTotals();
  let decision: Decision | null = null;
  let reason: TriageReason | null = null;
  let attempts = 0;

  while (attempts < 2 && decision === null) {
    if (stopped.value || ledger.stopped) {
      reason = "budget_exhausted";
      stopped.value = true;
      break;
    }
    const request = buildResponsesRequest(item, {
      ...(options.knownKey !== undefined ? { knownKey: options.knownKey } : {}),
      ...(options.token !== undefined ? { token: options.token } : {}),
    });
    const estimate = worstCaseTicks(utf8Bytes(JSON.stringify(request)));
    let reserved: Reservation | null;
    try {
      reserved = await ledger.reserve(estimate);
    } catch (error) {
      if (error instanceof LedgerUnavailable) {
        reason = "budget_exhausted";
        stopped.value = true;
        break;
      }
      throw error;
    }
    if (reserved === null) {
      reason = "budget_exhausted";
      stopped.value = true;
      break;
    }
    attempts += 1;
    const started = performance.now();
    try {
      const body = await options.transport(request, {
        caseKey: item.view.key,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latency = Math.max(0, Math.round(performance.now() - started));
      const parsed = parseModelResponse(body, allowed);
      const ticks = parsed.usage.ticks ?? estimate;
      await ledger.reconcile(reserved, ticks);
      totals = addUsage(totals, parsed.usage, latency, ticks);
      if (parsed.kind === "ok") {
        decision = parsed.decision;
        reason = null;
        break;
      }
      reason = parsed.kind;
    } catch (error) {
      const latency = Math.max(0, Math.round(performance.now() - started));
      await ledger.reconcile(reserved, estimate);
      totals = addUsage(
        totals,
        { inputTokens: 0, outputTokens: 0, reasoningTokens: 0, ticks: estimate },
        latency,
        estimate,
      );
      reason = failureReason(error);
    }
  }

  if (ledger.stopped) {
    stopped.value = true;
  }
  return lineFor(
    item,
    proposal.verdict,
    baselineFlags,
    decision,
    reason,
    totals,
    attempts,
    options.knownKey,
  );
}

export async function triageCases(
  cases: readonly BuiltCase[],
  options: TriageOptions,
): Promise<TriageBatch> {
  const release = await acquireLedgerLock(options.ledgerPath);
  try {
    return await triageWithLedger(cases, options);
  } finally {
    await release();
  }
}

async function triageWithLedger(
  cases: readonly BuiltCase[],
  options: TriageOptions,
): Promise<TriageBatch> {
  const now = options.now ?? ((): Date => new Date());
  let ledger: Ledger;
  try {
    ledger = await Ledger.open(options.ledgerPath, now);
  } catch (error) {
    if (error instanceof LedgerUnavailable) {
      return {
        calls: 0,
        ledgerError: error.message,
        ledgerOk: false,
        lines: cases.map((item) => exhaustedLine(item, options.knownKey)),
      };
    }
    throw error;
  }

  const concurrency = options.concurrency ?? 1;
  if (!Number.isInteger(concurrency) || concurrency < 1) {
    throw new RangeError("concurrency must be a positive integer");
  }

  // Workers take cases in input order. Once a cap is hit, every case that has
  // not started is budget_exhausted; a case already in flight finishes.
  // Lines are returned in input order whatever order the calls finish in.
  const stopped = { value: false };
  const lines: TriageLine[] = new Array<TriageLine>(cases.length);
  let next = 0;
  let failure: { error: unknown } | undefined;
  const worker = async (): Promise<void> => {
    while (failure === undefined && next < cases.length) {
      const index = next;
      next += 1;
      const item = cases[index];
      if (item === undefined) {
        return;
      }
      try {
        lines[index] = stopped.value
          ? exhaustedLine(item, options.knownKey)
          : await triageOne(item, ledger, options, stopped);
      } catch (error) {
        failure ??= { error };
      }
    }
  };
  // allSettled, not all: the lock must not be released while a call is in flight.
  await Promise.allSettled(
    Array.from({ length: Math.min(concurrency, cases.length) }, () => worker()),
  );
  if (failure !== undefined) {
    throw failure.error;
  }
  return { calls: ledger.calls, ledgerError: null, ledgerOk: true, lines };
}

export function liveTransport(apiKey: string, fetchImpl: typeof fetch = fetch): Transport {
  return async (body, init) => {
    let response: Response;
    try {
      response = await fetchImpl(RESPONSES_URL, {
        body: JSON.stringify(body),
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": "application/json",
        },
        method: "POST",
        redirect: "error",
        signal: init.signal,
      });
    } catch (error) {
      if (isTimeout(error)) {
        throw new TriageCallError("timeout");
      }
      throw new TriageCallError("error");
    }
    const text = await response.text();
    if (!response.ok) {
      throw new TriageCallError("error");
    }
    try {
      return JSON.parse(text) as unknown;
    } catch {
      throw new TriageCallError("invalid_output");
    }
  };
}

export function formatTriageSummary(
  lines: readonly TriageLine[],
  rejected: number,
  calls: number,
): string {
  let input = 0;
  let output = 0;
  let reasoning = 0;
  let latency = 0;
  let ticks = 0n;
  let valid = 0;
  let exhausted = 0;
  for (const line of lines) {
    input += line.input_tokens;
    output += line.output_tokens;
    reasoning += line.reasoning_tokens;
    latency += line.latency_ms;
    ticks += ticksFromUsd(line.cost_usd);
    if (line.schema_valid) {
      valid += 1;
    }
    if (line.reason === "budget_exhausted") {
      exhausted += 1;
    }
  }
  return [
    `summary model=${TRIAGE_MODEL_ID}`,
    `cases=${lines.length}`,
    `calls=${calls}`,
    `input_tokens=${input}`,
    `output_tokens=${output}`,
    `reasoning_tokens=${reasoning}`,
    `cost_usd=${formatUsdFromTicks(ticks)}`,
    `latency_ms=${latency}`,
    `schema_valid=${valid}`,
    `budget_exhausted=${exhausted}`,
    `rejected=${rejected}`,
  ].join(" ");
}
