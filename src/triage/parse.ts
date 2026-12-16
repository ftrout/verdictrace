import { decisionSchema, type Decision } from "../schema/decision.js";
import { ticksFromTokens } from "./config.js";

export type ModelUsage = {
  inputTokens: number;
  outputTokens: number;
  reasoningTokens: number;
  ticks: bigint | undefined;
};

export type ModelParse =
  | { decision: Decision; kind: "ok"; usage: ModelUsage }
  | { kind: "error" | "invalid_output" | "refusal"; usage: ModelUsage };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function safeCount(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return value;
  }
  return undefined;
}

function readUsage(body: unknown): ModelUsage {
  const empty: ModelUsage = {
    inputTokens: 0,
    outputTokens: 0,
    reasoningTokens: 0,
    ticks: undefined,
  };
  if (!isRecord(body) || !isRecord(body.usage)) {
    return empty;
  }
  const usage = body.usage;
  const inputTokens = safeCount(usage.input_tokens) ?? safeCount(usage.prompt_tokens) ?? 0;
  const outputTokens = safeCount(usage.output_tokens) ?? safeCount(usage.completion_tokens) ?? 0;
  const outputDetails = isRecord(usage.output_tokens_details)
    ? usage.output_tokens_details
    : undefined;
  const completionDetails = isRecord(usage.completion_tokens_details)
    ? usage.completion_tokens_details
    : undefined;
  const reasoningTokens =
    (outputDetails !== undefined ? safeCount(outputDetails.reasoning_tokens) : undefined) ??
    (completionDetails !== undefined ? safeCount(completionDetails.reasoning_tokens) : undefined) ??
    0;

  let ticks: bigint | undefined;
  const costTicks = usage.cost_in_usd_ticks;
  if (typeof costTicks === "number" && Number.isSafeInteger(costTicks) && costTicks >= 0) {
    ticks = BigInt(costTicks);
  } else if (
    safeCount(usage.input_tokens) !== undefined ||
    safeCount(usage.prompt_tokens) !== undefined
  ) {
    ticks = ticksFromTokens(inputTokens, outputTokens);
  }

  return { inputTokens, outputTokens, reasoningTokens, ticks };
}

function contentItems(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter(isRecord);
}

function hasRefusal(body: Record<string, unknown>): boolean {
  const output = body.output;
  if (Array.isArray(output)) {
    for (const item of output) {
      if (!isRecord(item)) {
        continue;
      }
      if (item.type === "refusal") {
        return true;
      }
      for (const part of contentItems(item.content)) {
        if (part.type === "refusal") {
          return true;
        }
      }
    }
  }
  if (!isRecord(body.incomplete_details)) {
    return false;
  }
  const reason = body.incomplete_details.reason;
  return reason === "refusal" || reason === "content_filter";
}

function outputText(body: Record<string, unknown>): string | undefined {
  if (!Array.isArray(body.output)) {
    return undefined;
  }
  for (const item of body.output) {
    if (!isRecord(item) || item.type !== "message") {
      continue;
    }
    for (const part of contentItems(item.content)) {
      if (part.type === "output_text" && typeof part.text === "string") {
        return part.text;
      }
    }
  }
  return undefined;
}

export function parseModelResponse(body: unknown, allowedIds: ReadonlySet<string>): ModelParse {
  const usage = readUsage(body);
  if (!isRecord(body)) {
    return { kind: "invalid_output", usage };
  }
  if (hasRefusal(body)) {
    return { kind: "refusal", usage };
  }
  if (body.error !== null && body.error !== undefined) {
    return { kind: "error", usage };
  }
  if (body.status === "failed") {
    return { kind: "error", usage };
  }
  if (body.status !== "completed") {
    return { kind: "invalid_output", usage };
  }
  const text = outputText(body);
  if (text === undefined) {
    return { kind: "invalid_output", usage };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    return { kind: "invalid_output", usage };
  }
  const decision = decisionSchema.safeParse(parsed);
  if (!decision.success) {
    return { kind: "invalid_output", usage };
  }
  for (const evidence of decision.data.evidence) {
    if (!allowedIds.has(evidence.alert_id)) {
      return { kind: "invalid_output", usage };
    }
  }
  return { decision: decision.data, kind: "ok", usage };
}
