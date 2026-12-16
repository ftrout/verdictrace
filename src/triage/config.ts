// Model and prices are pinned here. Caps are constants. The CLI cannot raise them.
//
// Docs used for the request shape and this id (checked 2026-12-16):
// - https://docs.x.ai/api/models
//   grok-4.7 is the model name. The only alias listed is grok-4.7-latest.
//   No dated snapshot id is listed, so the pin is the model name, not the alias.
//   us-east-1 and us-west-2: promptTextTokenPrice 20000, completionTextTokenPrice 60000.
//   Those tick rates are $2.00 / 1M input tokens and $6.00 / 1M output tokens
//   when one tick is 1e-10 USD.
// - https://docs.x.ai/docs/guides/structured-outputs
//   Responses API text.format { type: "json_schema", name, schema, strict }.
// - https://docs.x.ai/docs/guides/reasoning
//   reasoning.effort "low" | "medium" | "high" | "xhigh". grok-4.7 defaults to high
//   and rejects "none".
// - https://docs.x.ai/developers/rest-api-reference/inference/responses
//   POST /v1/responses. Response output[].type "message", content[].type "output_text",
//   usage.input_tokens, usage.output_tokens, usage.output_tokens_details.reasoning_tokens,
//   usage.cost_in_usd_ticks, status, store, max_output_tokens.

export const TRIAGE_MODEL_ID = "grok-4.7";

export const RESPONSES_URL = "https://api.x.ai/v1/responses";

export const INPUT_USD_PER_MILLION = 2;
export const OUTPUT_USD_PER_MILLION = 6;

// Catalog tick prices. 20000 * 1e-10 USD = $2 / 1M. 60000 * 1e-10 USD = $6 / 1M.
export const INPUT_TICKS_PER_TOKEN = 20_000;
export const OUTPUT_TICKS_PER_TOKEN = 60_000;
export const TICKS_PER_USD = 10_000_000_000n;

// Includes reasoning tokens, per the Responses API. Low effort still reasons.
export const MAX_OUTPUT_TOKENS = 2048;

export const REQUEST_TIMEOUT_MS = 30_000;

// Live cases with a call in flight at once. Every reservation is still checked
// against the caps one at a time before its call is made.
export const LIVE_CONCURRENCY = 4;

export const RUN_COST_USD = 1;
export const RUN_CALL_CAP = 25;
export const MONTH_COST_USD = 10;
export const MONTH_CALL_CAP = 250;

export const RUN_COST_TICKS = BigInt(RUN_COST_USD) * TICKS_PER_USD;
export const MONTH_COST_TICKS = BigInt(MONTH_COST_USD) * TICKS_PER_USD;

export function utf8Bytes(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

// Upper bound: one billed input token per UTF-8 byte, plus the full output cap.
export function worstCaseTicks(inputBytes: number): bigint {
  const bytes = BigInt(Math.max(0, Math.floor(inputBytes)));
  return (
    bytes * BigInt(INPUT_TICKS_PER_TOKEN) +
    BigInt(MAX_OUTPUT_TOKENS) * BigInt(OUTPUT_TICKS_PER_TOKEN)
  );
}

export function ticksFromTokens(inputTokens: number, outputTokens: number): bigint {
  const input = BigInt(Math.max(0, Math.floor(inputTokens)));
  const output = BigInt(Math.max(0, Math.floor(outputTokens)));
  return input * BigInt(INPUT_TICKS_PER_TOKEN) + output * BigInt(OUTPUT_TICKS_PER_TOKEN);
}

export function formatUsdFromTicks(ticks: bigint): string {
  if (ticks < 0n) {
    throw new Error("cost ticks are negative");
  }
  const whole = ticks / TICKS_PER_USD;
  const fraction = (ticks % TICKS_PER_USD).toString().padStart(10, "0");
  return `${whole.toString()}.${fraction}`;
}

export function ticksFromUsd(text: string): bigint {
  const match = /^(\d+)\.(\d{10})$/.exec(text);
  const whole = match?.[1];
  const fraction = match?.[2];
  if (whole === undefined || fraction === undefined) {
    throw new Error("cost format");
  }
  return BigInt(whole) * TICKS_PER_USD + BigInt(fraction);
}
