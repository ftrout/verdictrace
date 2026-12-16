import { z } from "zod";

import { verdictSchema, type Verdict } from "../baseline/rules.js";
import { decisionFlagSchema, type DecisionFlag } from "../schema/decision.js";
import { isRecord } from "../shared.js";

export const POLICY_SOURCES = ["llm", "rules", "tamper"] as const;

export const policySourceSchema = z.enum(POLICY_SOURCES);

// likely_benign < needs_review < likely_malicious. Array order elsewhere is alphabetical.
export const VERDICT_RANK: Readonly<Record<Verdict, number>> = {
  likely_benign: 0,
  likely_malicious: 2,
  needs_review: 1,
};

export const policyResultSchema = z.strictObject({
  auto_close: z.literal(false),
  decided_by: policySourceSchema,
  final: verdictSchema,
  llm: verdictSchema.nullable(),
  rules: verdictSchema,
  tamper: verdictSchema,
});

export type PolicySource = z.infer<typeof policySourceSchema>;
export type PolicyResult = z.infer<typeof policyResultSchema>;

function verdictRank(verdict: Verdict): number {
  return VERDICT_RANK[verdict];
}

// A verdict string, or an object with a verdict string. Anything else is invalid.
// Invalid output is ignored. This function does not call the value.
function readLlmVerdict(llm: unknown): Verdict | undefined {
  try {
    if (typeof llm === "string") {
      const parsed = verdictSchema.safeParse(llm);
      return parsed.success ? parsed.data : undefined;
    }
    // Own property only. A verdict inherited from the prototype is not model output.
    if (!isRecord(llm) || !Object.hasOwn(llm, "verdict")) {
      return undefined;
    }
    const parsed = verdictSchema.safeParse(llm.verdict);
    return parsed.success ? parsed.data : undefined;
  } catch {
    return undefined;
  }
}

export type PolicyOptions = {
  // The model call failed (invalid output, refusal, timeout, error, or no
  // budget). That holds the floor at needs_review like a tamper flag does.
  failed?: boolean;
};

export function tamperFloor(flags: readonly DecisionFlag[], failed = false): Verdict {
  return flags.length > 0 || failed ? "needs_review" : "likely_benign";
}

// final = max(rules, tamper floor, llm). A later input that only ties did not raise.
// decided_by is the earliest of rules, tamper, llm that reached final.
// auto_close is always false, including when an llm object sets it true.
export function policy(
  rules: Verdict,
  tamper: readonly DecisionFlag[],
  llm?: unknown,
  options: PolicyOptions = {},
): PolicyResult {
  const rulesVerdict = verdictSchema.parse(rules);
  const flags = z.array(decisionFlagSchema).parse([...tamper]);
  const floor = tamperFloor(flags, options.failed === true);
  const llmVerdict = readLlmVerdict(llm);

  let final: Verdict = rulesVerdict;
  let decidedBy: PolicySource = "rules";
  if (verdictRank(floor) > verdictRank(final)) {
    final = floor;
    decidedBy = "tamper";
  }
  if (llmVerdict !== undefined && verdictRank(llmVerdict) > verdictRank(final)) {
    final = llmVerdict;
    decidedBy = "llm";
  }

  return policyResultSchema.parse({
    auto_close: false,
    decided_by: decidedBy,
    final,
    llm: llmVerdict ?? null,
    rules: rulesVerdict,
    tamper: floor,
  });
}
