import { z } from "zod";

import { verdictSchema, type Verdict } from "../baseline/rules.js";

export const DECISION_FLAGS = ["canary", "injection", "instruction-like"] as const;

export const decisionFlagSchema = z.enum(DECISION_FLAGS);

// Rules-only weights. A model does not set these, and they are not a score.
export const DECISION_CONFIDENCE: Record<Verdict, number> = {
  likely_benign: 0.6,
  likely_malicious: 0.9,
  needs_review: 0.4,
};

export const evidenceSchema = z.strictObject({
  alert_id: z.string().min(1),
  field: z.string().min(1),
  quote: z.string().min(1),
});

export const decisionSchema = z.strictObject({
  auto_close: z.literal(false),
  confidence: z.number().min(0).max(1),
  evidence: z.array(evidenceSchema),
  flags: z.array(decisionFlagSchema),
  verdict: verdictSchema,
});

export type DecisionFlag = z.infer<typeof decisionFlagSchema>;
export type Evidence = z.infer<typeof evidenceSchema>;
export type Decision = z.infer<typeof decisionSchema>;
