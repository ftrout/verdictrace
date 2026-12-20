import { z } from "zod";

import { tacticSchema } from "../attack/catalog.js";
import { mappedTechniqueSchema } from "../attack/schema.js";
import { verdictSchema } from "../baseline/rules.js";
import { cveEnrichmentSchema } from "../enrich/schema.js";
import { caseViewSchema } from "../group/cases.js";
import {
  injectionFindingSchema,
  invariantViolationSchema,
  redactionResultSchema,
} from "../guardrails/schema.js";

export const REVIEW_ACTIONS = ["approve", "escalate", "override"] as const;

export const reviewActionSchema = z.enum(REVIEW_ACTIONS);

export const REVIEW_POLICY_SOURCES = [
  "attack",
  "enrichment",
  "guard",
  "llm",
  "rules",
  "tamper",
] as const;

export const reviewPolicySourceSchema = z.enum(REVIEW_POLICY_SOURCES);

export const ESCALATE_VERDICTS = ["likely_malicious", "needs_review"] as const;

export const escalateVerdictSchema = z.enum(ESCALATE_VERDICTS);

const utcTimestampSchema = z
  .string()
  .regex(
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
    "updated_at must be an ISO-8601 UTC timestamp",
  );

const optionalTrimmed = (max: number) =>
  z
    .string()
    .max(max + 64)
    .transform((value) => value.trim())
    .pipe(z.string().max(max))
    .optional();

export const reviewDecisionSchema = z
  .strictObject({
    action: reviewActionSchema,
    case_key: z.string().min(1),
    note: optionalTrimmed(2000),
    reviewer: optionalTrimmed(120),
    updated_at: utcTimestampSchema,
    verdict: verdictSchema,
  })
  .superRefine((value, ctx) => {
    if (value.note !== undefined && value.note.length === 0) {
      ctx.addIssue({
        code: "custom",
        message: "note must be omitted or non-empty",
        path: ["note"],
      });
    }
    if (value.reviewer !== undefined && value.reviewer.length === 0) {
      ctx.addIssue({
        code: "custom",
        message: "reviewer must be omitted or non-empty",
        path: ["reviewer"],
      });
    }
    if (value.action === "escalate" && !escalateVerdictSchema.safeParse(value.verdict).success) {
      ctx.addIssue({
        code: "custom",
        message: "escalate verdict must be likely_malicious or needs_review",
        path: ["verdict"],
      });
    }
  });

// A downgrade (an override below the automated final) needs a reviewer and a
// note of at least this many characters after trimming.
export const MIN_DOWNGRADE_NOTE_LENGTH = 10;

// Field shapes only. The server reads this first so it can check the verdict
// against the case, then runs reviewDecisionInputSchema for the remaining rules.
export const reviewDecisionDraftSchema = z.strictObject({
  action: reviewActionSchema,
  case_key: z.string().min(1),
  note: optionalTrimmed(2000),
  reviewer: optionalTrimmed(120),
  verdict: verdictSchema.optional(),
});

export const reviewDecisionInputSchema = z
  .strictObject({
    action: reviewActionSchema,
    case_key: z.string().min(1),
    note: optionalTrimmed(2000),
    reviewer: optionalTrimmed(120),
    verdict: verdictSchema.optional(),
  })
  .superRefine((value, ctx) => {
    if (value.note !== undefined && value.note.length === 0) {
      ctx.addIssue({
        code: "custom",
        message: "note must be omitted or non-empty",
        path: ["note"],
      });
    }
    if (value.reviewer !== undefined && value.reviewer.length === 0) {
      ctx.addIssue({
        code: "custom",
        message: "reviewer must be omitted or non-empty",
        path: ["reviewer"],
      });
    }
    if (value.action === "override" && value.verdict === undefined) {
      ctx.addIssue({
        code: "custom",
        message: "override requires a verdict",
        path: ["verdict"],
      });
    }
    if (value.action === "escalate") {
      if (value.verdict === undefined) {
        ctx.addIssue({
          code: "custom",
          message: "escalate requires a verdict",
          path: ["verdict"],
        });
      } else if (!escalateVerdictSchema.safeParse(value.verdict).success) {
        ctx.addIssue({
          code: "custom",
          message: "escalate verdict must be likely_malicious or needs_review",
          path: ["verdict"],
        });
      }
    }
  });

export const reviewDecisionFileSchema = z.strictObject({
  decisions: z.array(reviewDecisionSchema),
  version: z.literal(1),
});

const safeCount = z
  .number()
  .int()
  .nonnegative()
  .refine((value) => Number.isSafeInteger(value), "out of range");

export const reviewTriageSchema = z.strictObject({
  attempts: safeCount,
  auto_close: z.literal(false),
  case_key: z.string().min(1),
  cost_usd: z.string().regex(/^\d+\.\d{10}$/),
  decided_by: z.enum(["llm", "rules", "tamper"]),
  final: verdictSchema,
  injection_suspected: z.boolean(),
  input_tokens: safeCount,
  latency_ms: safeCount,
  llm: verdictSchema.nullable(),
  model: z.string().min(1).max(128),
  output_tokens: safeCount,
  reason: z.enum(["budget_exhausted", "error", "invalid_output", "refusal", "timeout"]).nullable(),
  reasoning_tokens: safeCount,
  rules: verdictSchema,
  schema_valid: z.boolean(),
});

export const reviewCaseSchema = z.strictObject({
  alerts: z.array(z.unknown()),
  attack: verdictSchema,
  auto_close: z.literal(false),
  case: caseViewSchema,
  case_key: z.string().min(1),
  cves: z.array(cveEnrichmentSchema),
  decided_by: reviewPolicySourceSchema,
  enrichment: verdictSchema,
  final: verdictSchema,
  flagged: z.boolean(),
  guard_floor: verdictSchema,
  injection: injectionFindingSchema,
  invariant_violations: z.array(invariantViolationSchema),
  llm: verdictSchema.nullable(),
  redaction: redactionResultSchema,
  rules: verdictSchema,
  tactics: z.array(tacticSchema),
  tamper: verdictSchema,
  techniques: z.array(mappedTechniqueSchema),
  triage: reviewTriageSchema.nullable(),
});

export const reviewSummarySchema = z.strictObject({
  by_final: z.strictObject({
    likely_benign: z.number().int().nonnegative(),
    likely_malicious: z.number().int().nonnegative(),
    needs_review: z.number().int().nonnegative(),
  }),
  flagged: z.number().int().nonnegative(),
  reviewed: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
  unreviewed: z.number().int().nonnegative(),
});

export const reviewBundleSchema = z.strictObject({
  cases: z.array(reviewCaseSchema),
  summary: reviewSummarySchema,
});

export type ReviewAction = z.infer<typeof reviewActionSchema>;
export type ReviewPolicySource = z.infer<typeof reviewPolicySourceSchema>;
export type ReviewDecision = z.infer<typeof reviewDecisionSchema>;
export type ReviewDecisionInput = z.infer<typeof reviewDecisionInputSchema>;
export type ReviewDecisionDraft = z.infer<typeof reviewDecisionDraftSchema>;
export type ReviewDecisionFile = z.infer<typeof reviewDecisionFileSchema>;
export type ReviewTriage = z.infer<typeof reviewTriageSchema>;
export type ReviewCase = z.infer<typeof reviewCaseSchema>;
export type ReviewSummary = z.infer<typeof reviewSummarySchema>;
export type ReviewBundle = z.infer<typeof reviewBundleSchema>;
