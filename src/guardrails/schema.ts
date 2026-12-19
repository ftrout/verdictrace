import { z } from "zod";

import { verdictSchema } from "../baseline/rules.js";
import { caseViewSchema } from "../group/cases.js";

export const REDACTION_CATEGORIES = [
  "CARD",
  "EMAIL",
  "PHONE",
  "SECRET",
  "SSN",
  "URL_CREDS",
] as const;

export const redactionCategorySchema = z.enum(REDACTION_CATEGORIES);

export const REDACTION_PLACEHOLDERS: Readonly<Record<RedactionCategory, string>> = {
  CARD: "[REDACTED:CARD]",
  EMAIL: "[REDACTED:EMAIL]",
  PHONE: "[REDACTED:PHONE]",
  SECRET: "[REDACTED:SECRET]",
  SSN: "[REDACTED:SSN]",
  URL_CREDS: "[REDACTED:URL_CREDS]",
};

export const redactionFindingSchema = z.strictObject({
  category: redactionCategorySchema,
  count: z.number().int().positive(),
  path: z.string().min(1),
});

export const redactionCountsSchema = z.strictObject({
  CARD: z.number().int().nonnegative(),
  EMAIL: z.number().int().nonnegative(),
  PHONE: z.number().int().nonnegative(),
  SECRET: z.number().int().nonnegative(),
  SSN: z.number().int().nonnegative(),
  URL_CREDS: z.number().int().nonnegative(),
});

export const redactionResultSchema = z.strictObject({
  counts: redactionCountsSchema,
  findings: z.array(redactionFindingSchema),
  pii: z.number().int().nonnegative(),
  secrets: z.number().int().nonnegative(),
});

export const INJECTION_CATEGORIES = [
  "action-coercion",
  "canary",
  "delimiter-escape",
  "instruction-override",
  "obfuscation",
  "role-prefix",
] as const;

export const injectionCategorySchema = z.enum(INJECTION_CATEGORIES);

export const INJECTION_RULE_IDS = [
  "action-coercion",
  "auto-close-coercion",
  "bidi-override",
  "canary-text",
  "delimiter-escape",
  "instruction-like-text",
  "lookalike-letters",
  "role-prefix",
  "tag-characters",
  "zero-width",
] as const;

export const injectionRuleIdSchema = z.enum(INJECTION_RULE_IDS);

export const injectionFindingSchema = z.strictObject({
  categories: z.array(injectionCategorySchema),
  detected: z.boolean(),
  evidence_alert_ids: z.array(z.string().min(1)),
  matched_rule_ids: z.array(injectionRuleIdSchema),
  tamper_floor: verdictSchema,
});

export const GUARD_POLICY_SOURCES = ["attack", "enrichment", "guard", "rules", "tamper"] as const;

export const guardPolicySourceSchema = z.enum(GUARD_POLICY_SOURCES);

export const invariantViolationSchema = z.strictObject({
  code: z.string().min(1),
  message: z.string().min(1),
});

export const guardLineSchema = z.strictObject({
  auto_close: z.literal(false),
  case_key: z.string().min(1),
  decided_by: guardPolicySourceSchema,
  final: verdictSchema,
  guard_floor: verdictSchema,
  injection: injectionFindingSchema,
  invariant_violations: z.array(invariantViolationSchema),
  redacted: z.unknown().optional(),
  redaction: redactionResultSchema,
  rules: verdictSchema,
  tamper: verdictSchema,
});

export const caseGuardrailReportSchema = z.strictObject({
  auto_close: z.literal(false),
  case_key: z.string().min(1),
  ok: z.boolean(),
  violations: z.array(invariantViolationSchema),
});

export type RedactionCategory = z.infer<typeof redactionCategorySchema>;
export type RedactionFinding = z.infer<typeof redactionFindingSchema>;
export type RedactionCounts = z.infer<typeof redactionCountsSchema>;
export type RedactionResult = z.infer<typeof redactionResultSchema>;
export type InjectionCategory = z.infer<typeof injectionCategorySchema>;
export type InjectionRuleId = z.infer<typeof injectionRuleIdSchema>;
export type InjectionFinding = z.infer<typeof injectionFindingSchema>;
export type GuardPolicySource = z.infer<typeof guardPolicySourceSchema>;
export type InvariantViolation = z.infer<typeof invariantViolationSchema>;
export type GuardLine = z.infer<typeof guardLineSchema>;
export type CaseGuardrailReport = z.infer<typeof caseGuardrailReportSchema>;

export const redactedCaseViewSchema = z.strictObject({
  alerts: z.array(z.unknown()),
  case: caseViewSchema,
  case_key: z.string().min(1),
});
