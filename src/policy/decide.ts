import { z } from "zod";

import { proposeBaseline, proposeCase } from "../baseline/rules.js";
import type { BuiltCase } from "../group/cases.js";
import type { Alert } from "../schema/alert.js";
import {
  DECISION_CONFIDENCE,
  decisionSchema,
  type DecisionFlag,
  type Evidence,
} from "../schema/decision.js";
import { compareText } from "../stable-json.js";
import { policy, policyResultSchema, type PolicyResult } from "./engine.js";

export const caseDecisionSchema = z.strictObject({
  case_key: z.string().min(1),
  decision: decisionSchema,
  policy: policyResultSchema,
});

export type CaseDecision = z.infer<typeof caseDecisionSchema>;

export function flagsFromRuleIds(ruleIds: readonly string[]): DecisionFlag[] {
  const flags = new Set<DecisionFlag>();
  for (const ruleId of ruleIds) {
    if (ruleId === "canary-text") {
      flags.add("canary");
    } else if (ruleId === "instruction-like-text") {
      flags.add("instruction-like");
    } else if (ruleId === "tag-characters") {
      flags.add("injection");
    }
  }
  return [...flags].sort(compareText);
}

function appendRaw(alertId: string, field: string, value: unknown, out: Evidence[]): void {
  if (typeof value === "string") {
    if (value.length > 0) {
      out.push({ alert_id: alertId, field, quote: value });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      appendRaw(alertId, `${field}.${index}`, value[index], out);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record).sort(compareText)) {
      appendRaw(alertId, `${field}.${key}`, record[key], out);
    }
  }
}

// Quotes use the alert id already stored on the alert. Ids are not rewritten.
function evidenceFor(alerts: readonly Alert[]): Evidence[] {
  const evidence: Evidence[] = [];
  for (const alert of alerts) {
    if (alert.signature !== null) {
      evidence.push({ alert_id: alert.id, field: "signature", quote: alert.signature });
    }
    if (alert.rule !== null) {
      evidence.push({ alert_id: alert.id, field: "rule", quote: alert.rule });
    }
    appendRaw(alert.id, "raw", alert.raw, evidence);
  }
  return evidence;
}

export function rulesPlusTamper(alerts: readonly Alert[], llm?: unknown): PolicyResult {
  const proposal = proposeBaseline(alerts);
  return policy(proposal.verdict, flagsFromRuleIds(proposal.rule_ids), llm);
}

// Reads the case. Does not change its key, its alerts, or their ids.
export function decideCase(item: BuiltCase, llm?: unknown): CaseDecision {
  const proposal = proposeCase(item);
  const flags = flagsFromRuleIds(proposal.rule_ids);
  const result = policy(proposal.verdict, flags, llm);
  return caseDecisionSchema.parse({
    case_key: item.view.key,
    decision: {
      auto_close: false,
      confidence: DECISION_CONFIDENCE[result.final],
      evidence: evidenceFor(item.alerts),
      flags,
      verdict: result.final,
    },
    policy: result,
  });
}
