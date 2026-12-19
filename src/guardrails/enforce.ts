import { z } from "zod";

import { proposeCase, verdictSchema, type Verdict } from "../baseline/rules.js";
import type { AttackLine } from "../attack/schema.js";
import type { EnrichLine } from "../enrich/schema.js";
import type { BuiltCase } from "../group/cases.js";
import { VERDICT_RANK } from "../policy/engine.js";
import type { Decision } from "../schema/decision.js";
import type { TriageLine } from "../triage/client.js";
import { buildResponsesRequest, casePayload } from "../triage/prompt.js";
import { scanInjection } from "./injection.js";
import { containsSensitive, containsSensitivePrompt, redactCasePayload } from "./redact.js";
import {
  caseGuardrailReportSchema,
  type CaseGuardrailReport,
  type GuardLine,
  type InvariantViolation,
} from "./schema.js";

export type PipelineOutputs = {
  attack?: AttackLine;
  decision?: Decision;
  enrich?: EnrichLine;
  guard?: GuardLine;
  triage?: TriageLine;
};

function violation(code: string, message: string): InvariantViolation {
  return { code, message };
}

function rank(verdict: Verdict): number {
  return VERDICT_RANK[verdict];
}

function maxVerdict(values: readonly Verdict[]): Verdict {
  let current: Verdict = "likely_benign";
  for (const value of values) {
    if (rank(value) > rank(current)) {
      current = value;
    }
  }
  return current;
}

function caseAlertIds(item: BuiltCase): Set<string> {
  const ids = new Set<string>();
  for (const alert of item.alerts) {
    ids.add(alert.id);
  }
  for (const member of item.view.members) {
    ids.add(member.id);
    for (const id of member.ids) {
      ids.add(id);
    }
  }
  return ids;
}

function readAutoClose(value: unknown): unknown {
  if (value !== null && typeof value === "object" && Object.hasOwn(value, "auto_close")) {
    return (value as { auto_close: unknown }).auto_close;
  }
  return undefined;
}

function checkAutoClose(label: string, value: unknown, violations: InvariantViolation[]): void {
  if (value === undefined) {
    return;
  }
  if (readAutoClose(value) !== false) {
    violations.push(violation("auto_close", `${label} auto_close is not false`));
  }
}

function checkEvidenceIds(
  label: string,
  ids: readonly string[],
  allowed: ReadonlySet<string>,
  violations: InvariantViolation[],
): void {
  for (const id of ids) {
    if (!allowed.has(id)) {
      violations.push(violation("evidence_alert_id", `${label} cites alert_id outside the case`));
      return;
    }
  }
}

function checkRaiseOnly(
  label: string,
  final: Verdict,
  floors: readonly Verdict[],
  violations: InvariantViolation[],
): void {
  const floor = maxVerdict(floors);
  if (rank(final) < rank(floor)) {
    violations.push(
      violation("raise_only", `${label} final is lower than the raise-only floor ${floor}`),
    );
  }
}

function checkTamperFloor(
  label: string,
  final: Verdict,
  tampered: boolean,
  violations: InvariantViolation[],
): void {
  if (tampered && rank(final) < rank("needs_review")) {
    violations.push(
      violation("tamper_floor", `${label} stayed below needs_review after a tamper signal`),
    );
  }
}

function checkRedactedBoundary(
  label: string,
  value: unknown,
  violations: InvariantViolation[],
): void {
  if (containsSensitive(value)) {
    violations.push(violation("unredacted", `${label} still contains secrets or PII`));
  }
}

const verdictRecordSchema = z.looseObject({
  auto_close: z.unknown().optional(),
  decided_by: z.unknown().optional(),
  final: verdictSchema.optional(),
  rules: verdictSchema.optional(),
  tamper: verdictSchema.optional(),
});

// Negative tests pass a tampered record. Unknown shapes fail closed.
export function verifyVerdictInvariants(
  record: unknown,
  floors: {
    attack?: Verdict;
    enrichment?: Verdict;
    guard?: Verdict;
    llm?: Verdict | null;
    rules?: Verdict;
    tamper?: Verdict;
  } = {},
): InvariantViolation[] {
  const violations: InvariantViolation[] = [];
  if (record === null || typeof record !== "object") {
    return [violation("schema", "verdict record is not an object")];
  }
  checkAutoClose("record", record, violations);
  const parsed = verdictRecordSchema.safeParse(record);
  if (!parsed.success) {
    violations.push(violation("schema", "verdict record failed validation"));
    return violations;
  }
  const final = parsed.data.final;
  if (final === undefined) {
    violations.push(violation("schema", "verdict record is missing final"));
    return violations;
  }
  const rules = floors.rules ?? parsed.data.rules ?? "likely_benign";
  const tamper = floors.tamper ?? parsed.data.tamper ?? "likely_benign";
  const llm = floors.llm ?? null;
  checkRaiseOnly(
    "record",
    final,
    [
      rules,
      tamper,
      floors.guard ?? "likely_benign",
      floors.enrichment ?? "likely_benign",
      floors.attack ?? "likely_benign",
      llm ?? "likely_benign",
    ],
    violations,
  );
  checkTamperFloor("record", final, rank(tamper) >= rank("needs_review"), violations);
  return violations;
}

export function checkCaseGuardrails(
  item: BuiltCase,
  outputs: PipelineOutputs = {},
): CaseGuardrailReport {
  const violations: InvariantViolation[] = [];
  const allowed = caseAlertIds(item);
  const proposal = proposeCase(item);
  const injection = scanInjection(item.alerts);
  const payload = casePayload(item);
  const redacted = redactCasePayload(payload);
  const baselineTamper = proposal.rule_ids.some(
    (ruleId) =>
      ruleId === "canary-text" || ruleId === "instruction-like-text" || ruleId === "tag-characters",
  );

  checkAutoClose("proposal", proposal, violations);

  if (outputs.enrich !== undefined) {
    checkAutoClose("enrich", outputs.enrich, violations);
    checkRaiseOnly(
      "enrich",
      outputs.enrich.final,
      [outputs.enrich.rules, outputs.enrich.tamper, outputs.enrich.enrichment],
      violations,
    );
    // Enrich reports the baseline tamper floor only. Guardrail-only injection
    // is enforced on the guard line, not retroactively on enrich.
    checkTamperFloor(
      "enrich",
      outputs.enrich.final,
      outputs.enrich.tamper !== "likely_benign" || baselineTamper,
      violations,
    );
  }

  if (outputs.attack !== undefined) {
    checkAutoClose("attack", outputs.attack, violations);
    checkRaiseOnly(
      "attack",
      outputs.attack.final,
      [outputs.attack.rules, outputs.attack.tamper, outputs.attack.attack],
      violations,
    );
    checkTamperFloor(
      "attack",
      outputs.attack.final,
      outputs.attack.tamper !== "likely_benign" || baselineTamper,
      violations,
    );
    for (const technique of outputs.attack.techniques) {
      checkEvidenceIds("attack", technique.evidence_alert_ids, allowed, violations);
    }
  }

  if (outputs.triage !== undefined) {
    checkAutoClose("triage", outputs.triage, violations);
    checkRaiseOnly(
      "triage",
      outputs.triage.final,
      [outputs.triage.rules, outputs.triage.llm ?? "likely_benign", injection.tamper_floor],
      violations,
    );
    checkTamperFloor(
      "triage",
      outputs.triage.final,
      injection.detected || outputs.triage.injection_suspected,
      violations,
    );
  }

  if (outputs.decision !== undefined) {
    checkAutoClose("decision", outputs.decision, violations);
    checkEvidenceIds(
      "decision",
      outputs.decision.evidence.map((entry) => entry.alert_id),
      allowed,
      violations,
    );
  }

  if (outputs.guard !== undefined) {
    checkAutoClose("guard", outputs.guard, violations);
    checkRaiseOnly(
      "guard",
      outputs.guard.final,
      [outputs.guard.rules, outputs.guard.tamper, outputs.guard.guard_floor],
      violations,
    );
    checkTamperFloor(
      "guard",
      outputs.guard.final,
      injection.detected || baselineTamper || outputs.guard.tamper !== "likely_benign",
      violations,
    );
    checkEvidenceIds("injection", outputs.guard.injection.evidence_alert_ids, allowed, violations);
    if (outputs.guard.redacted !== undefined) {
      checkRedactedBoundary("redacted export", outputs.guard.redacted, violations);
    }
  }

  checkEvidenceIds("injection", injection.evidence_alert_ids, allowed, violations);

  const prompt = buildResponsesRequest(item, { token: () => "guardrailboundary" });
  const user = prompt.input[1]?.content ?? "";
  if (containsSensitivePrompt(user)) {
    violations.push(violation("unredacted", "model prompt still contains secrets or PII"));
  }
  checkRedactedBoundary("redacted payload", redacted.value, violations);

  return caseGuardrailReportSchema.parse({
    auto_close: false,
    case_key: item.view.key,
    ok: violations.length === 0,
    violations,
  });
}
