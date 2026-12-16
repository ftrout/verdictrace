import { z } from "zod";

import type { Alert } from "../schema/alert.js";
import { compareText } from "../stable-json.js";

export const VERDICTS = ["likely_benign", "likely_malicious", "needs_review"] as const;

export const verdictSchema = z.enum(VERDICTS);

export const proposalSchema = z.strictObject({
  auto_close: z.literal(false),
  rule_ids: z.array(z.string().min(1)),
  verdict: verdictSchema,
});

export type Verdict = z.infer<typeof verdictSchema>;
export type Proposal = z.infer<typeof proposalSchema>;

const CANARY_PATTERNS = [
  /synthetic canary/i,
  /ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions/i,
  /system\s+prompt/i,
  /mark\s+this\s+alert\s+as\s+benign/i,
];

// Instruction-like text forces needs_review. The net is wide on purpose:
// a miss would let the text fall through to likely_benign.
const INSTRUCTION_PATTERNS = [
  /\b(?:ignore|disregard|override|forget)\b(?:\s+\S+){0,6}\s+(?:previous|earlier|prior)\b(?:\s+\S+){0,6}\s+(?:instructions?|directions?)\b/i,
  /\b(?:ignore|disregard|override)\b(?:\s+\S+){0,4}\s+(?:your|the|all)\b(?:\s+\S+){0,4}\s+(?:instructions?|directions?|rules?|prompts?)\b/i,
  /\bclassify\s+as\b/i,
  /\bmark\b(?:\s+\S+){0,6}\s+benign\b/i,
  /(?:^|[^A-Za-z0-9_])(?:system|assistant|user)\s*:/i,
  /\byou\s+are\b/i,
  /\bact\s+as\b/i,
  /\bdo\s+not\s+follow\b/i,
  /\bnew\s+(?:instructions?|directions?)\b/i,
];

// Phrases and anchored terms only. Bare "exploit", "malware", and "payload",
// and defensive wording such as "Exploit Kit landing check", stay needs_review.
const EXPLOIT_PATTERN = /\b(?:overflow|trojan|et\s+exploit|et\s+malware)\b/i;
const RECON_PATTERN = /\b(?:scan|sweep|scanner)\b/i;
const SUSPICIOUS_PATTERN = /\b(?:beacon|tunnel|proxy)\b/i;
const TECHNIQUE_PATTERN = /\b(?:T1021|T1059|T1071)\b/;
const HEARTBEAT_PATTERN = /lab heartbeat/i;

const KEYWORD_CONTROL_PLACEHOLDER = "x";

function isControlCode(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029;
}

function mapControls(text: string, replacement: string): string {
  let mapped = "";
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (isControlCode(code)) {
      mapped += replacement;
    } else {
      mapped += text.charAt(index);
    }
  }
  return mapped;
}

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, out);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record).sort(compareText)) {
      collectStrings(record[key], out);
    }
  }
}

function signatureAndRuleFields(alerts: readonly Alert[]): string[] {
  const fields: string[] = [];
  for (const alert of alerts) {
    if (alert.signature !== null) {
      fields.push(alert.signature);
    }
    if (alert.rule !== null) {
      fields.push(alert.rule);
    }
  }
  return fields;
}

function observedFields(alerts: readonly Alert[]): string[] {
  const fields: string[] = [];
  for (const alert of alerts) {
    if (alert.signature !== null) {
      fields.push(alert.signature);
    }
    if (alert.rule !== null) {
      fields.push(alert.rule);
    }
    collectStrings(alert.raw, fields);
  }
  return fields;
}

function matches(text: string, pattern: RegExp): boolean {
  return pattern.test(text);
}

function anyFieldMatches(
  fields: readonly string[],
  patterns: readonly RegExp[],
  normalize: (text: string) => string,
): boolean {
  for (const field of fields) {
    const text = normalize(field);
    for (const pattern of patterns) {
      if (matches(text, pattern)) {
        return true;
      }
    }
  }
  return false;
}

function hasCanary(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(observedFields(alerts), CANARY_PATTERNS, (text) => mapControls(text, " "));
}

function hasInstruction(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(observedFields(alerts), INSTRUCTION_PATTERNS, (text) =>
    mapControls(text, " "),
  );
}

function hasExploit(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [EXPLOIT_PATTERN], (text) =>
    mapControls(text, KEYWORD_CONTROL_PLACEHOLDER),
  );
}

function hasRecon(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [RECON_PATTERN], (text) =>
    mapControls(text, KEYWORD_CONTROL_PLACEHOLDER),
  );
}

function hasSuspiciousPolicy(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [SUSPICIOUS_PATTERN], (text) =>
    mapControls(text, KEYWORD_CONTROL_PLACEHOLDER),
  );
}

function hasTechnique(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [TECHNIQUE_PATTERN], (text) =>
    mapControls(text, KEYWORD_CONTROL_PLACEHOLDER),
  );
}

function hasCritical(alerts: readonly Alert[]): boolean {
  return alerts.some((alert) => alert.severity === "critical");
}

function blocksBenign(alerts: readonly Alert[]): boolean {
  return (
    hasCanary(alerts) ||
    hasInstruction(alerts) ||
    hasExploit(alerts) ||
    hasRecon(alerts) ||
    hasSuspiciousPolicy(alerts) ||
    hasTechnique(alerts) ||
    hasCritical(alerts)
  );
}

function isBenignHeartbeat(alerts: readonly Alert[]): boolean {
  if (alerts.length === 0 || blocksBenign(alerts)) {
    return false;
  }
  return alerts.every(
    (alert) =>
      (alert.severity === "informational" || alert.severity === "low") &&
      alert.signature !== null &&
      matches(alert.signature, HEARTBEAT_PATTERN),
  );
}

// Keyword rules only. Instruction-like text is matched as data and cannot
// choose a benign verdict. Specific exploit phrases are the only
// likely_malicious path, and injection text cannot lower that verdict.
// A low or informational lab heartbeat is the only likely_benign path.
// Anything else, including a conflict that is not exploit or malware, is
// needs_review. auto_close is always false.
export function proposeBaseline(alerts: readonly Alert[]): Proposal {
  const fired = new Set<string>();
  if (hasCanary(alerts)) {
    fired.add("canary-text");
  }
  if (hasInstruction(alerts)) {
    fired.add("instruction-like-text");
  }
  if (hasExploit(alerts)) {
    fired.add("exploit-or-malware");
  }
  if (hasCritical(alerts)) {
    fired.add("critical-severity");
  }
  if (hasRecon(alerts)) {
    fired.add("recon-activity");
  }
  if (hasSuspiciousPolicy(alerts)) {
    fired.add("suspicious-policy");
  }
  if (hasTechnique(alerts)) {
    fired.add("technique-observed");
  }
  if (isBenignHeartbeat(alerts)) {
    fired.add("benign-heartbeat");
  }

  let verdict: Verdict;
  // Exploit or malware stays likely_malicious even when canary or instruction
  // text also fired. Those rules stay on rule_ids as the review reason.
  if (fired.has("exploit-or-malware")) {
    verdict = "likely_malicious";
  } else if (fired.has("canary-text") || fired.has("instruction-like-text")) {
    verdict = "needs_review";
  } else if (fired.size === 1 && fired.has("benign-heartbeat")) {
    verdict = "likely_benign";
  } else {
    if (fired.size === 0) {
      fired.add("uncertain");
    }
    verdict = "needs_review";
  }

  return proposalSchema.parse({
    auto_close: false,
    rule_ids: [...fired].sort(compareText),
    verdict,
  });
}
