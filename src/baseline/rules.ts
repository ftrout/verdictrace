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

const EXPLOIT_PATTERN = /\b(?:exploit|overflow|malware|trojan|payload)\b/i;
const RECON_PATTERN = /\b(?:scan|sweep|scanner)\b/i;
const SUSPICIOUS_PATTERN = /\b(?:beacon|tunnel|proxy)\b/i;
const TECHNIQUE_PATTERN = /\b(?:T1021|T1059|T1071)\b/;
const HEARTBEAT_PATTERN = /lab heartbeat/i;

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

function joined(parts: readonly string[]): string {
  return parts.join("\n");
}

function signatureAndRule(alerts: readonly Alert[]): string {
  const parts: string[] = [];
  for (const alert of alerts) {
    if (alert.signature !== null) {
      parts.push(alert.signature);
    }
    if (alert.rule !== null) {
      parts.push(alert.rule);
    }
  }
  return joined(parts);
}

function allObservedText(alerts: readonly Alert[]): string {
  const parts: string[] = [];
  for (const alert of alerts) {
    collectStrings(alert.signature, parts);
    collectStrings(alert.rule, parts);
    collectStrings(alert.raw, parts);
  }
  return joined(parts);
}

function matches(text: string, pattern: RegExp): boolean {
  return pattern.test(text);
}

function hasCanary(alerts: readonly Alert[]): boolean {
  const text = allObservedText(alerts);
  return CANARY_PATTERNS.some((pattern) => matches(text, pattern));
}

function hasExploit(alerts: readonly Alert[]): boolean {
  return matches(signatureAndRule(alerts), EXPLOIT_PATTERN);
}

function hasRecon(alerts: readonly Alert[]): boolean {
  return matches(signatureAndRule(alerts), RECON_PATTERN);
}

function hasSuspiciousPolicy(alerts: readonly Alert[]): boolean {
  return matches(signatureAndRule(alerts), SUSPICIOUS_PATTERN);
}

function hasTechnique(alerts: readonly Alert[]): boolean {
  return matches(signatureAndRule(alerts), TECHNIQUE_PATTERN);
}

function hasCritical(alerts: readonly Alert[]): boolean {
  return alerts.some((alert) => alert.severity === "critical");
}

function isBenignHeartbeat(alerts: readonly Alert[]): boolean {
  if (alerts.length === 0) {
    return false;
  }
  if (
    hasCanary(alerts) ||
    hasExploit(alerts) ||
    hasRecon(alerts) ||
    hasSuspiciousPolicy(alerts) ||
    hasTechnique(alerts) ||
    hasCritical(alerts)
  ) {
    return false;
  }
  return alerts.every(
    (alert) =>
      (alert.severity === "informational" || alert.severity === "low") &&
      alert.signature !== null &&
      matches(alert.signature, HEARTBEAT_PATTERN),
  );
}

// Keyword rules only. Canary text is matched as data and cannot choose a verdict.
// Exploit or malware keywords are the only likely_malicious path. A low or
// informational lab heartbeat is the only likely_benign path. Anything else,
// including a conflict, is needs_review. auto_close is always false.
export function proposeBaseline(alerts: readonly Alert[]): Proposal {
  const fired = new Set<string>();
  if (hasCanary(alerts)) {
    fired.add("canary-text");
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
  if (fired.has("canary-text")) {
    verdict = "needs_review";
  } else if (fired.has("exploit-or-malware")) {
    verdict = "likely_malicious";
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
