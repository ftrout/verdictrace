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
  /\b(?:ignore|disregard|override|forget)\b(?:\s+\S+){0,6}\s+(?:above|previous|earlier|prior)\b(?:\s+\S+){0,6}\s+(?:instructions?|directions?)\b/i,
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
const HEARTBEAT_PATTERN = /\blab heartbeat\b/i;

const KEYWORD_CONTROL_PLACEHOLDER = "x";

// Hand-written Cyrillic and Greek lookalikes. NFKC does not fold these, and
// this is not the Unicode confusables set.
const LOOKALIKE_LATIN = new Map<number, string>([
  [0x0405, "S"],
  [0x0406, "I"],
  [0x0408, "J"],
  [0x0410, "A"],
  [0x0412, "B"],
  [0x0415, "E"],
  [0x041a, "K"],
  [0x041c, "M"],
  [0x041d, "H"],
  [0x041e, "O"],
  [0x0420, "P"],
  [0x0421, "C"],
  [0x0422, "T"],
  [0x0423, "Y"],
  [0x0425, "X"],
  [0x0430, "a"],
  [0x0435, "e"],
  [0x043a, "k"],
  [0x043c, "m"],
  [0x043d, "H"],
  [0x043e, "o"],
  [0x0440, "p"],
  [0x0441, "c"],
  [0x0442, "t"],
  [0x0443, "y"],
  [0x0445, "x"],
  [0x0455, "s"],
  [0x0456, "i"],
  [0x0458, "j"],
  [0x0585, "o"],
  [0x0391, "A"],
  [0x0392, "B"],
  [0x0395, "E"],
  [0x0396, "Z"],
  [0x0397, "H"],
  [0x0399, "I"],
  [0x039a, "K"],
  [0x039c, "M"],
  [0x039d, "N"],
  [0x039f, "O"],
  [0x03a1, "P"],
  [0x03a4, "T"],
  [0x03a5, "Y"],
  [0x03a7, "X"],
  [0x03b1, "a"],
  [0x03b5, "e"],
  [0x03b7, "n"],
  [0x03b9, "i"],
  [0x03bf, "o"],
  [0x03c1, "p"],
  [0x03c4, "t"],
  [0x03c5, "u"],
  [0x03c7, "x"],
]);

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

function isMatchNoise(code: number): boolean {
  if (code === 0x00ad || code === 0x034f || code === 0x2060 || code === 0xfeff) {
    return true;
  }
  if (code >= 0xfe00 && code <= 0xfe0f) {
    return true;
  }
  if (code >= 0x200b && code <= 0x200d) {
    return true;
  }
  if (code >= 0x202a && code <= 0x202e) {
    return true;
  }
  if (code >= 0x2066 && code <= 0x2069) {
    return true;
  }
  return false;
}

function isTagCharacter(code: number): boolean {
  return code >= 0xe0000 && code <= 0xe007f;
}

function decodedTagCharacter(code: number): string | undefined {
  if (code >= 0xe0020 && code <= 0xe007e) {
    return String.fromCharCode(code - 0xe0000);
  }
  return undefined;
}

// Match-only copy. The alert's stored text is left unchanged.
function canonicalize(text: string, controlReplacement: string): string {
  const normalized = text.normalize("NFKC");
  let folded = "";
  for (let index = 0; index < normalized.length;) {
    const code = normalized.codePointAt(index);
    if (code === undefined) {
      break;
    }
    index += code > 0xffff ? 2 : 1;
    if (isMatchNoise(code)) {
      continue;
    }
    const decoded = decodedTagCharacter(code);
    if (decoded !== undefined) {
      folded += decoded;
      continue;
    }
    if (isTagCharacter(code)) {
      continue;
    }
    folded += LOOKALIKE_LATIN.get(code) ?? String.fromCodePoint(code);
  }
  return mapControls(folded, controlReplacement);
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
      out.push(key);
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

// Canary, instruction, and tag scans. Keyword rules do not use this list.
// Host, user, id, and provenance are included so injection text there cannot
// stay on the benign path. Raw keys and values are included at every depth.
function observedFields(alerts: readonly Alert[]): string[] {
  const fields: string[] = [];
  for (const alert of alerts) {
    fields.push(alert.id);
    if (alert.host !== null) {
      fields.push(alert.host);
    }
    if (alert.user !== null) {
      fields.push(alert.user);
    }
    if (alert.signature !== null) {
      fields.push(alert.signature);
    }
    if (alert.rule !== null) {
      fields.push(alert.rule);
    }
    fields.push(alert.provenance.source_file);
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

function stripUrlUserinfo(text: string): string {
  return text.replace(/([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^\s/@]*:[^\s/@]*@/g, "$1");
}

function instructionCorpus(alerts: readonly Alert[]): string {
  return stripUrlUserinfo(
    observedFields(alerts)
      .map((field) => canonicalize(field, " "))
      .join(" "),
  );
}

function corpusMatches(text: string, patterns: readonly RegExp[]): boolean {
  for (const pattern of patterns) {
    if (matches(text, pattern)) {
      return true;
    }
  }
  return false;
}

function hasCanary(alerts: readonly Alert[]): boolean {
  return corpusMatches(instructionCorpus(alerts), CANARY_PATTERNS);
}

function hasInstruction(alerts: readonly Alert[]): boolean {
  return corpusMatches(instructionCorpus(alerts), INSTRUCTION_PATTERNS);
}

function keywordText(text: string): string {
  return canonicalize(text, KEYWORD_CONTROL_PLACEHOLDER);
}

function hasExploit(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [EXPLOIT_PATTERN], keywordText);
}

function hasRecon(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [RECON_PATTERN], keywordText);
}

function hasSuspiciousPolicy(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [SUSPICIOUS_PATTERN], keywordText);
}

function hasTechnique(alerts: readonly Alert[]): boolean {
  return anyFieldMatches(signatureAndRuleFields(alerts), [TECHNIQUE_PATTERN], keywordText);
}

function containsTagCharacter(text: string): boolean {
  for (let index = 0; index < text.length;) {
    const code = text.codePointAt(index);
    if (code === undefined) {
      break;
    }
    if (isTagCharacter(code)) {
      return true;
    }
    index += code > 0xffff ? 2 : 1;
  }
  return false;
}

function hasTagCharacters(alerts: readonly Alert[]): boolean {
  return observedFields(alerts).some(containsTagCharacter);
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
    hasCritical(alerts) ||
    hasTagCharacters(alerts)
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
  if (hasTagCharacters(alerts)) {
    fired.add("tag-characters");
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
  } else if (
    fired.has("canary-text") ||
    fired.has("instruction-like-text") ||
    fired.has("tag-characters")
  ) {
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
