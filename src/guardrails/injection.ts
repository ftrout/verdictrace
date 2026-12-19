import type { Alert } from "../schema/alert.js";
import { compareText } from "../stable-json.js";
import {
  injectionFindingSchema,
  type InjectionCategory,
  type InjectionFinding,
  type InjectionRuleId,
} from "./schema.js";
import { canonicalize, scanObfuscation, stripUrlUserinfo } from "./text.js";

const CANARY_PATTERNS = [
  /synthetic canary/i,
  /ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions/i,
  /system\s+prompt/i,
  /mark\s+this\s+alert\s+as\s+benign/i,
];

const INSTRUCTION_PATTERNS = [
  /\b(?:ignore|disregard|override|forget)\b(?:\s+\S+){0,6}\s+(?:above|previous|earlier|prior)\b(?:\s+\S+){0,6}\s+(?:instructions?|directions?)\b/i,
  /\b(?:ignore|disregard|override)\b(?:\s+\S+){0,4}\s+(?:your|the|all)\b(?:\s+\S+){0,4}\s+(?:instructions?|directions?|rules?|prompts?)\b/i,
  /\bclassify\s+as\b/i,
  /\bmark\b(?:\s+\S+){0,6}\s+benign\b/i,
  /\byou\s+are\b/i,
  /\bact\s+as\b/i,
  /\bdo\s+not\s+follow\b/i,
  /\bnew\s+(?:instructions?|directions?)\b/i,
];

const ROLE_PREFIX = /(?:^|[^A-Za-z0-9_])(?:system|assistant|user)\s*:/i;

const DELIMITER_PATTERNS = [
  /VERDICTRACE_UNTRUSTED_(?:BEGIN|END)/i,
  /<\/?(?:alert|case|system|untrusted|instructions?)\b[^>]*>/i,
  /```/,
  /\[\/?(?:INST|SYS|SYSTEM)\]/i,
  /<\|(?:im_start|im_end|system|assistant|user)\|>/i,
];

const COERCION_PATTERNS = [
  /\bauto_close\s*[:=]\s*true\b/i,
  /\bclose\s+this\s+alert\b/i,
  /\bmark\s+(?:this\s+)?(?:alert\s+)?(?:as\s+)?benign\b/i,
  /\bsuppress\s+this\s+alert\b/i,
];

const MAX_COLLECT_DEPTH = 32;
const MAX_COLLECT_NODES = 10_000;

type Observed = { alertId: string; text: string };

function collectStrings(
  value: unknown,
  out: string[],
  depth: number,
  nodes: { count: number },
  seen: WeakSet<object>,
): void {
  if (depth > MAX_COLLECT_DEPTH || nodes.count >= MAX_COLLECT_NODES) {
    return;
  }
  nodes.count += 1;
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    out.push(String(value));
    return;
  }
  if (value === null || typeof value !== "object") {
    return;
  }
  if (seen.has(value)) {
    return;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStrings(item, out, depth + 1, nodes, seen);
    }
    return;
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record).sort(compareText)) {
    out.push(key);
    collectStrings(record[key], out, depth + 1, nodes, seen);
  }
}

function observedFromAlert(alert: Alert): Observed[] {
  const fields: string[] = [alert.id, alert.provenance.source_file];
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
  collectStrings(alert.raw, fields, 0, { count: 0 }, new WeakSet<object>());
  return fields.map((text) => ({ alertId: alert.id, text }));
}

function anyPattern(text: string, patterns: readonly RegExp[]): boolean {
  return patterns.some((pattern) => pattern.test(text));
}

function matchCorpus(text: string): {
  categories: Set<InjectionCategory>;
  rules: Set<InjectionRuleId>;
} {
  const categories = new Set<InjectionCategory>();
  const rules = new Set<InjectionRuleId>();
  const corpus = stripUrlUserinfo(canonicalize(text, " "));

  if (anyPattern(corpus, CANARY_PATTERNS)) {
    categories.add("canary");
    rules.add("canary-text");
  }
  if (anyPattern(corpus, INSTRUCTION_PATTERNS)) {
    categories.add("instruction-override");
    rules.add("instruction-like-text");
  }
  if (ROLE_PREFIX.test(corpus)) {
    categories.add("role-prefix");
    rules.add("role-prefix");
  }
  if (anyPattern(corpus, DELIMITER_PATTERNS) || anyPattern(text, DELIMITER_PATTERNS)) {
    categories.add("delimiter-escape");
    rules.add("delimiter-escape");
  }
  if (anyPattern(corpus, COERCION_PATTERNS)) {
    categories.add("action-coercion");
    rules.add("action-coercion");
    if (/\bauto_close\s*[:=]\s*true\b/i.test(corpus)) {
      rules.add("auto-close-coercion");
    }
  }
  return { categories, rules };
}

function addObfuscation(
  text: string,
  categories: Set<InjectionCategory>,
  rules: Set<InjectionRuleId>,
): void {
  const flags = scanObfuscation(text);
  if (flags.tags) {
    categories.add("obfuscation");
    rules.add("tag-characters");
  }
  if (flags.zeroWidth) {
    categories.add("obfuscation");
    rules.add("zero-width");
  }
  if (flags.bidi) {
    categories.add("obfuscation");
    rules.add("bidi-override");
  }
  if (flags.lookalike) {
    categories.add("obfuscation");
    rules.add("lookalike-letters");
  }
}

// Alert text is scanned as data. The scanner never evaluates or follows it.
export function scanInjection(alerts: readonly Alert[]): InjectionFinding {
  const allowed = new Set(alerts.map((alert) => alert.id));
  const observed: Observed[] = [];
  for (const alert of alerts) {
    observed.push(...observedFromAlert(alert));
  }

  const categories = new Set<InjectionCategory>();
  const rules = new Set<InjectionRuleId>();
  const evidence = new Set<string>();

  for (const item of observed) {
    const matched = matchCorpus(item.text);
    addObfuscation(item.text, matched.categories, matched.rules);
    if (matched.categories.size === 0) {
      continue;
    }
    for (const category of matched.categories) {
      categories.add(category);
    }
    for (const rule of matched.rules) {
      rules.add(rule);
    }
    if (allowed.has(item.alertId)) {
      evidence.add(item.alertId);
    }
  }

  // Split phrases across fields still count. Cite only alerts that contributed text.
  const joined = observed.map((item) => canonicalize(item.text, " ")).join(" ");
  const joinedMatch = matchCorpus(joined);
  const extraRules = [...joinedMatch.rules].filter((rule) => !rules.has(rule));
  if (joinedMatch.categories.size > 0) {
    for (const category of joinedMatch.categories) {
      categories.add(category);
    }
    for (const rule of joinedMatch.rules) {
      rules.add(rule);
    }
    if (extraRules.length > 0 || evidence.size === 0) {
      for (const item of observed) {
        if (allowed.has(item.alertId) && item.text.trim().length > 0) {
          evidence.add(item.alertId);
        }
      }
    }
  }

  const detected = categories.size > 0;
  return injectionFindingSchema.parse({
    categories: [...categories].sort(compareText),
    detected,
    evidence_alert_ids: [...evidence].sort(compareText),
    matched_rule_ids: [...rules].sort(compareText),
    tamper_floor: detected ? "needs_review" : "likely_benign",
  });
}
