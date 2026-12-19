import { compareText } from "../stable-json.js";
import {
  REDACTION_CATEGORIES,
  REDACTION_PLACEHOLDERS,
  redactionResultSchema,
  type RedactionCategory,
  type RedactionCounts,
  type RedactionFinding,
  type RedactionResult,
} from "./schema.js";
import { URL_USERINFO } from "./text.js";

export const MAX_REDACT_DEPTH = 32;
export const MAX_REDACT_NODES = 10_000;

const CIRCULAR = "[Circular]";
const TRUNCATED = "[Truncated]";

const PEM_BLOCK =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const AUTH_HEADER = /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const XAI_KEY = /\bxai-[A-Za-z0-9_-]{8,}\b/gi;
const SK_KEY = /\bsk-[A-Za-z0-9_-]{8,}\b/g;
const GITHUB_PAT = /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g;
const GITHUB_CLASSIC = /\bghp_[A-Za-z0-9]{20,}\b/g;
const AWS_KEY = /\bAKIA[0-9A-Z]{16}\b/g;
const KEY_VALUE =
  /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\s*[:=]\s*([^\s,;]+)/gi;
const EMAIL = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
const SSN = /\b\d{3}-\d{2}-\d{4}\b/g;
const CARD_CANDIDATE = /\b(?:\d[ -]*?){13,19}\b/g;
// Require phone formatting so bare 10-digit epochs and counters stay intact.
const PHONE =
  /(?<![A-Za-z0-9])(?:\+1[-.\s]+)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?![A-Za-z0-9])/g;

type Hit = { category: RedactionCategory; end: number; start: number };

function emptyCounts(): RedactionCounts {
  return { CARD: 0, EMAIL: 0, PHONE: 0, SECRET: 0, SSN: 0, URL_CREDS: 0 };
}

function luhnValid(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19 || /^0+$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let alternate = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    const code = digits.charCodeAt(index) - 48;
    if (code < 0 || code > 9) {
      return false;
    }
    let value = code;
    if (alternate) {
      value *= 2;
      if (value > 9) {
        value -= 9;
      }
    }
    sum += value;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

function collectMatches(
  text: string,
  pattern: RegExp,
  category: RedactionCategory,
  hits: Hit[],
): void {
  pattern.lastIndex = 0;
  for (const match of text.matchAll(pattern)) {
    if (match[0].length === 0) {
      continue;
    }
    hits.push({
      category,
      end: match.index + match[0].length,
      start: match.index,
    });
  }
}

function collectCards(text: string, hits: Hit[]): void {
  CARD_CANDIDATE.lastIndex = 0;
  for (const match of text.matchAll(CARD_CANDIDATE)) {
    const digits = match[0].replace(/[ -]/g, "");
    if (!luhnValid(digits)) {
      continue;
    }
    hits.push({
      category: "CARD",
      end: match.index + match[0].length,
      start: match.index,
    });
  }
}

function overlaps(left: Hit, right: Hit): boolean {
  return left.start < right.end && right.start < left.end;
}

function selectHits(hits: Hit[]): Hit[] {
  const ordered = [...hits].sort((left, right) => {
    if (left.start !== right.start) {
      return left.start - right.start;
    }
    return right.end - left.end;
  });
  const chosen: Hit[] = [];
  for (const hit of ordered) {
    if (chosen.some((item) => overlaps(item, hit))) {
      continue;
    }
    chosen.push(hit);
  }
  return chosen.sort((left, right) => left.start - right.start);
}

function findHits(text: string): Hit[] {
  const hits: Hit[] = [];
  collectMatches(text, PEM_BLOCK, "SECRET", hits);
  collectMatches(text, URL_USERINFO, "URL_CREDS", hits);
  collectMatches(text, AUTH_HEADER, "SECRET", hits);
  collectMatches(text, JWT, "SECRET", hits);
  collectMatches(text, XAI_KEY, "SECRET", hits);
  collectMatches(text, SK_KEY, "SECRET", hits);
  collectMatches(text, GITHUB_PAT, "SECRET", hits);
  collectMatches(text, GITHUB_CLASSIC, "SECRET", hits);
  collectMatches(text, AWS_KEY, "SECRET", hits);
  collectMatches(text, KEY_VALUE, "SECRET", hits);
  collectMatches(text, EMAIL, "EMAIL", hits);
  collectMatches(text, SSN, "SSN", hits);
  collectCards(text, hits);
  collectMatches(text, PHONE, "PHONE", hits);
  return selectHits(hits);
}

function placeholderSpans(text: string): Array<{ end: number; start: number }> {
  const spans: Array<{ end: number; start: number }> = [];
  for (const placeholder of Object.values(REDACTION_PLACEHOLDERS)) {
    let from = 0;
    while (from < text.length) {
      const start = text.indexOf(placeholder, from);
      if (start < 0) {
        break;
      }
      spans.push({ end: start + placeholder.length, start });
      from = start + placeholder.length;
    }
  }
  return spans;
}

function overlapsPlaceholder(hit: Hit, spans: readonly { end: number; start: number }[]): boolean {
  return spans.some((span) => hit.start < span.end && span.start < hit.end);
}

export function redactString(text: string): { counts: RedactionCounts; value: string } {
  const spans = placeholderSpans(text);
  const hits = findHits(text).filter((hit) => !overlapsPlaceholder(hit, spans));
  const counts = emptyCounts();
  if (hits.length === 0) {
    return { counts, value: text };
  }
  let cursor = 0;
  let out = "";
  for (const hit of hits) {
    out += text.slice(cursor, hit.start);
    out +=
      hit.category === "URL_CREDS"
        ? `${REDACTION_PLACEHOLDERS.URL_CREDS}@`
        : REDACTION_PLACEHOLDERS[hit.category];
    counts[hit.category] += 1;
    cursor = hit.end;
  }
  out += text.slice(cursor);
  return { counts, value: out };
}

export function scanSensitive(text: string): RedactionCounts {
  return redactString(text).counts;
}

export function sensitiveTotal(counts: RedactionCounts): { pii: number; secrets: number } {
  return {
    pii: counts.CARD + counts.EMAIL + counts.PHONE + counts.SSN,
    secrets: counts.SECRET + counts.URL_CREDS,
  };
}

type WalkState = {
  findings: RedactionFinding[];
  nodes: number;
  seen: WeakSet<object>;
};

function addFinding(
  state: WalkState,
  path: string,
  category: RedactionCategory,
  count: number,
): void {
  if (count <= 0) {
    return;
  }
  state.findings.push({ category, count, path });
}

function mergeCounts(target: RedactionCounts, extra: RedactionCounts): void {
  for (const category of REDACTION_CATEGORIES) {
    target[category] += extra[category];
  }
}

function redactNode(value: unknown, path: string, depth: number, state: WalkState): unknown {
  if (state.nodes >= MAX_REDACT_NODES || depth > MAX_REDACT_DEPTH) {
    return TRUNCATED;
  }
  state.nodes += 1;

  if (typeof value === "string") {
    const redacted = redactString(value);
    for (const category of REDACTION_CATEGORIES) {
      addFinding(state, path, category, redacted.counts[category]);
    }
    return redacted.value;
  }

  // JSON numbers stay numbers. Phone and card scans run on strings only so
  // timestamps, flow ids, ports, and counters keep their telemetry values.
  if (typeof value === "number") {
    return value;
  }

  if (value === null || typeof value !== "object") {
    return value;
  }

  if (state.seen.has(value)) {
    return CIRCULAR;
  }
  state.seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item, index) => redactNode(item, `${path}.${index}`, depth + 1, state));
  }

  const record = value as Record<string, unknown>;
  // Null prototype: a "__proto__" key stays an own property, as in stable-json.
  const redacted = Object.create(null) as Record<string, unknown>;
  for (const key of Object.keys(record).sort(compareText)) {
    const nested = record[key];
    if (nested === undefined) {
      continue;
    }
    const keyRedacted = redactString(key);
    for (const category of REDACTION_CATEGORIES) {
      addFinding(state, `${path}.<key>`, category, keyRedacted.counts[category]);
    }
    redacted[keyRedacted.value] = redactNode(
      nested,
      `${path}.${keyRedacted.value}`,
      depth + 1,
      state,
    );
  }
  return redacted;
}

function summarize(findings: readonly RedactionFinding[]): RedactionResult {
  const counts = emptyCounts();
  for (const finding of findings) {
    counts[finding.category] += finding.count;
  }
  const totals = sensitiveTotal(counts);
  return redactionResultSchema.parse({
    counts,
    findings: [...findings].sort((left, right) => {
      const byPath = compareText(left.path, right.path);
      if (byPath !== 0) {
        return byPath;
      }
      return compareText(left.category, right.category);
    }),
    pii: totals.pii,
    secrets: totals.secrets,
  });
}

export function redactStructured(
  value: unknown,
  rootPath = "$",
): {
  findings: RedactionResult;
  value: unknown;
} {
  const state: WalkState = { findings: [], nodes: 0, seen: new WeakSet<object>() };
  const redacted = redactNode(value, rootPath, 0, state);
  return { findings: summarize(state.findings), value: redacted };
}

export function redactCasePayload(payload: unknown): { findings: RedactionResult; value: unknown } {
  return redactStructured(payload, "case");
}

function structuredSensitive(value: unknown): boolean {
  const findings = redactStructured(value).findings;
  return findings.pii + findings.secrets > 0;
}

function looksLikeJsonContainer(text: string): boolean {
  const trimmed = text.trim();
  return trimmed.startsWith("{") || trimmed.startsWith("[");
}

// Structured values are walked the same way redaction walks them, so JSON
// numbers stay numbers. Bare strings still go through the string scanner.
export function containsSensitive(value: unknown): boolean {
  if (typeof value === "string") {
    if (looksLikeJsonContainer(value)) {
      try {
        return structuredSensitive(JSON.parse(value) as unknown);
      } catch {
        // Fall through to the string scanner when the text is not JSON.
      }
    }
    const counts = scanSensitive(value);
    return sensitiveTotal(counts).pii + sensitiveTotal(counts).secrets > 0;
  }
  return structuredSensitive(value);
}

const PROMPT_BEGIN = "VERDICTRACE_UNTRUSTED_BEGIN_";
const PROMPT_END = "VERDICTRACE_UNTRUSTED_END_";

// The model prompt wraps a JSON case payload in delimiter lines. Parse that
// block as structured JSON so numeric telemetry is not re-scanned as text.
export function containsSensitivePrompt(text: string): boolean {
  const lines = text.split("\n");
  const begin = lines.findIndex((line) => line.startsWith(PROMPT_BEGIN));
  const end = lines.findIndex((line) => line.startsWith(PROMPT_END));
  if (begin < 0 || end <= begin + 1) {
    return containsSensitive(text);
  }
  const wrapper = [...lines.slice(0, begin + 1), ...lines.slice(end)].join("\n");
  const payload = lines.slice(begin + 1, end).join("\n");
  return containsSensitive(wrapper) || containsSensitive(payload);
}

export function mergeRedaction(left: RedactionResult, right: RedactionResult): RedactionResult {
  const counts = emptyCounts();
  mergeCounts(counts, left.counts);
  mergeCounts(counts, right.counts);
  const totals = sensitiveTotal(counts);
  return redactionResultSchema.parse({
    counts,
    findings: [...left.findings, ...right.findings],
    pii: totals.pii,
    secrets: totals.secrets,
  });
}
