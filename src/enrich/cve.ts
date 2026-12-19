import { z } from "zod";

import type { Alert } from "../schema/alert.js";
import { compareText } from "../stable-json.js";
import { MAX_CVE_SEQUENCE_DIGITS, MAX_CVES_PER_CASE, MIN_CVE_SEQUENCE_DIGITS } from "./config.js";

// Canonical CVE id: CVE, a four-digit year, and 4 to 7 sequence digits.
export const CVE_ID_PATTERN = new RegExp(
  `^CVE-\\d{4}-\\d{${MIN_CVE_SEQUENCE_DIGITS},${MAX_CVE_SEQUENCE_DIGITS}}$`,
);

export const cveIdSchema = z.string().regex(CVE_ID_PATTERN);

export type CveId = z.infer<typeof cveIdSchema>;

// Case-insensitive scan. The match is then uppercased and checked with
// cveIdSchema. Lookarounds keep CVE-2021-44228-EXTRA and XCVE-2021-44228 out.
const CVE_SCAN = new RegExp(
  `(?<![A-Za-z0-9])CVE-\\d{4}-\\d{${MIN_CVE_SEQUENCE_DIGITS},${MAX_CVE_SEQUENCE_DIGITS}}(?![A-Za-z0-9-])`,
  "gi",
);

const MAX_SCAN_DEPTH = 32;
const MAX_SCAN_NODES = 512;

export function parseCveId(value: unknown): CveId | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const normalized = value.trim().toUpperCase();
  const parsed = cveIdSchema.safeParse(normalized);
  return parsed.success ? parsed.data : undefined;
}

export function extractCveIds(text: string): CveId[] {
  const found = new Set<CveId>();
  CVE_SCAN.lastIndex = 0;
  for (const match of text.matchAll(CVE_SCAN)) {
    const id = parseCveId(match[0]);
    if (id !== undefined) {
      found.add(id);
    }
  }
  return [...found].sort(compareText);
}

function collectText(value: unknown, out: string[], depth: number, nodes: { count: number }): void {
  if (depth > MAX_SCAN_DEPTH || nodes.count >= MAX_SCAN_NODES) {
    return;
  }
  nodes.count += 1;
  if (typeof value === "string") {
    if (value.length > 0) {
      out.push(value);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectText(item, out, depth + 1, nodes);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      out.push(key);
      collectText(record[key], out, depth + 1, nodes);
    }
  }
}

function textsFromAlert(alert: Alert): string[] {
  const texts: string[] = [alert.id];
  if (alert.host !== null) {
    texts.push(alert.host);
  }
  if (alert.user !== null) {
    texts.push(alert.user);
  }
  if (alert.signature !== null) {
    texts.push(alert.signature);
  }
  if (alert.rule !== null) {
    texts.push(alert.rule);
  }
  texts.push(alert.provenance.source_file);
  collectText(alert.raw, texts, 0, { count: 0 });
  return texts;
}

// Reads alert fields as data. The scan does not evaluate text.
export function extractCvesFromAlerts(alerts: readonly Alert[]): CveId[] {
  const found = new Set<CveId>();
  for (const alert of alerts) {
    for (const text of textsFromAlert(alert)) {
      for (const id of extractCveIds(text)) {
        found.add(id);
      }
    }
  }
  return [...found].sort(compareText).slice(0, MAX_CVES_PER_CASE);
}
