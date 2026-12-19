import { z } from "zod";

import type { Alert } from "../schema/alert.js";
import { compareText } from "../stable-json.js";
import { MAX_SCAN_DEPTH, MAX_SCAN_NODES, MAX_TECHNIQUES_PER_CASE } from "./config.js";
import { canonicalize } from "./text.js";

// Canonical Enterprise ATT&CK technique id: T, four digits, optional .ddd.
export const ATTACK_ID_PATTERN = /^T\d{4}(?:\.\d{3})?$/;

export const attackIdSchema = z.string().regex(ATTACK_ID_PATTERN);

export type AttackId = z.infer<typeof attackIdSchema>;

// Case-insensitive scan. Lookarounds keep T123, T1059.12, T1059.1234, XT1059,
// T1059X, and T1059-EXTRA from matching. A trailing period or underscore is
// also a boundary failure so an overlong token cannot collapse to a parent id.
const ATTACK_SCAN = /(?<![A-Za-z0-9])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9._-])/gi;

export function parseAttackId(value: unknown): AttackId | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const normalized = value.trim().toUpperCase();
  const parsed = attackIdSchema.safeParse(normalized);
  return parsed.success ? parsed.data : undefined;
}

export function extractAttackIds(text: string): AttackId[] {
  const found = new Set<AttackId>();
  const scanned = canonicalize(text, " ").toUpperCase();
  ATTACK_SCAN.lastIndex = 0;
  for (const match of scanned.matchAll(ATTACK_SCAN)) {
    const id = parseAttackId(match[0]);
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

export function textsFromAlert(alert: Alert): string[] {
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

export type AttackIdHit = { alertId: string; techniqueId: AttackId };

// Reads alert fields as data. The scan does not evaluate text.
export function extractAttackIdsFromAlert(alert: Alert): AttackId[] {
  const found = new Set<AttackId>();
  for (const text of textsFromAlert(alert)) {
    for (const id of extractAttackIds(text)) {
      found.add(id);
    }
  }
  return [...found].sort(compareText);
}

export function extractAttackIdHits(alerts: readonly Alert[]): AttackIdHit[] {
  const hits: AttackIdHit[] = [];
  for (const alert of alerts) {
    for (const techniqueId of extractAttackIdsFromAlert(alert)) {
      hits.push({ alertId: alert.id, techniqueId });
    }
  }
  hits.sort((left, right) => {
    const byTechnique = compareText(left.techniqueId, right.techniqueId);
    if (byTechnique !== 0) {
      return byTechnique;
    }
    return compareText(left.alertId, right.alertId);
  });
  return hits;
}

export function extractAttackIdsFromAlerts(alerts: readonly Alert[]): AttackId[] {
  const found = new Set<AttackId>();
  for (const alert of alerts) {
    for (const id of extractAttackIdsFromAlert(alert)) {
      found.add(id);
    }
  }
  return [...found].sort(compareText).slice(0, MAX_TECHNIQUES_PER_CASE);
}
