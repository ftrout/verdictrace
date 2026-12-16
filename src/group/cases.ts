import { createHash } from "node:crypto";

import { z } from "zod";

import { ipSchema, severitySchema, type Alert } from "../schema/alert.js";
import { compareText, stableStringify } from "../stable-json.js";

export const DEFAULT_WINDOW_MINUTES = 15;

const MAX_WINDOW_MINUTES = 1_000_000_000;

export const caseMemberSchema = z.strictObject({
  count: z.number().int().positive(),
  id: z.string().min(1),
  ids: z.array(z.string().min(1)).min(1),
  rule: z.string().min(1).nullable(),
  severity: severitySchema,
  signature: z.string().min(1).nullable(),
  source: z.enum(["suricata", "sysmon"]),
  timestamp: z.iso.datetime(),
});

export const caseViewSchema = z
  .strictObject({
    alert_count: z.number().int().positive(),
    dest_ip: ipSchema.nullable(),
    duplicate_count: z.number().int().nonnegative(),
    end: z.iso.datetime(),
    host: z.string().min(1).nullable(),
    key: z.string().min(1),
    members: z.array(caseMemberSchema).min(1),
    src_ip: ipSchema.nullable(),
    start: z.iso.datetime(),
    user: z.string().min(1).nullable(),
    window_minutes: z.number().int().positive(),
    window_start: z.iso.datetime(),
  })
  .refine(
    (value) => value.alert_count === value.members.reduce((sum, member) => sum + member.count, 0),
    "alert_count does not match members",
  )
  .refine(
    (value) => value.duplicate_count === value.alert_count - value.members.length,
    "duplicate_count does not match collapsed members",
  );

export type CaseMember = z.infer<typeof caseMemberSchema>;
export type CaseView = z.infer<typeof caseViewSchema>;

export type GroupOptions = {
  windowMinutes?: number;
};

export type BuiltCase = {
  alerts: Alert[];
  view: CaseView;
};

type CaseKeyInput = {
  alert_identity?: string;
  dest_ip: string | null;
  host: string | null;
  src_ip: string | null;
  user: string | null;
  window_minutes: number;
  window_start: string;
};

export class UngroupableTimestampError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UngroupableTimestampError";
  }
}

// Bucket starts must print as ISO-8601 years 0000-9999.
const MIN_BUCKET_MS = Date.parse("0000-01-01T00:00:00.000Z");
const MAX_BUCKET_MS = Date.parse("9999-12-31T23:59:59.999Z");

// An alert with its timestamp parsed once, for bucketing and sorting.
type Timed = { alert: Alert; ms: number };

export function assertWindowMinutes(value: number): void {
  if (!Number.isInteger(value) || value < 1 || value > MAX_WINDOW_MINUTES) {
    throw new RangeError("window minutes must be a positive integer");
  }
}

export function formatPercent(part: number, whole: number): string {
  if (whole === 0) {
    return "0.0%";
  }
  return `${((part / whole) * 100).toFixed(1)}%`;
}

export function formatGroupSummary(alertsIn: number, casesOut: number, rejected: number): string {
  return `summary alerts_in=${alertsIn} cases_out=${casesOut} rejected=${rejected} reduction=${formatPercent(alertsIn - casesOut, alertsIn)}`;
}

function bucketStart(item: Timed, windowMs: number, windowMinutes: number): string {
  const startMs = Math.floor(item.ms / windowMs) * windowMs;
  // Clamping would attach the alert to a different window. Reject instead.
  if (!Number.isFinite(startMs) || startMs < MIN_BUCKET_MS || startMs > MAX_BUCKET_MS) {
    throw new UngroupableTimestampError(
      `line ${item.alert.provenance.line}: timestamp ${item.alert.timestamp} cannot be grouped with a ${windowMinutes}-minute window because the bucket start is outside ISO-8601 years 0000-9999; rejected, not clamped`,
    );
  }
  return new Date(startMs).toISOString();
}

// A flat array of strings and nulls has no keys to sort, so plain JSON.stringify
// gives the same bytes stableStringify did.
function duplicateKey(alert: Alert): string {
  return JSON.stringify([
    alert.source,
    alert.timestamp,
    alert.host,
    alert.user,
    alert.src_ip,
    alert.dest_ip,
    alert.signature,
    alert.rule,
    alert.severity,
  ]);
}

function compareTimed(left: Timed, right: Timed): number {
  const byTime = left.ms - right.ms;
  if (byTime !== 0) {
    return byTime;
  }
  const byId = compareText(left.alert.id, right.alert.id);
  if (byId !== 0) {
    return byId;
  }
  const byFile = compareText(left.alert.provenance.source_file, right.alert.provenance.source_file);
  if (byFile !== 0) {
    return byFile;
  }
  return left.alert.provenance.line - right.alert.provenance.line;
}

// By instant, not by text: "…00.500Z" sorts before "…00Z" as a string.
// The loader always writes milliseconds, but groupAlerts accepts any schema-valid alert.
function compareMembers(left: CaseMember, right: CaseMember): number {
  const byTime = Date.parse(left.timestamp) - Date.parse(right.timestamp);
  if (byTime !== 0) {
    return byTime;
  }
  return compareText(left.id, right.id);
}

function toMember(alerts: readonly Alert[]): CaseMember {
  const sample = alerts[0];
  if (sample === undefined) {
    throw new Error("empty duplicate group");
  }
  const ids = alerts.map((alert) => alert.id).sort(compareText);
  const representative = ids[0];
  if (representative === undefined) {
    throw new Error("empty duplicate group");
  }
  return {
    count: alerts.length,
    id: representative,
    ids,
    rule: sample.rule,
    severity: sample.severity,
    signature: sample.signature,
    source: sample.source,
    timestamp: sample.timestamp,
  };
}

// `ordered` is already sorted by compareTimed.
function collapseMembers(ordered: readonly Alert[]): CaseMember[] {
  const groups = new Map<string, Alert[]>();
  for (const alert of ordered) {
    const key = duplicateKey(alert);
    const existing = groups.get(key);
    if (existing === undefined) {
      groups.set(key, [alert]);
    } else {
      existing.push(alert);
    }
  }

  const members: CaseMember[] = [];
  for (const group of groups.values()) {
    members.push(toMember(group));
  }
  members.sort(compareMembers);
  return members;
}

function isEntityLess(alert: Alert): boolean {
  return (
    alert.host === null && alert.user === null && alert.src_ip === null && alert.dest_ip === null
  );
}

function alertIdentity(alert: Alert): string {
  return createHash("sha256").update(duplicateKey(alert)).digest("hex");
}

function caseKey(input: CaseKeyInput): string {
  const fields: {
    alert_identity?: string;
    dest_ip: string | null;
    host: string | null;
    src_ip: string | null;
    user: string | null;
    window_minutes: number;
    window_start: string;
  } = {
    dest_ip: input.dest_ip,
    host: input.host,
    src_ip: input.src_ip,
    user: input.user,
    window_minutes: input.window_minutes,
    window_start: input.window_start,
  };
  if (input.alert_identity !== undefined) {
    fields.alert_identity = input.alert_identity;
  }
  return stableStringify(fields);
}

function buildCase(
  key: string,
  timed: Timed[],
  windowMinutes: number,
  windowStart: string,
): BuiltCase {
  const ordered = timed.sort(compareTimed).map((item) => item.alert);
  const earliest = ordered[0];
  const latest = ordered[ordered.length - 1];
  if (earliest === undefined || latest === undefined) {
    throw new Error("empty case");
  }
  const members = collapseMembers(ordered);
  // Built from schema-valid alerts; test/group.test.ts checks every view
  // against caseViewSchema instead of parsing each one here.
  const view: CaseView = {
    alert_count: ordered.length,
    dest_ip: earliest.dest_ip,
    duplicate_count: ordered.length - members.length,
    end: latest.timestamp,
    host: earliest.host,
    key,
    members,
    src_ip: earliest.src_ip,
    start: earliest.timestamp,
    user: earliest.user,
    window_minutes: windowMinutes,
    window_start: windowStart,
  };
  return { alerts: ordered, view };
}

export function groupAlerts(alerts: readonly Alert[], options: GroupOptions = {}): BuiltCase[] {
  const windowMinutes = options.windowMinutes ?? DEFAULT_WINDOW_MINUTES;
  assertWindowMinutes(windowMinutes);
  const windowMs = windowMinutes * 60_000;
  const buckets = new Map<string, { timed: Timed[]; windowStart: string }>();

  for (const alert of alerts) {
    const item: Timed = { alert, ms: Date.parse(alert.timestamp) };
    const windowStart = bucketStart(item, windowMs, windowMinutes);
    const key = caseKey({
      dest_ip: alert.dest_ip,
      host: alert.host,
      src_ip: alert.src_ip,
      user: alert.user,
      window_minutes: windowMinutes,
      window_start: windowStart,
      ...(isEntityLess(alert) ? { alert_identity: alertIdentity(alert) } : {}),
    });
    const existing = buckets.get(key);
    if (existing === undefined) {
      buckets.set(key, { timed: [item], windowStart });
    } else {
      existing.timed.push(item);
    }
  }

  const cases: BuiltCase[] = [];
  for (const [key, bucket] of buckets) {
    cases.push(buildCase(key, bucket.timed, windowMinutes, bucket.windowStart));
  }
  cases.sort((left, right) => {
    const byWindow = compareText(left.view.window_start, right.view.window_start);
    if (byWindow !== 0) {
      return byWindow;
    }
    const byStart = compareText(left.view.start, right.view.start);
    if (byStart !== 0) {
      return byStart;
    }
    return compareText(left.view.key, right.view.key);
  });
  return cases;
}
