import { createHash } from "node:crypto";

import { z } from "zod";

import {
  alertSchema,
  SEVERITIES,
  type Alert,
  type Provenance,
  type Severity,
} from "../schema/alert.js";
import { stableStringify } from "../stable-json.js";

export type RejectedRecord = {
  line: number;
  message: string;
};

export type LoadBatch = {
  alerts: Alert[];
  rejected: RejectedRecord[];
};

export type NormalizeResult = { ok: true; alert: Alert } | { ok: false; message: string };

const ipSchema = z.union([z.ipv4(), z.ipv6()]);

const ISO_TIMESTAMP =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:?\d{2})$/;

const RAW_ECHO_LIMIT = 80;

type TimestampFields = {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
  millis: number;
  offsetMinutes: number;
};

type TimestampParse = { ok: true; value: string } | { ok: false; message: string };

const TIMESTAMP_PATHS = ["timestamp", "_time", "UtcTime", "TimeCreated"] as const;
const HOST_PATHS = ["host", "Computer", "hostname"] as const;
const USER_PATHS = ["user", "User", "user_name", "UserName"] as const;
const SRC_IP_PATHS = ["src_ip", "SourceIp", "src"] as const;
const DEST_IP_PATHS = ["dest_ip", "DestinationIp", "dest"] as const;
const SIGNATURE_PATHS = ["alert.signature", "signature"] as const;
const RULE_PATHS = ["RuleName", "rule", "alert.rule"] as const;

function asRecord(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  return value as Record<string, unknown>;
}

function lookup(record: Record<string, unknown>, path: string): unknown {
  if (Object.hasOwn(record, path)) {
    return record[path];
  }
  if (!path.includes(".")) {
    return undefined;
  }

  let current: unknown = record;
  for (const part of path.split(".")) {
    const nested = asRecord(current);
    if (nested === null || !Object.hasOwn(nested, part)) {
      return undefined;
    }
    current = nested[part];
  }
  return current;
}

function firstPresent(record: Record<string, unknown>, paths: readonly string[]): unknown {
  for (const path of paths) {
    const value = lookup(record, path);
    if (value !== undefined) {
      return value;
    }
  }
  return undefined;
}

function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

function readTrimmedText(
  record: Record<string, unknown>,
  paths: readonly string[],
  field: string,
): { ok: true; value: string | null } | { ok: false; message: string } {
  const value = firstPresent(record, paths);
  if (value === undefined || value === null) {
    return { ok: true, value: null };
  }
  if (typeof value !== "string") {
    return { ok: false, message: `${field} is not a string` };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed === "-") {
    return { ok: true, value: null };
  }
  return { ok: true, value: trimmed };
}

function readExactText(
  record: Record<string, unknown>,
  paths: readonly string[],
  field: string,
): { ok: true; value: string | null } | { ok: false; message: string } {
  const value = firstPresent(record, paths);
  if (value === undefined || value === null) {
    return { ok: true, value: null };
  }
  if (typeof value !== "string") {
    return { ok: false, message: `${field} is not a string` };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed === "-") {
    return { ok: true, value: null };
  }
  return { ok: true, value };
}

function readIp(
  record: Record<string, unknown>,
  paths: readonly string[],
  field: string,
): { ok: true; value: string | null } | { ok: false; message: string } {
  const value = firstPresent(record, paths);
  if (value === undefined || value === null) {
    return { ok: true, value: null };
  }
  if (typeof value !== "string") {
    return { ok: false, message: `${field} is not an IP address` };
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed === "-") {
    return { ok: true, value: null };
  }
  const parsed = ipSchema.safeParse(trimmed);
  if (!parsed.success) {
    return { ok: false, message: `${field} is not an IP address` };
  }
  return { ok: true, value: parsed.data };
}

function inferSource(record: Record<string, unknown>): "suricata" | "sysmon" | null {
  const sourcetype = readTrimmedText(record, ["sourcetype"], "sourcetype");
  if (sourcetype.ok && sourcetype.value !== null) {
    if (/suricata/i.test(sourcetype.value)) {
      return "suricata";
    }
    if (/sysmon/i.test(sourcetype.value)) {
      return "sysmon";
    }
  } else if (!sourcetype.ok) {
    return null;
  }

  const eventType = readTrimmedText(record, ["event_type"], "event_type");
  const hasAlert =
    lookup(record, "alert") !== undefined || lookup(record, "alert.signature") !== undefined;
  if (eventType.ok && eventType.value === "alert" && hasAlert) {
    return "suricata";
  }

  const eventId = lookup(record, "EventID") ?? lookup(record, "EventCode");
  const hasSysmonShape =
    lookup(record, "Computer") !== undefined ||
    lookup(record, "UtcTime") !== undefined ||
    lookup(record, "RuleName") !== undefined;
  if ((typeof eventId === "number" || typeof eventId === "string") && hasSysmonShape) {
    return "sysmon";
  }

  const source = readTrimmedText(record, ["source"], "source");
  if (source.ok && source.value !== null) {
    const named = source.value.toLowerCase();
    if (named === "suricata" || named === "sysmon") {
      return named;
    }
  }

  return null;
}

function isEscapedCode(code: number): boolean {
  if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
    return true;
  }
  // Line and paragraph separators break log lines the way C0 newlines do.
  if (code === 0x2028 || code === 0x2029) {
    return true;
  }
  // Bidi overrides and isolates can reorder or hide the echoed text.
  if ((code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069)) {
    return true;
  }
  // Zero-width characters, including LRM, RLM, and the BOM.
  if ((code >= 0x200b && code <= 0x200f) || code === 0xfeff) {
    return true;
  }
  return false;
}

export function escapeControlChars(value: string): string {
  let escaped = "";
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (isEscapedCode(code)) {
      escaped += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      escaped += value.charAt(index);
    }
  }
  return escaped;
}

const TRAILING_PARTIAL_ESCAPE = /\\u?[0-9a-fA-F]{0,3}$/;

function formatEchoedRaw(value: string): string {
  const escaped = escapeControlChars(value);
  if (escaped.length <= RAW_ECHO_LIMIT) {
    return escaped;
  }
  // The cap is applied after escaping, so the cut can land inside `\uXXXX`.
  // Drop that incomplete sequence and keep any escape that already has four hex digits.
  const trimmed = escaped.slice(0, RAW_ECHO_LIMIT - 3).replace(TRAILING_PARTIAL_ESCAPE, "");
  return `${trimmed}...`;
}

function fractionalMillis(fraction: string | undefined): number {
  if (fraction === undefined) {
    return 0;
  }
  return Number(fraction.slice(0, 3).padEnd(3, "0"));
}

function offsetMinutes(zone: string): number | null {
  if (zone === "Z") {
    return 0;
  }
  const match = /^([+-])(\d{2}):?(\d{2})$/.exec(zone);
  const sign = match?.[1];
  const hoursText = match?.[2];
  const minutesText = match?.[3];
  if (sign === undefined || hoursText === undefined || minutesText === undefined) {
    return null;
  }
  const magnitude = Number(hoursText) * 60 + Number(minutesText);
  return sign === "-" ? -magnitude : magnitude;
}

function readTimestampFields(match: RegExpExecArray): TimestampFields | null {
  const year = match[1];
  const month = match[2];
  const day = match[3];
  const hour = match[4];
  const minute = match[5];
  const second = match[6];
  const zone = match[8];
  if (
    year === undefined ||
    month === undefined ||
    day === undefined ||
    hour === undefined ||
    minute === undefined ||
    second === undefined ||
    zone === undefined
  ) {
    return null;
  }

  const offset = offsetMinutes(zone);
  if (offset === null) {
    return null;
  }

  return {
    year: Number(year),
    month: Number(month),
    day: Number(day),
    hour: Number(hour),
    minute: Number(minute),
    second: Number(second),
    millis: fractionalMillis(match[7]),
    offsetMinutes: offset,
  };
}

function timestampFieldsMatch(date: Date, fields: TimestampFields): boolean {
  const wall = new Date(date.getTime() + fields.offsetMinutes * 60_000);
  return (
    wall.getUTCFullYear() === fields.year &&
    wall.getUTCMonth() + 1 === fields.month &&
    wall.getUTCDate() === fields.day &&
    wall.getUTCHours() === fields.hour &&
    wall.getUTCMinutes() === fields.minute &&
    wall.getUTCSeconds() === fields.second &&
    wall.getUTCMilliseconds() === fields.millis
  );
}

function parseTimestamp(value: unknown): TimestampParse {
  if (typeof value === "number" && Number.isFinite(value)) {
    const millis = Math.abs(value) >= 1e12 ? value : value * 1000;
    const date = new Date(millis);
    if (Number.isNaN(date.getTime())) {
      return { ok: false, message: "timestamp is not a valid ISO-8601 datetime" };
    }
    return { ok: true, value: date.toISOString() };
  }

  if (typeof value !== "string") {
    return { ok: false, message: "timestamp is not a valid ISO-8601 datetime" };
  }

  const original = value.trim();
  const match = ISO_TIMESTAMP.exec(original);
  if (match === null) {
    return { ok: false, message: "timestamp is not a valid ISO-8601 datetime" };
  }

  const fields = readTimestampFields(match);
  if (fields === null) {
    return { ok: false, message: "timestamp is not a valid ISO-8601 datetime" };
  }

  const normalized = original
    .replace(/\.(\d{3})\d+/, ".$1")
    .replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  const date = new Date(normalized);
  // Date.parse accepts impossible dates such as 2024-02-31 and rolls them forward.
  if (Number.isNaN(date.getTime()) || !timestampFieldsMatch(date, fields)) {
    return { ok: false, message: "timestamp is not a real calendar date" };
  }
  return { ok: true, value: date.toISOString() };
}

function suricataSeverity(value: number): Severity | undefined {
  switch (value) {
    case 1:
      return "high";
    case 2:
      return "medium";
    case 3:
      return "low";
    case 4:
      return "informational";
    default:
      return undefined;
  }
}

function sysmonLevel(value: number): Severity | undefined {
  switch (value) {
    case 1:
      return "critical";
    case 2:
      return "high";
    case 3:
      return "medium";
    case 4:
    case 5:
      return "informational";
    default:
      return undefined;
  }
}

function parseInteger(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isInteger(value)) {
    return value;
  }
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    return Number(value.trim());
  }
  return undefined;
}

function mapSeverity(
  record: Record<string, unknown>,
  source: string,
): { ok: true; value: Severity } | { ok: false; message: string } {
  const raw =
    source === "suricata"
      ? firstPresent(record, ["alert.severity", "severity"])
      : firstPresent(record, ["severity", "Level"]);

  if (raw === undefined || raw === null) {
    return { ok: true, value: "informational" };
  }
  if (typeof raw === "string" && raw.trim().length === 0) {
    return { ok: true, value: "informational" };
  }

  if (typeof raw === "string" && !/^-?\d+$/.test(raw.trim())) {
    const named = raw.trim().toLowerCase();
    if (isSeverity(named)) {
      return { ok: true, value: named };
    }
    return { ok: false, message: `unrecognized severity: ${formatEchoedRaw(raw.trim())}` };
  }

  const numeric = parseInteger(raw);
  if (numeric === undefined) {
    return { ok: false, message: "unrecognized severity" };
  }

  const mapped = source === "sysmon" ? sysmonLevel(numeric) : suricataSeverity(numeric);
  if (mapped === undefined) {
    return { ok: false, message: `unrecognized severity: ${numeric}` };
  }
  return { ok: true, value: mapped };
}

function idPart(value: unknown): string | undefined {
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed === "-") {
    return undefined;
  }
  return trimmed;
}

function nativeId(record: Record<string, unknown>, source: string): string | undefined {
  const explicit = idPart(lookup(record, "id"));
  if (explicit !== undefined) {
    return explicit;
  }
  const flowId = idPart(lookup(record, "flow_id"));
  if (flowId !== undefined) {
    return `${source}:${flowId}`;
  }
  const eventRecordId = idPart(lookup(record, "EventRecordID") ?? lookup(record, "RecordNumber"));
  if (eventRecordId !== undefined) {
    return `${source}:${eventRecordId}`;
  }
  return undefined;
}

type IdContent = Pick<
  Alert,
  | "dest_ip"
  | "host"
  | "raw"
  | "rule"
  | "severity"
  | "signature"
  | "source"
  | "src_ip"
  | "timestamp"
  | "user"
>;

// Provenance, including the line number, is not part of the hash.
export function contentFallbackId(alert: IdContent): string {
  const digest = createHash("sha256")
    .update(
      stableStringify({
        dest_ip: alert.dest_ip,
        host: alert.host,
        raw: alert.raw,
        rule: alert.rule,
        severity: alert.severity,
        signature: alert.signature,
        source: alert.source,
        src_ip: alert.src_ip,
        timestamp: alert.timestamp,
        user: alert.user,
      }),
    )
    .digest("hex")
    .slice(0, 32);
  return `${alert.source}:sha256:${digest}`;
}

export function stabilizeAlertIds(alerts: readonly Alert[]): Alert[] {
  const counts = new Map<string, number>();
  for (const alert of alerts) {
    counts.set(alert.id, (counts.get(alert.id) ?? 0) + 1);
  }
  return alerts.map((alert) => {
    if ((counts.get(alert.id) ?? 0) < 2) {
      return alert;
    }
    if (alert.id.startsWith(`${alert.source}:sha256:`)) {
      return alert;
    }
    return { ...alert, id: contentFallbackId(alert) };
  });
}

function zodMessage(error: z.ZodError): string {
  return escapeControlChars(
    error.issues
      .map((issue) => {
        const path = issue.path.join(".");
        return path.length > 0 ? `${path}: ${issue.message}` : issue.message;
      })
      .join("; "),
  );
}

export function normalizeRawRecord(value: unknown, provenance: Provenance): NormalizeResult {
  const record = asRecord(value);
  if (record === null) {
    return { ok: false, message: "record must be a JSON object" };
  }

  const source = inferSource(record);
  if (source === null) {
    return { ok: false, message: "unable to determine source" };
  }

  const timestampValue = firstPresent(record, TIMESTAMP_PATHS);
  if (timestampValue === undefined || timestampValue === null) {
    return { ok: false, message: "missing timestamp" };
  }
  const timestamp = parseTimestamp(timestampValue);
  if (!timestamp.ok) {
    return timestamp;
  }

  const host = readTrimmedText(record, HOST_PATHS, "host");
  if (!host.ok) {
    return host;
  }
  const user = readTrimmedText(record, USER_PATHS, "user");
  if (!user.ok) {
    return user;
  }
  const srcIp = readIp(record, SRC_IP_PATHS, "src_ip");
  if (!srcIp.ok) {
    return srcIp;
  }
  const destIp = readIp(record, DEST_IP_PATHS, "dest_ip");
  if (!destIp.ok) {
    return destIp;
  }
  const signature = readExactText(record, SIGNATURE_PATHS, "signature");
  if (!signature.ok) {
    return signature;
  }
  const rule = readExactText(record, RULE_PATHS, "rule");
  if (!rule.ok) {
    return rule;
  }
  if (signature.value === null && rule.value === null) {
    return { ok: false, message: "missing signature or rule" };
  }

  const severity = mapSeverity(record, source);
  if (!severity.ok) {
    return severity;
  }

  const raw = structuredClone(record);
  const content = {
    dest_ip: destIp.value,
    host: host.value,
    raw,
    rule: rule.value,
    severity: severity.value,
    signature: signature.value,
    source,
    src_ip: srcIp.value,
    timestamp: timestamp.value,
    user: user.value,
  };
  const parsed = alertSchema.safeParse({
    ...content,
    id: nativeId(record, source) ?? contentFallbackId(content),
    provenance,
  });

  if (!parsed.success) {
    return { ok: false, message: zodMessage(parsed.error) };
  }

  return { ok: true, alert: parsed.data };
}
