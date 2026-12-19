import { z } from "zod";

import { MAX_DESCRIPTION_CHARS } from "./config.js";
import { parseCveId, type CveId } from "./cve.js";
import {
  emptyEpss,
  emptyKev,
  emptyNvd,
  type EpssFact,
  type KevFact,
  type LookupStatus,
  type NvdFact,
} from "./schema.js";

const nvdDescriptionSchema = z.object({
  lang: z.string(),
  value: z.string(),
});

const nvdCvssDataSchema = z.object({
  baseScore: z.number().optional(),
  baseSeverity: z.string().optional(),
  vectorString: z.string().optional(),
  version: z.string().optional(),
});

const nvdMetricSchema = z.object({
  baseSeverity: z.string().optional(),
  cvssData: nvdCvssDataSchema.optional(),
  type: z.string().optional(),
});

const nvdCveSchema = z.object({
  descriptions: z.array(nvdDescriptionSchema).optional(),
  id: z.string(),
  lastModified: z.string().optional(),
  metrics: z.record(z.string(), z.unknown()).optional(),
  published: z.string().optional(),
  vulnStatus: z.string().optional(),
});

const nvdResponseSchema = z.object({
  vulnerabilities: z.array(z.object({ cve: nvdCveSchema })).optional(),
});

const kevEntrySchema = z.object({
  cveID: z.string(),
  dateAdded: z.string().optional(),
  dueDate: z.string().optional(),
  knownRansomwareCampaignUse: z.string().optional(),
  product: z.string().optional(),
  requiredAction: z.string().optional(),
  vendorProject: z.string().optional(),
  vulnerabilityName: z.string().optional(),
});

const kevCatalogSchema = z.object({
  vulnerabilities: z.array(z.unknown()),
});

const epssRowSchema = z.object({
  cve: z.string(),
  date: z.string(),
  epss: z.union([z.string(), z.number()]),
  percentile: z.union([z.string(), z.number()]),
});

const epssResponseSchema = z.object({
  data: z.array(z.unknown()),
});

const CVSS_KEYS = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] as const;

function nonempty(value: string | undefined): string | null {
  if (value === undefined) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function clipDescription(value: string): string {
  if (value.length <= MAX_DESCRIPTION_CHARS) {
    return value;
  }
  return value.slice(0, MAX_DESCRIPTION_CHARS);
}

function englishDescription(
  descriptions: readonly { lang: string; value: string }[] | undefined,
): string | null {
  if (descriptions === undefined) {
    return null;
  }
  const english = descriptions.find((item) => item.lang.toLowerCase() === "en");
  const chosen = english ?? descriptions[0];
  if (chosen === undefined) {
    return null;
  }
  const text = nonempty(chosen.value);
  return text === null ? null : clipDescription(text);
}

function readScore(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 10) {
    return value;
  }
  return null;
}

function parseMetricList(value: unknown): z.infer<typeof nvdMetricSchema>[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const metrics: z.infer<typeof nvdMetricSchema>[] = [];
  for (const item of value) {
    const parsed = nvdMetricSchema.safeParse(item);
    if (parsed.success) {
      metrics.push(parsed.data);
    }
  }
  return metrics;
}

function pickMetric(
  metrics: Record<string, unknown> | undefined,
): z.infer<typeof nvdMetricSchema> | undefined {
  if (metrics === undefined) {
    return undefined;
  }
  for (const key of CVSS_KEYS) {
    const list = parseMetricList(metrics[key]);
    const primary = list.find((item) => item.type === "Primary");
    const chosen = primary ?? list[0];
    if (chosen !== undefined) {
      return chosen;
    }
  }
  return undefined;
}

function nvdFromCve(cve: z.infer<typeof nvdCveSchema>): NvdFact {
  const metric = pickMetric(cve.metrics);
  const data = metric?.cvssData;
  const severity = nonempty(data?.baseSeverity) ?? nonempty(metric?.baseSeverity);
  return {
    cvss_score: readScore(data?.baseScore),
    cvss_severity: severity,
    cvss_vector: nonempty(data?.vectorString),
    cvss_version: nonempty(data?.version),
    description: englishDescription(cve.descriptions),
    last_modified: nonempty(cve.lastModified),
    published: nonempty(cve.published),
    status: "ok",
    vuln_status: nonempty(cve.vulnStatus),
  };
}

export function parseNvdResponse(body: unknown, wanted: CveId): NvdFact {
  const parsed = nvdResponseSchema.safeParse(body);
  if (!parsed.success) {
    return emptyNvd("error");
  }
  const rows = parsed.data.vulnerabilities ?? [];
  for (const row of rows) {
    const id = parseCveId(row.cve.id);
    if (id === wanted) {
      return nvdFromCve(row.cve);
    }
  }
  return emptyNvd("absent");
}

export function parseNvdBatch(body: unknown): Map<CveId, NvdFact> | undefined {
  const parsed = nvdResponseSchema.safeParse(body);
  if (!parsed.success) {
    return undefined;
  }
  const found = new Map<CveId, NvdFact>();
  for (const row of parsed.data.vulnerabilities ?? []) {
    const id = parseCveId(row.cve.id);
    if (id !== undefined && !found.has(id)) {
      found.set(id, nvdFromCve(row.cve));
    }
  }
  return found;
}

export function parseKevCatalog(body: unknown): Map<CveId, KevFact> | undefined {
  const parsed = kevCatalogSchema.safeParse(body);
  if (!parsed.success) {
    return undefined;
  }
  const found = new Map<CveId, KevFact>();
  for (const item of parsed.data.vulnerabilities) {
    const entry = kevEntrySchema.safeParse(item);
    if (!entry.success) {
      continue;
    }
    const id = parseCveId(entry.data.cveID);
    if (id === undefined || found.has(id)) {
      continue;
    }
    found.set(id, {
      date_added: nonempty(entry.data.dateAdded),
      due_date: nonempty(entry.data.dueDate),
      in_kev: true,
      known_ransomware_campaign_use: nonempty(entry.data.knownRansomwareCampaignUse),
      product: nonempty(entry.data.product),
      required_action: nonempty(entry.data.requiredAction),
      status: "ok",
      vendor_project: nonempty(entry.data.vendorProject),
      vulnerability_name: nonempty(entry.data.vulnerabilityName),
    });
  }
  return found;
}

function unitInterval(value: string | number): number | null {
  if (typeof value === "string" && value.trim().length === 0) {
    return null;
  }
  const numeric = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(numeric) || numeric < 0 || numeric > 1) {
    return null;
  }
  return numeric;
}

export function parseEpssResponse(body: unknown): Map<CveId, EpssFact> | undefined {
  const parsed = epssResponseSchema.safeParse(body);
  if (!parsed.success) {
    return undefined;
  }
  const found = new Map<CveId, EpssFact>();
  for (const item of parsed.data.data) {
    const row = epssRowSchema.safeParse(item);
    if (!row.success) {
      continue;
    }
    const id = parseCveId(row.data.cve);
    const epss = unitInterval(row.data.epss);
    const percentile = unitInterval(row.data.percentile);
    const date = nonempty(row.data.date);
    if (
      id === undefined ||
      epss === null ||
      percentile === null ||
      date === null ||
      found.has(id)
    ) {
      continue;
    }
    found.set(id, { date, epss, percentile, status: "ok" });
  }
  return found;
}

export function kevFactFor(
  catalog: Map<CveId, KevFact> | undefined,
  id: CveId,
  failure: LookupStatus,
): KevFact {
  if (catalog === undefined) {
    return emptyKev(failure, null);
  }
  return catalog.get(id) ?? emptyKev("ok", false);
}

export function nvdFactFor(
  records: Map<CveId, NvdFact> | undefined,
  id: CveId,
  failure: LookupStatus,
  chunkFailures?: ReadonlyMap<CveId, LookupStatus>,
): NvdFact {
  if (records === undefined) {
    return emptyNvd(failure);
  }
  const hit = records.get(id);
  if (hit !== undefined) {
    return hit;
  }
  const chunkFailure = chunkFailures?.get(id);
  if (chunkFailure === "error" || chunkFailure === "timeout") {
    return emptyNvd(chunkFailure);
  }
  return emptyNvd("absent");
}

export function epssFactFor(
  records: Map<CveId, EpssFact> | undefined,
  id: CveId,
  failure: LookupStatus,
  chunkFailures?: ReadonlyMap<CveId, LookupStatus>,
): EpssFact {
  if (records === undefined) {
    return emptyEpss(failure);
  }
  const hit = records.get(id);
  if (hit !== undefined) {
    return hit;
  }
  const chunkFailure = chunkFailures?.get(id);
  if (chunkFailure === "error" || chunkFailure === "timeout") {
    return emptyEpss(chunkFailure);
  }
  return emptyEpss("absent");
}
