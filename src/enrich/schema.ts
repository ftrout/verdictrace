import { z } from "zod";

import { verdictSchema } from "../baseline/rules.js";
import { caseViewSchema } from "../group/cases.js";
import { cveIdSchema } from "./cve.js";

export const LOOKUP_STATUSES = ["absent", "error", "ok", "timeout"] as const;

export const lookupStatusSchema = z.enum(LOOKUP_STATUSES);

export const nvdFactSchema = z.strictObject({
  cvss_score: z.number().nullable(),
  cvss_severity: z.string().min(1).nullable(),
  cvss_vector: z.string().min(1).nullable(),
  cvss_version: z.string().min(1).nullable(),
  description: z.string().min(1).nullable(),
  last_modified: z.string().min(1).nullable(),
  published: z.string().min(1).nullable(),
  status: lookupStatusSchema,
  vuln_status: z.string().min(1).nullable(),
});

export const kevFactSchema = z.strictObject({
  date_added: z.string().min(1).nullable(),
  due_date: z.string().min(1).nullable(),
  in_kev: z.boolean().nullable(),
  known_ransomware_campaign_use: z.string().min(1).nullable(),
  product: z.string().min(1).nullable(),
  required_action: z.string().min(1).nullable(),
  status: lookupStatusSchema,
  vendor_project: z.string().min(1).nullable(),
  vulnerability_name: z.string().min(1).nullable(),
});

export const epssFactSchema = z.strictObject({
  date: z.string().min(1).nullable(),
  epss: z.number().min(0).max(1).nullable(),
  percentile: z.number().min(0).max(1).nullable(),
  status: lookupStatusSchema,
});

export const cveEnrichmentSchema = z.strictObject({
  cve_id: cveIdSchema,
  epss: epssFactSchema,
  kev: kevFactSchema,
  nvd: nvdFactSchema,
});

export const ENRICHMENT_RULES = ["epss-high", "kev-listed", "nvd-high"] as const;

export const enrichmentRuleSchema = z.enum(ENRICHMENT_RULES);

export const enrichLineSchema = z.strictObject({
  auto_close: z.literal(false),
  case: caseViewSchema,
  cves: z.array(cveEnrichmentSchema),
  decided_by: z.enum(["enrichment", "rules", "tamper"]),
  enrichment: verdictSchema,
  final: verdictSchema,
  rule_ids: z.array(enrichmentRuleSchema),
  rules: verdictSchema,
  tamper: verdictSchema,
});

export type LookupStatus = z.infer<typeof lookupStatusSchema>;
export type NvdFact = z.infer<typeof nvdFactSchema>;
export type KevFact = z.infer<typeof kevFactSchema>;
export type EpssFact = z.infer<typeof epssFactSchema>;
export type CveEnrichment = z.infer<typeof cveEnrichmentSchema>;
export type EnrichmentRule = z.infer<typeof enrichmentRuleSchema>;
export type EnrichLine = z.infer<typeof enrichLineSchema>;

export function emptyNvd(status: LookupStatus): NvdFact {
  return {
    cvss_score: null,
    cvss_severity: null,
    cvss_vector: null,
    cvss_version: null,
    description: null,
    last_modified: null,
    published: null,
    status,
    vuln_status: null,
  };
}

export function emptyKev(status: LookupStatus, inKev: boolean | null): KevFact {
  return {
    date_added: null,
    due_date: null,
    in_kev: inKev,
    known_ransomware_campaign_use: null,
    product: null,
    required_action: null,
    status,
    vendor_project: null,
    vulnerability_name: null,
  };
}

export function emptyEpss(status: LookupStatus): EpssFact {
  return {
    date: null,
    epss: null,
    percentile: null,
    status,
  };
}
