import { z } from "zod";

import { verdictSchema } from "../baseline/rules.js";
import { caseViewSchema } from "../group/cases.js";
import { attackIdSchema } from "./ids.js";
import { tacticSchema } from "./catalog.js";

export const CATALOG_STATUSES = ["known", "unknown"] as const;

export const catalogStatusSchema = z.enum(CATALOG_STATUSES);

export const MATCH_SOURCES = ["explicit_id", "signature_rule"] as const;

export const matchSourceSchema = z.enum(MATCH_SOURCES);

export const ATTACK_RULE_IDS = [
  "active-scanning",
  "application-layer-beacon",
  "cmd-execution",
  "credential-dumping",
  "dns-application-layer",
  "exploit-public-facing",
  "explicit-id",
  "ingress-tool-transfer",
  "network-service-discovery",
  "powershell-execution",
  "process-injection",
  "protocol-tunneling",
  "proxy-c2",
  "rdp-remote-service",
  "remote-services",
  "smb-admin-shares",
  "user-execution",
  "windows-service",
] as const;

export const attackRuleIdSchema = z.enum(ATTACK_RULE_IDS);

export const mappedTechniqueSchema = z
  .strictObject({
    catalog_status: catalogStatusSchema,
    evidence_alert_ids: z.array(z.string().min(1)).min(1),
    match_sources: z.array(matchSourceSchema).min(1),
    matched_rule_ids: z.array(attackRuleIdSchema).min(1),
    name: z.string().min(1).nullable(),
    tactics: z.array(tacticSchema),
    technique_id: attackIdSchema,
    url: z
      .string()
      .regex(/^https:\/\/attack\.mitre\.org\/techniques\/T\d{4}(?:\/\d{3})?$/)
      .nullable(),
  })
  .refine(
    (value) =>
      value.catalog_status === "known"
        ? value.name !== null && value.url !== null && value.tactics.length > 0
        : value.name === null && value.url === null && value.tactics.length === 0,
    "known techniques carry catalog facts; unknown techniques do not invent them",
  );

export const ATTACK_POLICY_SOURCES = ["attack", "rules", "tamper"] as const;

export const attackPolicySourceSchema = z.enum(ATTACK_POLICY_SOURCES);

export const attackLineSchema = z.strictObject({
  attack: verdictSchema,
  attack_rule_ids: z.array(attackRuleIdSchema),
  auto_close: z.literal(false),
  case: caseViewSchema,
  decided_by: attackPolicySourceSchema,
  final: verdictSchema,
  rules: verdictSchema,
  tactics: z.array(tacticSchema),
  tamper: verdictSchema,
  techniques: z.array(mappedTechniqueSchema),
});

export type CatalogStatus = z.infer<typeof catalogStatusSchema>;
export type MatchSource = z.infer<typeof matchSourceSchema>;
export type AttackRuleId = z.infer<typeof attackRuleIdSchema>;
export type MappedTechnique = z.infer<typeof mappedTechniqueSchema>;
export type AttackPolicySource = z.infer<typeof attackPolicySourceSchema>;
export type AttackLine = z.infer<typeof attackLineSchema>;
