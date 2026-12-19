import type { BuiltCase } from "../group/cases.js";
import type { Alert } from "../schema/alert.js";
import { compareText } from "../stable-json.js";
import { lookupTechnique, type AttackTactic } from "./catalog.js";
import { MAX_TECHNIQUES_PER_CASE } from "./config.js";
import { extractAttackIdsFromAlert, type AttackId } from "./ids.js";
import {
  mappedTechniqueSchema,
  type AttackRuleId,
  type MappedTechnique,
  type MatchSource,
} from "./schema.js";
import { canonicalize, KEYWORD_CONTROL_PLACEHOLDER } from "./text.js";

type SignatureRule = {
  id: AttackRuleId;
  match: (text: string) => boolean;
  techniqueId: AttackId;
};

const POWERSHELL_PATTERN = /\bpowershell\b/i;
const CMD_PATTERN = /\b(?:cmd\.exe|windows command shell)\b/i;
const DNS_PATTERN = /\bdns\b/i;
const C2_PATTERN = /\b(?:beacon|c2|command[\s-]+and[\s-]+control)\b/i;
const BEACON_PATTERN = /\bbeacon\b/i;
const TUNNEL_PATTERN = /\btunnel\b/i;
const PROXY_PATTERN = /\bproxy\b/i;
const RDP_PATTERN = /\b(?:rdp|remote desktop)\b/i;
const SMB_PATTERN = /\b(?:smb|admin(?:istrative)? shares?|windows admin shares)\b/i;
const REMOTE_SERVICE_PATTERN = /\bremote services?\b/i;
const SCAN_PATTERN = /\b(?:scan|sweep|scanner)\b/i;
const EXPLOIT_PATTERN = /\b(?:exploit|overflow)\b/i;
const ET_EXPLOIT_PATTERN = /\bet\s+exploit\b/i;
const MALWARE_PATTERN = /\b(?:trojan|malware)\b/i;
const ET_MALWARE_PATTERN = /\bet\s+malware\b/i;
const TOOL_TRANSFER_PATTERN = /\b(?:ingress tool transfer|tool transfer)\b/i;
const INJECTION_PATTERN = /\bprocess injection\b/i;
const CREDENTIAL_PATTERN = /\b(?:credential dump(?:ing)?|lsass|mimikatz|os credential dumping)\b/i;
const SERVICE_PATTERN = /\b(?:windows service|new service)\b/i;

function dnsC2(text: string): boolean {
  return DNS_PATTERN.test(text) && C2_PATTERN.test(text);
}

const SIGNATURE_RULES: readonly SignatureRule[] = [
  {
    id: "powershell-execution",
    match: (text) => POWERSHELL_PATTERN.test(text),
    techniqueId: "T1059.001",
  },
  { id: "cmd-execution", match: (text) => CMD_PATTERN.test(text), techniqueId: "T1059.003" },
  { id: "dns-application-layer", match: dnsC2, techniqueId: "T1071.004" },
  {
    id: "application-layer-beacon",
    match: (text) => BEACON_PATTERN.test(text),
    techniqueId: "T1071",
  },
  { id: "protocol-tunneling", match: (text) => TUNNEL_PATTERN.test(text), techniqueId: "T1572" },
  { id: "proxy-c2", match: (text) => PROXY_PATTERN.test(text), techniqueId: "T1090" },
  { id: "rdp-remote-service", match: (text) => RDP_PATTERN.test(text), techniqueId: "T1021.001" },
  { id: "smb-admin-shares", match: (text) => SMB_PATTERN.test(text), techniqueId: "T1021.002" },
  {
    id: "remote-services",
    match: (text) => REMOTE_SERVICE_PATTERN.test(text),
    techniqueId: "T1021",
  },
  {
    id: "network-service-discovery",
    match: (text) => SCAN_PATTERN.test(text),
    techniqueId: "T1046",
  },
  { id: "active-scanning", match: (text) => SCAN_PATTERN.test(text), techniqueId: "T1595" },
  {
    id: "exploit-public-facing",
    match: (text) => EXPLOIT_PATTERN.test(text) || ET_EXPLOIT_PATTERN.test(text),
    techniqueId: "T1190",
  },
  {
    id: "user-execution",
    match: (text) => MALWARE_PATTERN.test(text) || ET_MALWARE_PATTERN.test(text),
    techniqueId: "T1204",
  },
  {
    id: "ingress-tool-transfer",
    match: (text) => TOOL_TRANSFER_PATTERN.test(text),
    techniqueId: "T1105",
  },
  { id: "process-injection", match: (text) => INJECTION_PATTERN.test(text), techniqueId: "T1055" },
  {
    id: "credential-dumping",
    match: (text) => CREDENTIAL_PATTERN.test(text),
    techniqueId: "T1003",
  },
  { id: "windows-service", match: (text) => SERVICE_PATTERN.test(text), techniqueId: "T1543.003" },
];

type Accrued = {
  alertIds: Set<string>;
  ruleIds: Set<AttackRuleId>;
  sources: Set<MatchSource>;
  techniqueId: AttackId;
};

function keywordFields(alert: Alert): string[] {
  const fields: string[] = [];
  if (alert.signature !== null) {
    fields.push(canonicalize(alert.signature, KEYWORD_CONTROL_PLACEHOLDER));
  }
  if (alert.rule !== null) {
    fields.push(canonicalize(alert.rule, KEYWORD_CONTROL_PLACEHOLDER));
  }
  return fields;
}

function accrue(
  byId: Map<AttackId, Accrued>,
  techniqueId: AttackId,
  alertId: string,
  source: MatchSource,
  ruleId: AttackRuleId,
): void {
  const existing = byId.get(techniqueId);
  if (existing === undefined) {
    byId.set(techniqueId, {
      alertIds: new Set([alertId]),
      ruleIds: new Set([ruleId]),
      sources: new Set([source]),
      techniqueId,
    });
    return;
  }
  existing.alertIds.add(alertId);
  existing.ruleIds.add(ruleId);
  existing.sources.add(source);
}

function toMapped(item: Accrued, caseAlertIds: ReadonlySet<string>): MappedTechnique {
  const catalog = lookupTechnique(item.techniqueId);
  const evidence = [...item.alertIds].filter((id) => caseAlertIds.has(id)).sort(compareText);
  return mappedTechniqueSchema.parse({
    catalog_status: catalog === undefined ? "unknown" : "known",
    evidence_alert_ids: evidence,
    match_sources: [...item.sources].sort(compareText),
    matched_rule_ids: [...item.ruleIds].sort(compareText),
    name: catalog?.name ?? null,
    tactics: catalog === undefined ? [] : catalog.tactics,
    technique_id: item.techniqueId,
    url: catalog?.url ?? null,
  });
}

export type AttackMapping = {
  attack_rule_ids: AttackRuleId[];
  tactics: AttackTactic[];
  techniques: MappedTechnique[];
};

export function mapAttackAlerts(alerts: readonly Alert[]): AttackMapping {
  const caseAlertIds = new Set(alerts.map((alert) => alert.id));
  const byId = new Map<AttackId, Accrued>();

  for (const alert of alerts) {
    for (const techniqueId of extractAttackIdsFromAlert(alert)) {
      accrue(byId, techniqueId, alert.id, "explicit_id", "explicit-id");
    }
    for (const field of keywordFields(alert)) {
      for (const rule of SIGNATURE_RULES) {
        if (rule.match(field)) {
          accrue(byId, rule.techniqueId, alert.id, "signature_rule", rule.id);
        }
      }
    }
  }

  const techniques = [...byId.values()]
    .map((item) => toMapped(item, caseAlertIds))
    .filter((item) => item.evidence_alert_ids.length > 0)
    .sort((left, right) => compareText(left.technique_id, right.technique_id))
    .slice(0, MAX_TECHNIQUES_PER_CASE);

  const tacticById = new Map<string, AttackTactic>();
  const ruleIds = new Set<AttackRuleId>();
  for (const technique of techniques) {
    for (const tactic of technique.tactics) {
      tacticById.set(tactic.id, tactic);
    }
    for (const ruleId of technique.matched_rule_ids) {
      ruleIds.add(ruleId);
    }
  }

  return {
    attack_rule_ids: [...ruleIds].sort(compareText),
    tactics: [...tacticById.values()].sort((left, right) => compareText(left.id, right.id)),
    techniques,
  };
}

export function mapAttackCase(item: BuiltCase): AttackMapping {
  return mapAttackAlerts(item.alerts);
}
