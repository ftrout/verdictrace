import { z } from "zod";

import { compareText } from "../stable-json.js";
import { ATTACK_TECHNIQUE_URL_PREFIX } from "./config.js";

export const tacticSchema = z.strictObject({
  id: z.string().regex(/^TA\d{4}$/),
  name: z.string().min(1),
  shortname: z.string().min(1),
});

export type AttackTactic = z.infer<typeof tacticSchema>;

export const catalogTechniqueSchema = z.strictObject({
  name: z.string().min(1),
  tactics: z.array(tacticSchema).min(1),
  technique_id: z.string().regex(/^T\d{4}(?:\.\d{3})?$/),
  url: z.string().regex(/^https:\/\/attack\.mitre\.org\/techniques\/T\d{4}(?:\/\d{3})?$/),
});

export type CatalogTechnique = z.infer<typeof catalogTechniqueSchema>;

const TACTICS = {
  TA0001: { id: "TA0001", name: "Initial Access", shortname: "initial-access" },
  TA0002: { id: "TA0002", name: "Execution", shortname: "execution" },
  TA0003: { id: "TA0003", name: "Persistence", shortname: "persistence" },
  TA0004: { id: "TA0004", name: "Privilege Escalation", shortname: "privilege-escalation" },
  TA0005: { id: "TA0005", name: "Stealth", shortname: "stealth" },
  TA0006: { id: "TA0006", name: "Credential Access", shortname: "credential-access" },
  TA0007: { id: "TA0007", name: "Discovery", shortname: "discovery" },
  TA0008: { id: "TA0008", name: "Lateral Movement", shortname: "lateral-movement" },
  TA0009: { id: "TA0009", name: "Collection", shortname: "collection" },
  TA0010: { id: "TA0010", name: "Exfiltration", shortname: "exfiltration" },
  TA0011: { id: "TA0011", name: "Command and Control", shortname: "command-and-control" },
  TA0040: { id: "TA0040", name: "Impact", shortname: "impact" },
  TA0042: { id: "TA0042", name: "Resource Development", shortname: "resource-development" },
  TA0043: { id: "TA0043", name: "Reconnaissance", shortname: "reconnaissance" },
  TA0112: { id: "TA0112", name: "Defense Impairment", shortname: "defense-impairment" },
} as const satisfies Record<string, AttackTactic>;

type TacticId = keyof typeof TACTICS;

function techniqueUrl(techniqueId: string): string {
  const [parent, sub] = techniqueId.split(".");
  if (parent === undefined) {
    throw new Error("technique id is empty");
  }
  if (sub === undefined) {
    return `${ATTACK_TECHNIQUE_URL_PREFIX}${parent}`;
  }
  return `${ATTACK_TECHNIQUE_URL_PREFIX}${parent}/${sub}`;
}

function entry(
  techniqueId: string,
  name: string,
  tacticIds: readonly TacticId[],
): CatalogTechnique {
  const tactics = [...tacticIds]
    .map((id) => TACTICS[id])
    .sort((left, right) => compareText(left.id, right.id));
  return catalogTechniqueSchema.parse({
    name,
    tactics,
    technique_id: techniqueId,
    url: techniqueUrl(techniqueId),
  });
}

// Common Suricata/Sysmon SOC techniques plus every id already present in repo
// rules and fixtures. This is a curated subset, not the full Enterprise matrix.
const CATALOG_ENTRIES: readonly CatalogTechnique[] = [
  entry("T1003", "OS Credential Dumping", ["TA0006"]),
  entry("T1003.001", "LSASS Memory", ["TA0006"]),
  entry("T1018", "Remote System Discovery", ["TA0007"]),
  entry("T1021", "Remote Services", ["TA0008"]),
  entry("T1021.001", "Remote Desktop Protocol", ["TA0008"]),
  entry("T1021.002", "SMB/Windows Admin Shares", ["TA0008"]),
  entry("T1021.004", "SSH", ["TA0008"]),
  entry("T1027", "Obfuscated Files or Information", ["TA0005"]),
  entry("T1036", "Masquerading", ["TA0005"]),
  entry("T1040", "Network Sniffing", ["TA0006", "TA0007"]),
  entry("T1041", "Exfiltration Over C2 Channel", ["TA0010"]),
  entry("T1046", "Network Service Discovery", ["TA0007"]),
  entry("T1053", "Scheduled Task/Job", ["TA0002", "TA0003", "TA0004"]),
  entry("T1053.005", "Scheduled Task", ["TA0002", "TA0003", "TA0004"]),
  entry("T1055", "Process Injection", ["TA0004", "TA0005"]),
  entry("T1059", "Command and Scripting Interpreter", ["TA0002"]),
  entry("T1059.001", "PowerShell", ["TA0002"]),
  entry("T1059.003", "Windows Command Shell", ["TA0002"]),
  entry("T1059.004", "Unix Shell", ["TA0002"]),
  entry("T1071", "Application Layer Protocol", ["TA0011"]),
  entry("T1071.001", "Web Protocols", ["TA0011"]),
  entry("T1071.004", "DNS", ["TA0011"]),
  entry("T1078", "Valid Accounts", ["TA0001", "TA0003", "TA0004", "TA0005"]),
  entry("T1082", "System Information Discovery", ["TA0007"]),
  entry("T1083", "File and Directory Discovery", ["TA0007"]),
  entry("T1090", "Proxy", ["TA0011"]),
  entry("T1095", "Non-Application Layer Protocol", ["TA0011"]),
  entry("T1102", "Web Service", ["TA0011"]),
  entry("T1105", "Ingress Tool Transfer", ["TA0011"]),
  entry("T1110", "Brute Force", ["TA0006"]),
  entry("T1133", "External Remote Services", ["TA0001", "TA0003"]),
  entry("T1190", "Exploit Public-Facing Application", ["TA0001"]),
  entry("T1204", "User Execution", ["TA0002"]),
  entry("T1210", "Exploitation of Remote Services", ["TA0008"]),
  entry("T1486", "Data Encrypted for Impact", ["TA0040"]),
  entry("T1543", "Create or Modify System Process", ["TA0003", "TA0004"]),
  entry("T1543.003", "Windows Service", ["TA0003", "TA0004"]),
  entry("T1547", "Boot or Logon Autostart Execution", ["TA0003", "TA0004"]),
  entry("T1547.001", "Registry Run Keys / Startup Folder", ["TA0003", "TA0004"]),
  entry("T1566", "Phishing", ["TA0001"]),
  entry("T1569.002", "Service Execution", ["TA0002"]),
  entry("T1571", "Non-Standard Port", ["TA0011"]),
  entry("T1572", "Protocol Tunneling", ["TA0011"]),
  entry("T1595", "Active Scanning", ["TA0043"]),
  entry("T1595.001", "Scanning IP Blocks", ["TA0043"]),
  entry("T1595.002", "Vulnerability Scanning", ["TA0043"]),
];

const CATALOG = new Map<string, CatalogTechnique>(
  CATALOG_ENTRIES.map((item) => [item.technique_id, item]),
);

export const ATTACK_CATALOG: readonly CatalogTechnique[] = [...CATALOG_ENTRIES].sort(
  (left, right) => compareText(left.technique_id, right.technique_id),
);

export function lookupTechnique(techniqueId: string): CatalogTechnique | undefined {
  return CATALOG.get(techniqueId);
}
