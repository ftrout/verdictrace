import { normalizeOwnedRecord, type LoadBatch } from "./normalize.js";

export type GenerateOptions = {
  count: number;
  seed?: number;
};

const SIGNATURES = [
  "SYNTHETIC ET POLICY Lab DNS Beacon",
  "SYNTHETIC ET SCAN Lab Port Sweep",
  "SYNTHETIC ET INFO Lab Heartbeat",
  "SYNTHETIC ET USER_AGENTS Lab Scanner",
] as const;

const RULES = [
  "technique_id=T1059,technique_name=Command and Scripting Interpreter",
  "technique_id=T1021,technique_name=Remote Services",
  "technique_id=T1071,technique_name=Application Layer Protocol",
] as const;

function createRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let mixed = Math.imul(state ^ (state >>> 15), 1 | state);
    mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed;
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

function pad(value: number): string {
  return String(value).padStart(2, "0");
}

function at<T>(items: readonly T[], index: number): T {
  const value = items[index];
  if (value === undefined) {
    throw new RangeError(`index ${index} is outside 0..${items.length - 1}`);
  }
  return value;
}

export function generateSyntheticRecords(options: GenerateOptions): unknown[] {
  if (!Number.isInteger(options.count) || options.count < 0) {
    throw new RangeError("count must be a non-negative integer");
  }
  const seed = options.seed ?? 1;
  if (!Number.isInteger(seed)) {
    throw new RangeError("seed must be an integer");
  }

  const random = createRng(seed);
  const records: unknown[] = [];

  for (let index = 0; index < options.count; index += 1) {
    const octet = 1 + Math.floor(random() * 200);
    const timestamp = `2024-06-01T${pad(Math.floor(index / 60) % 24)}:${pad(index % 60)}:00.000Z`;
    const id = `synth-gen-${seed}-${index + 1}`;

    if (index % 2 === 0) {
      const severities = [1, 2, 3, 4] as const;
      records.push({
        id,
        timestamp,
        event_type: "alert",
        sourcetype: "suricata",
        host: "sensor-lab-01.example.test",
        src_ip: `192.0.2.${octet}`,
        dest_ip: `203.0.113.${(octet % 254) + 1}`,
        proto: "TCP",
        alert: {
          signature: at(SIGNATURES, index % SIGNATURES.length),
          signature_id: 9_000_000 + index,
          severity: at(severities, Math.floor(index / 2) % severities.length),
        },
      });
      continue;
    }

    const network = index % 4 === 1;
    const levels = [4, 3, 2, 1] as const;
    const record: Record<string, unknown> = {
      id,
      UtcTime: timestamp,
      EventID: network ? 3 : 1,
      sourcetype: "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational",
      Computer: "wrk-lab-02.example.test",
      User: "LAB\\svc-backup",
      Image: "C:\\Windows\\System32\\cmd.exe",
      RuleName: at(RULES, index % RULES.length),
      Level: at(levels, index % levels.length),
    };
    if (network) {
      record.SourceIp = `10.8.0.${octet}`;
      record.DestinationIp = `198.51.100.${(octet % 254) + 1}`;
    }
    records.push(record);
  }

  return records;
}

export function loadGeneratedAlerts(options: GenerateOptions): LoadBatch {
  const alerts: LoadBatch["alerts"] = [];
  const rejected: LoadBatch["rejected"] = [];
  const records = generateSyntheticRecords(options);

  for (let index = 0; index < records.length; index += 1) {
    const line = index + 1;
    // These records were built above and are not shared.
    const result = normalizeOwnedRecord(records[index], { source_file: "synthetic", line });
    if (result.ok) {
      alerts.push(result.alert);
      continue;
    }
    rejected.push({ line, message: `line ${line}: ${result.message}` });
  }

  return { alerts, rejected };
}
