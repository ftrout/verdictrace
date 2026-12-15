import { describe, expect, it } from "vitest";

import { alertSchema, type Alert } from "../src/schema/alert.js";

const provenance = { source_file: "fixtures/sample.jsonl", line: 1 };

function validAlert(overrides: Partial<Alert> = {}): Alert {
  return {
    id: "synth-suricata-0001",
    source: "suricata",
    timestamp: "2024-06-01T12:00:00.000Z",
    host: "sensor-lab-01.example.test",
    user: null,
    src_ip: "192.0.2.10",
    dest_ip: "203.0.113.8",
    signature: "SYNTHETIC ET POLICY Lab DNS Beacon",
    rule: null,
    severity: "high",
    raw: { event_type: "alert" },
    provenance,
    ...overrides,
  };
}

describe("alert schema", () => {
  it("parses a valid alert and preserves the raw map", () => {
    const alert = validAlert({
      raw: {
        alert: { signature: "SYNTHETIC ET POLICY Lab DNS Beacon", severity: 1 },
        flow_id: 10001,
      },
    });
    expect(alertSchema.parse(alert)).toEqual(alert);
  });

  it("accepts a rule when signature is null", () => {
    const alert = validAlert({
      source: "sysmon",
      signature: null,
      rule: "technique_id=T1021,technique_name=Remote Services",
      severity: "medium",
    });
    expect(alertSchema.parse(alert).rule).toBe(alert.rule);
  });

  it("accepts a signature when rule is null", () => {
    expect(alertSchema.parse(validAlert()).signature).toBe("SYNTHETIC ET POLICY Lab DNS Beacon");
  });

  it("rejects an alert with neither signature nor rule", () => {
    const parsed = alertSchema.safeParse(validAlert({ signature: null, rule: null }));
    expect(parsed.success).toBe(false);
    if (!parsed.success) {
      expect(
        parsed.error.issues.some((issue) => issue.message === "signature or rule is required"),
      ).toBe(true);
    }
  });

  it("rejects a timestamp that is not ISO-8601", () => {
    const parsed = alertSchema.safeParse(validAlert({ timestamp: "2024-06-01 12:00:00" }));
    expect(parsed.success).toBe(false);
  });

  it("rejects an unknown severity", () => {
    const parsed = alertSchema.safeParse({ ...validAlert(), severity: "urgent" });
    expect(parsed.success).toBe(false);
  });

  it("rejects a missing id", () => {
    const { id, ...withoutId } = validAlert();
    expect(id).toBe("synth-suricata-0001");
    const parsed = alertSchema.safeParse(withoutId);
    expect(parsed.success).toBe(false);
  });

  it("rejects provenance with a non-positive line", () => {
    const parsed = alertSchema.safeParse(
      validAlert({ provenance: { source_file: "a.jsonl", line: 0 } }),
    );
    expect(parsed.success).toBe(false);
  });

  it("rejects an empty source file in provenance", () => {
    const parsed = alertSchema.safeParse(validAlert({ provenance: { source_file: "", line: 2 } }));
    expect(parsed.success).toBe(false);
  });

  it("rejects an unknown key", () => {
    const alert = alertSchema.safeParse({ ...validAlert(), extra: true });
    expect(alert.success).toBe(false);
    if (!alert.success) {
      expect(alert.error.issues.some((issue) => issue.code === "unrecognized_keys")).toBe(true);
    }

    const provenance = alertSchema.safeParse({
      ...validAlert(),
      provenance: { source_file: "a.jsonl", line: 1, extra: true },
    });
    expect(provenance.success).toBe(false);
  });

  it("rejects a source other than suricata or sysmon", () => {
    const parsed = alertSchema.safeParse({ ...validAlert(), source: "zeek" });
    expect(parsed.success).toBe(false);
  });

  it("rejects an IP that is not IPv4 or IPv6", () => {
    expect(alertSchema.safeParse({ ...validAlert(), src_ip: "not-an-ip" }).success).toBe(false);
    expect(alertSchema.safeParse({ ...validAlert(), dest_ip: "999.1.1.1" }).success).toBe(false);
    expect(alertSchema.safeParse({ ...validAlert(), src_ip: null, dest_ip: null }).success).toBe(
      true,
    );
  });
});
