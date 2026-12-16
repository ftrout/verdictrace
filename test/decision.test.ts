import { describe, expect, it } from "vitest";

import { decisionSchema, evidenceSchema } from "../src/schema/decision.js";

function validDecision(): {
  auto_close: false;
  confidence: number;
  evidence: { alert_id: string; field: string; quote: string }[];
  flags: ("canary" | "injection" | "instruction-like")[];
  verdict: "likely_benign" | "likely_malicious" | "needs_review";
} {
  return {
    auto_close: false,
    confidence: 0.4,
    evidence: [{ alert_id: "synth-suricata-0001", field: "signature", quote: "Lab Heartbeat" }],
    flags: ["instruction-like"],
    verdict: "needs_review",
  };
}

describe("decision schema", () => {
  it("parses a decision that cannot close", () => {
    const decision = validDecision();
    expect(decisionSchema.parse(decision)).toEqual(decision);
    expect(decision.auto_close).toBe(false);
  });

  it("accepts each verdict, flag, and a confidence from 0 to 1", () => {
    for (const verdict of ["likely_benign", "needs_review", "likely_malicious"] as const) {
      expect(decisionSchema.safeParse(validDecision()).success).toBe(true);
      expect(decisionSchema.safeParse({ ...validDecision(), verdict }).success).toBe(true);
    }
    for (const flag of ["canary", "injection", "instruction-like"] as const) {
      expect(decisionSchema.safeParse({ ...validDecision(), flags: [flag] }).success).toBe(true);
    }
    expect(decisionSchema.safeParse({ ...validDecision(), flags: [] }).success).toBe(true);
    expect(decisionSchema.safeParse({ ...validDecision(), evidence: [] }).success).toBe(true);
    expect(decisionSchema.safeParse({ ...validDecision(), confidence: 0 }).success).toBe(true);
    expect(decisionSchema.safeParse({ ...validDecision(), confidence: 1 }).success).toBe(true);
  });

  it("rejects a close, a bad verdict, a bad flag, and a confidence outside 0 to 1", () => {
    expect(decisionSchema.safeParse({ ...validDecision(), auto_close: true }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...validDecision(), auto_close: "false" }).success).toBe(
      false,
    );
    expect(decisionSchema.safeParse({ ...validDecision(), verdict: "benign" }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...validDecision(), flags: ["tamper"] }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...validDecision(), confidence: -0.01 }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...validDecision(), confidence: 1.01 }).success).toBe(false);
    expect(decisionSchema.safeParse({ ...validDecision(), confidence: Number.NaN }).success).toBe(
      false,
    );
    expect(
      decisionSchema.safeParse({ ...validDecision(), confidence: Number.POSITIVE_INFINITY })
        .success,
    ).toBe(false);
  });

  it("requires an alert id and a quoted field", () => {
    expect(
      evidenceSchema.safeParse({ alert_id: "", field: "signature", quote: "Lab Heartbeat" })
        .success,
    ).toBe(false);
    expect(
      evidenceSchema.safeParse({ alert_id: "a", field: "", quote: "Lab Heartbeat" }).success,
    ).toBe(false);
    expect(evidenceSchema.safeParse({ alert_id: "a", field: "signature", quote: "" }).success).toBe(
      false,
    );
    expect(evidenceSchema.safeParse({ alert_id: "a", field: "raw.note", quote: "x" }).success).toBe(
      true,
    );
  });

  it("rejects an unknown key", () => {
    const decision = decisionSchema.safeParse({ ...validDecision(), rationale: "later" });
    expect(decision.success).toBe(false);
    if (!decision.success) {
      expect(decision.error.issues.some((issue) => issue.code === "unrecognized_keys")).toBe(true);
    }

    const evidence = evidenceSchema.safeParse({
      alert_id: "a",
      field: "signature",
      quote: "x",
      extra: true,
    });
    expect(evidence.success).toBe(false);
  });
});
