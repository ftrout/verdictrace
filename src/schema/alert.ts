import { z } from "zod";

export const SEVERITIES = ["informational", "low", "medium", "high", "critical"] as const;

export const severitySchema = z.enum(SEVERITIES);

export const ipSchema = z.union([z.ipv4(), z.ipv6()]);

export const provenanceSchema = z.strictObject({
  source_file: z.string().min(1),
  line: z.number().int().positive(),
});

// Grouping and the rules-only baseline live in src/group and src/baseline.
// The decision schema is src/schema/decision.ts. A baseline proposal is not that
// decision and never closes a case. No model client is wired from this schema.
export const alertSchema = z
  .strictObject({
    id: z.string().min(1),
    source: z.enum(["suricata", "sysmon"]),
    timestamp: z.iso.datetime(),
    host: z.string().min(1).nullable(),
    user: z.string().min(1).nullable(),
    src_ip: ipSchema.nullable(),
    dest_ip: ipSchema.nullable(),
    signature: z.string().min(1).nullable(),
    rule: z.string().min(1).nullable(),
    severity: severitySchema,
    raw: z.record(z.string(), z.unknown()),
    provenance: provenanceSchema,
  })
  .refine(
    (alert) => alert.signature !== null || alert.rule !== null,
    "signature or rule is required",
  );

export type Severity = z.infer<typeof severitySchema>;
export type Provenance = z.infer<typeof provenanceSchema>;
export type Alert = z.infer<typeof alertSchema>;
