import { proposeCase, type Verdict } from "../baseline/rules.js";
import { attackCase } from "../attack/command.js";
import { groupBatch, readAlerts, writeRejections, type CliIo } from "../cli-shared.js";
import { enrichCase } from "../enrich/command.js";
import { extractCvesFromAlerts, type CveId } from "../enrich/cve.js";
import { EnrichFixtureError, lookupCves } from "../enrich/lookup.js";
import type { CveEnrichment } from "../enrich/schema.js";
import type { BuiltCase } from "../group/cases.js";
import { flagsFromRuleIds } from "../policy/decide.js";
import { policy, VERDICT_RANK } from "../policy/engine.js";
import { stableStringify } from "../stable-json.js";
import { casePayload } from "../triage/prompt.js";
import { checkCaseGuardrails } from "./enforce.js";
import { scanInjection } from "./injection.js";
import { redactCasePayload, redactStructured } from "./redact.js";
import { guardLineSchema, type GuardLine, type GuardPolicySource } from "./schema.js";

export type GuardCommand = {
  filePath: string;
  redact: boolean;
  windowMinutes: number;
};

function raise(
  current: Verdict,
  candidate: Verdict,
  source: GuardPolicySource,
  decidedBy: GuardPolicySource,
): { decidedBy: GuardPolicySource; verdict: Verdict } {
  if (VERDICT_RANK[candidate] > VERDICT_RANK[current]) {
    return { decidedBy: source, verdict: candidate };
  }
  return { decidedBy, verdict: current };
}

function startedBy(source: string): GuardPolicySource {
  if (source === "tamper") {
    return "tamper";
  }
  return "rules";
}

export function guardCase(
  item: BuiltCase,
  facts: ReadonlyMap<CveId, CveEnrichment>,
  options: { redact?: boolean } = {},
): GuardLine {
  const proposal = proposeCase(item);
  const flags = flagsFromRuleIds(proposal.rule_ids);
  const base = policy(proposal.verdict, flags);
  const injection = scanInjection(item.alerts);
  const payload = casePayload(item);
  const redacted = redactCasePayload(payload);
  const enrich = enrichCase(item, facts);
  const attack = attackCase(item);

  let final = base.final;
  let decidedBy = startedBy(base.decided_by);
  const afterGuard = raise(final, injection.tamper_floor, "guard", decidedBy);
  final = afterGuard.verdict;
  decidedBy = afterGuard.decidedBy;
  const afterEnrich = raise(final, enrich.enrichment, "enrichment", decidedBy);
  final = afterEnrich.verdict;
  decidedBy = afterEnrich.decidedBy;
  const afterAttack = raise(final, attack.attack, "attack", decidedBy);
  final = afterAttack.verdict;
  decidedBy = afterAttack.decidedBy;

  const draft = {
    auto_close: false as const,
    case_key: item.view.key,
    decided_by: decidedBy,
    final,
    guard_floor: injection.tamper_floor,
    injection,
    invariant_violations: [] as GuardLine["invariant_violations"],
    redaction: redacted.findings,
    rules: base.rules,
    tamper: base.tamper,
    ...(options.redact === true
      ? {
          redacted: redactStructured({
            alerts: (redacted.value as { alerts?: unknown }).alerts ?? [],
            case: item.view,
            case_key: item.view.key,
          }).value,
        }
      : {}),
  };

  const report = checkCaseGuardrails(item, {
    attack,
    enrich,
    guard: guardLineSchema.parse({ ...draft, invariant_violations: [] }),
  });

  return guardLineSchema.parse({
    ...draft,
    invariant_violations: report.violations,
  });
}

export function formatGuardSummary(lines: readonly GuardLine[], rejected: number): string {
  let flagged = 0;
  let injection = 0;
  let secrets = 0;
  let pii = 0;
  let violations = 0;
  for (const line of lines) {
    if (line.injection.detected) {
      injection += 1;
    }
    secrets += line.redaction.secrets;
    pii += line.redaction.pii;
    violations += line.invariant_violations.length;
    if (
      line.injection.detected ||
      line.redaction.secrets > 0 ||
      line.redaction.pii > 0 ||
      line.invariant_violations.length > 0
    ) {
      flagged += 1;
    }
  }
  return [
    "summary",
    `cases=${lines.length}`,
    `flagged=${flagged}`,
    `injection=${injection}`,
    `secrets=${secrets}`,
    `pii=${pii}`,
    `violations=${violations}`,
    `rejected=${rejected}`,
  ].join(" ");
}

export async function executeGuard(command: GuardCommand, io: CliIo): Promise<number> {
  const batch = await readAlerts(io, command.filePath);
  if (typeof batch === "number") {
    return batch;
  }
  const cases = groupBatch(io, batch, command.windowMinutes);
  if (typeof cases === "number") {
    return cases;
  }

  const ids = cases.flatMap((item) => extractCvesFromAlerts(item.alerts));
  let facts: Map<CveId, CveEnrichment>;
  try {
    facts = await lookupCves(ids, "fixture");
  } catch (error) {
    if (error instanceof EnrichFixtureError) {
      io.stderr("cannot read enrichment fixtures\n");
      return 1;
    }
    throw error;
  }

  const lines = cases.map((item) => guardCase(item, facts, { redact: command.redact }));
  for (const line of lines) {
    io.stdout(`${stableStringify(line)}\n`);
  }
  io.stderr(`${formatGuardSummary(lines, batch.rejected.length)}\n`);
  writeRejections(io, batch);
  return 0;
}
