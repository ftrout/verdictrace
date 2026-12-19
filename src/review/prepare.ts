import { proposeCase, type Verdict } from "../baseline/rules.js";
import { attackCase } from "../attack/command.js";
import { groupBatch, readAlerts, readText, type CliIo } from "../cli-shared.js";
import { enrichCase } from "../enrich/command.js";
import { extractCvesFromAlerts, type CveId } from "../enrich/cve.js";
import { EnrichFixtureError, lookupCves } from "../enrich/lookup.js";
import type { CveEnrichment } from "../enrich/schema.js";
import type { BuiltCase } from "../group/cases.js";
import { caseViewSchema } from "../group/cases.js";
import type { LoadBatch } from "../load/normalize.js";
import { guardCase } from "../guardrails/command.js";
import { redactStructured } from "../guardrails/redact.js";
import { flagsFromRuleIds } from "../policy/decide.js";
import { policy, VERDICT_RANK } from "../policy/engine.js";
import { isRecord } from "../shared.js";
import { casePayload } from "../triage/prompt.js";
import type { TriageLine } from "../triage/client.js";
import { loadTriageLines, recordedCalls } from "../triage/compare.js";
import {
  reviewBundleSchema,
  reviewCaseSchema,
  reviewTriageSchema,
  type ReviewBundle,
  type ReviewCase,
  type ReviewPolicySource,
  type ReviewSummary,
  type ReviewTriage,
} from "./schema.js";

export class ReviewPrepareError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReviewPrepareError";
  }
}

function raise(
  current: Verdict,
  candidate: Verdict,
  source: ReviewPolicySource,
  decidedBy: ReviewPolicySource,
): { decidedBy: ReviewPolicySource; verdict: Verdict } {
  if (VERDICT_RANK[candidate] > VERDICT_RANK[current]) {
    return { decidedBy: source, verdict: candidate };
  }
  return { decidedBy, verdict: current };
}

function startedBy(source: string): ReviewPolicySource {
  if (source === "tamper") {
    return "tamper";
  }
  return "rules";
}

function asTriage(line: TriageLine): ReviewTriage {
  return reviewTriageSchema.parse({
    attempts: line.attempts,
    auto_close: line.auto_close,
    case_key: line.case_key,
    cost_usd: line.cost_usd,
    decided_by: line.decided_by,
    final: line.final,
    injection_suspected: line.injection_suspected,
    input_tokens: line.input_tokens,
    latency_ms: line.latency_ms,
    llm: line.llm,
    model: line.model,
    output_tokens: line.output_tokens,
    reason: line.reason,
    reasoning_tokens: line.reasoning_tokens,
    rules: line.rules,
    schema_valid: line.schema_valid,
  });
}

function redactedView(item: BuiltCase): { alerts: unknown[]; caseView: ReviewCase["case"] } {
  const payload = casePayload(item);
  const redacted = redactStructured({
    alerts: payload.alerts ?? [],
    case: item.view,
    case_key: item.view.key,
  }).value;
  if (!isRecord(redacted)) {
    throw new ReviewPrepareError("redacted case view is not an object");
  }
  const parsedCase = caseViewSchema.safeParse(redacted.case);
  if (!parsedCase.success) {
    throw new ReviewPrepareError("redacted case view failed validation");
  }
  const alerts = Array.isArray(redacted.alerts) ? redacted.alerts : [];
  return {
    alerts,
    caseView: parsedCase.data,
  };
}

export function summarizeReview(
  cases: readonly ReviewCase[],
  reviewedKeys: ReadonlySet<string>,
): ReviewSummary {
  const byFinal = { likely_benign: 0, likely_malicious: 0, needs_review: 0 };
  let flagged = 0;
  let reviewed = 0;
  for (const item of cases) {
    byFinal[item.final] += 1;
    if (item.flagged) {
      flagged += 1;
    }
    if (reviewedKeys.has(item.case_key)) {
      reviewed += 1;
    }
  }
  return {
    by_final: byFinal,
    flagged,
    reviewed,
    total: cases.length,
    unreviewed: cases.length - reviewed,
  };
}

export function reviewCase(
  item: BuiltCase,
  facts: ReadonlyMap<CveId, CveEnrichment>,
  triage: TriageLine | undefined,
): ReviewCase {
  const proposal = proposeCase(item);
  const flags = flagsFromRuleIds(proposal.rule_ids);
  const base = policy(proposal.verdict, flags);
  const enrich = enrichCase(item, facts);
  const attack = attackCase(item);
  const guard = guardCase(item, facts, { redact: true });
  const view = redactedView(item);
  const triageLine = triage === undefined ? null : asTriage(triage);
  const llm = triageLine?.llm ?? null;

  let final = base.final;
  let decidedBy = startedBy(base.decided_by);
  const afterGuard = raise(final, guard.guard_floor, "guard", decidedBy);
  final = afterGuard.verdict;
  decidedBy = afterGuard.decidedBy;
  const afterEnrich = raise(final, enrich.enrichment, "enrichment", decidedBy);
  final = afterEnrich.verdict;
  decidedBy = afterEnrich.decidedBy;
  const afterAttack = raise(final, attack.attack, "attack", decidedBy);
  final = afterAttack.verdict;
  decidedBy = afterAttack.decidedBy;
  if (llm !== null) {
    const afterLlm = raise(final, llm, "llm", decidedBy);
    final = afterLlm.verdict;
    decidedBy = afterLlm.decidedBy;
  }

  const flagged =
    guard.injection.detected ||
    guard.redaction.secrets > 0 ||
    guard.redaction.pii > 0 ||
    guard.invariant_violations.length > 0;

  return reviewCaseSchema.parse({
    alerts: view.alerts,
    attack: attack.attack,
    auto_close: false,
    case: view.caseView,
    case_key: item.view.key,
    cves: enrich.cves,
    decided_by: decidedBy,
    enrichment: enrich.enrichment,
    final,
    flagged,
    guard_floor: guard.guard_floor,
    injection: guard.injection,
    invariant_violations: guard.invariant_violations,
    llm,
    redaction: guard.redaction,
    rules: base.rules,
    tactics: attack.tactics,
    tamper: base.tamper,
    techniques: attack.techniques,
    triage: triageLine,
  });
}

export async function prepareReviewCases(
  cases: readonly BuiltCase[],
  triageLines: readonly TriageLine[] = [],
): Promise<ReviewCase[]> {
  const ids = cases.flatMap((item) => extractCvesFromAlerts(item.alerts));
  let facts: Map<CveId, CveEnrichment>;
  try {
    facts = await lookupCves(ids, "fixture");
  } catch (error) {
    if (error instanceof EnrichFixtureError) {
      throw new ReviewPrepareError("cannot read enrichment fixtures");
    }
    throw error;
  }
  const byKey = new Map<string, TriageLine>();
  for (const line of triageLines) {
    byKey.set(line.case_key, line);
  }
  return cases.map((item) => reviewCase(item, facts, byKey.get(item.view.key)));
}

export function bundleFromCases(
  cases: readonly ReviewCase[],
  reviewedKeys: ReadonlySet<string> = new Set(),
): ReviewBundle {
  return reviewBundleSchema.parse({
    cases: [...cases],
    summary: summarizeReview(cases, reviewedKeys),
  });
}

export type LoadedReview = {
  batch: LoadBatch;
  bundle: ReviewBundle;
  rejected: number;
};

export async function loadReviewBundle(
  io: CliIo,
  filePath: string,
  windowMinutes: number,
  triagePath: string | undefined,
): Promise<LoadedReview | number> {
  const batch = await readAlerts(io, filePath);
  if (typeof batch === "number") {
    return batch;
  }
  const grouped = groupBatch(io, batch, windowMinutes);
  if (typeof grouped === "number") {
    return grouped;
  }

  let triageLines: TriageLine[] = [];
  if (triagePath !== undefined) {
    const triageText = await readText(io, triagePath);
    if (typeof triageText === "number") {
      return triageText;
    }
    const saved = loadTriageLines(triageText);
    if (!saved.ok) {
      for (const message of saved.messages) {
        io.stderr(`${message}\n`);
      }
      return 1;
    }
    const calls = recordedCalls(saved.lines);
    if (calls === undefined) {
      io.stderr("saved triage file call count is inconsistent. No model call was made.\n");
      return 1;
    }
    triageLines = saved.lines;
  }

  try {
    const cases = await prepareReviewCases(grouped, triageLines);
    return { batch, bundle: bundleFromCases(cases), rejected: batch.rejected.length };
  } catch (error) {
    if (error instanceof ReviewPrepareError) {
      io.stderr(`${error.message}\n`);
      return 1;
    }
    throw error;
  }
}
