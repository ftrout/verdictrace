import { proposeCase, type Verdict } from "../baseline/rules.js";
import { groupBatch, readAlerts, writeRejections, type CliIo } from "../cli-shared.js";
import type { BuiltCase } from "../group/cases.js";
import { flagsFromRuleIds } from "../policy/decide.js";
import { policy, VERDICT_RANK } from "../policy/engine.js";
import { compareText, stableStringify } from "../stable-json.js";
import { redactSecrets } from "../triage/redact.js";
import { extractCvesFromAlerts, type CveId } from "./cve.js";
import { EnrichFixtureError, lookupCves, type FetchLike } from "./lookup.js";
import {
  enrichLineSchema,
  type CveEnrichment,
  type EnrichLine,
  type EnrichmentRule,
} from "./schema.js";

export type EnrichCommand = {
  filePath: string;
  live: boolean;
  windowMinutes: number;
};

export type EnrichMode = { kind: "fixture" } | { kind: "live"; nvdApiKey: string | undefined };

const EPSS_HIGH = 0.5;

function nvdHigh(fact: CveEnrichment): boolean {
  const severity = fact.nvd.cvss_severity?.toUpperCase();
  return severity === "HIGH" || severity === "CRITICAL";
}

export function enrichmentSignal(cves: readonly CveEnrichment[]): {
  floor: Verdict;
  ruleIds: EnrichmentRule[];
} {
  const ruleIds: EnrichmentRule[] = [];
  if (cves.some((item) => item.kev.in_kev === true)) {
    ruleIds.push("kev-listed");
  }
  if (cves.some(nvdHigh)) {
    ruleIds.push("nvd-high");
  }
  if (cves.some((item) => item.epss.epss !== null && item.epss.epss >= EPSS_HIGH)) {
    ruleIds.push("epss-high");
  }
  ruleIds.sort(compareText);
  let floor: Verdict = "likely_benign";
  if (ruleIds.includes("nvd-high") || ruleIds.includes("epss-high")) {
    floor = "needs_review";
  }
  if (ruleIds.includes("kev-listed")) {
    floor = "likely_malicious";
  }
  return { floor, ruleIds };
}

function raise(
  current: Verdict,
  candidate: Verdict,
  source: EnrichLine["decided_by"],
  decidedBy: EnrichLine["decided_by"],
): { decidedBy: EnrichLine["decided_by"]; verdict: Verdict } {
  if (VERDICT_RANK[candidate] > VERDICT_RANK[current]) {
    return { decidedBy: source, verdict: candidate };
  }
  return { decidedBy, verdict: current };
}

export function enrichCase(item: BuiltCase, facts: ReadonlyMap<CveId, CveEnrichment>): EnrichLine {
  const proposal = proposeCase(item);
  const flags = flagsFromRuleIds(proposal.rule_ids);
  const base = policy(proposal.verdict, flags);
  const ids = extractCvesFromAlerts(item.alerts);
  const cves = ids.map((id) => {
    const fact = facts.get(id);
    if (fact === undefined) {
      throw new Error("enrichment lookup is missing a CVE");
    }
    return fact;
  });
  const signal = enrichmentSignal(cves);
  const startedBy = base.decided_by === "llm" ? "rules" : base.decided_by;
  const raised = raise(base.final, signal.floor, "enrichment", startedBy);
  return enrichLineSchema.parse({
    auto_close: false,
    case: item.view,
    cves,
    decided_by: raised.decidedBy,
    enrichment: signal.floor,
    final: raised.verdict,
    rule_ids: signal.ruleIds,
    rules: base.rules,
    tamper: base.tamper,
  });
}

export function formatEnrichSummary(
  lines: readonly EnrichLine[],
  rejected: number,
  mode: "fixture" | "live",
): string {
  let cves = 0;
  let kev = 0;
  let nvdOk = 0;
  let epssOk = 0;
  let failed = 0;
  for (const line of lines) {
    cves += line.cves.length;
    for (const item of line.cves) {
      if (item.kev.in_kev === true) {
        kev += 1;
      }
      if (item.nvd.status === "ok") {
        nvdOk += 1;
      }
      if (item.epss.status === "ok") {
        epssOk += 1;
      }
      if (
        item.nvd.status === "error" ||
        item.nvd.status === "timeout" ||
        item.kev.status === "error" ||
        item.kev.status === "timeout" ||
        item.epss.status === "error" ||
        item.epss.status === "timeout"
      ) {
        failed += 1;
      }
    }
  }
  return [
    `summary mode=${mode}`,
    `cases=${lines.length}`,
    `cves=${cves}`,
    `kev=${kev}`,
    `nvd_ok=${nvdOk}`,
    `epss_ok=${epssOk}`,
    `failed=${failed}`,
    `rejected=${rejected}`,
  ].join(" ");
}

export function resolveEnrichMode(
  command: EnrichCommand,
  env: NodeJS.ProcessEnv,
  io: CliIo,
): EnrichMode | number {
  if (!command.live) {
    return { kind: "fixture" };
  }
  if (env.VERDICTRACE_ENRICH_LIVE !== "1") {
    io.stderr("live enrichment requires --live and VERDICTRACE_ENRICH_LIVE=1\n");
    return 2;
  }
  const raw = env.NVD_API_KEY;
  const nvdApiKey = typeof raw === "string" && raw.trim().length > 0 ? raw.trim() : undefined;
  return { kind: "live", nvdApiKey };
}

export async function executeEnrich(
  command: EnrichCommand,
  io: CliIo,
  env: NodeJS.ProcessEnv,
  fetchImpl?: FetchLike,
): Promise<number> {
  const mode = resolveEnrichMode(command, env, io);
  if (typeof mode === "number") {
    return mode;
  }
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
    facts = await lookupCves(ids, mode.kind, {
      ...(fetchImpl !== undefined ? { fetchImpl } : {}),
      ...(mode.kind === "live" && mode.nvdApiKey !== undefined
        ? { nvdApiKey: mode.nvdApiKey }
        : {}),
    });
  } catch (error) {
    if (error instanceof EnrichFixtureError) {
      io.stderr("cannot read enrichment fixtures\n");
      return 1;
    }
    const message = error instanceof Error ? error.message : "enrichment failed";
    const known = mode.kind === "live" ? mode.nvdApiKey : undefined;
    io.stderr(`${redactSecrets(message, known)}\n`);
    return 1;
  }

  const lines = cases.map((item) => enrichCase(item, facts));
  for (const line of lines) {
    io.stdout(`${stableStringify(line)}\n`);
  }
  io.stderr(`${formatEnrichSummary(lines, batch.rejected.length, mode.kind)}\n`);
  writeRejections(io, batch);
  return 0;
}
