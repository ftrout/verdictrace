import { proposeCase, type Verdict } from "../baseline/rules.js";
import { groupBatch, readAlerts, writeRejections, type CliIo } from "../cli-shared.js";
import type { BuiltCase } from "../group/cases.js";
import { flagsFromRuleIds } from "../policy/decide.js";
import { policy, VERDICT_RANK } from "../policy/engine.js";
import { stableStringify } from "../stable-json.js";
import { mapAttackCase } from "./map.js";
import { attackLineSchema, type AttackLine, type AttackPolicySource } from "./schema.js";

export type AttackCommand = {
  filePath: string;
  windowMinutes: number;
};

function raise(
  current: Verdict,
  candidate: Verdict,
  source: AttackPolicySource,
  decidedBy: AttackPolicySource,
): { decidedBy: AttackPolicySource; verdict: Verdict } {
  if (VERDICT_RANK[candidate] > VERDICT_RANK[current]) {
    return { decidedBy: source, verdict: candidate };
  }
  return { decidedBy, verdict: current };
}

// Mapped techniques raise at most to needs_review. They never lower rules or
// tamper, and they never set likely_malicious on their own.
export function attackFloor(techniqueCount: number): Verdict {
  return techniqueCount > 0 ? "needs_review" : "likely_benign";
}

export function attackCase(item: BuiltCase): AttackLine {
  const proposal = proposeCase(item);
  const flags = flagsFromRuleIds(proposal.rule_ids);
  const base = policy(proposal.verdict, flags);
  const mapping = mapAttackCase(item);
  const floor = attackFloor(mapping.techniques.length);
  const startedBy = base.decided_by === "llm" ? "rules" : base.decided_by;
  const raised = raise(base.final, floor, "attack", startedBy);
  return attackLineSchema.parse({
    attack: floor,
    attack_rule_ids: mapping.attack_rule_ids,
    auto_close: false,
    case: item.view,
    decided_by: raised.decidedBy,
    final: raised.verdict,
    rules: base.rules,
    tactics: mapping.tactics,
    tamper: base.tamper,
    techniques: mapping.techniques,
  });
}

export function formatAttackSummary(lines: readonly AttackLine[], rejected: number): string {
  let mappedCases = 0;
  let techniques = 0;
  let tactics = 0;
  let unknownIds = 0;
  for (const line of lines) {
    if (line.techniques.length > 0) {
      mappedCases += 1;
    }
    techniques += line.techniques.length;
    tactics += line.tactics.length;
    unknownIds += line.techniques.filter((item) => item.catalog_status === "unknown").length;
  }
  return [
    "summary",
    `cases=${lines.length}`,
    `mapped_cases=${mappedCases}`,
    `techniques=${techniques}`,
    `tactics=${tactics}`,
    `unknown_ids=${unknownIds}`,
    `rejected=${rejected}`,
  ].join(" ");
}

export async function executeAttack(command: AttackCommand, io: CliIo): Promise<number> {
  const batch = await readAlerts(io, command.filePath);
  if (typeof batch === "number") {
    return batch;
  }
  const cases = groupBatch(io, batch, command.windowMinutes);
  if (typeof cases === "number") {
    return cases;
  }
  const lines = cases.map((item) => attackCase(item));
  for (const line of lines) {
    io.stdout(`${stableStringify(line)}\n`);
  }
  io.stderr(`${formatAttackSummary(lines, batch.rejected.length)}\n`);
  writeRejections(io, batch);
  return 0;
}
