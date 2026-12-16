export {
  SEVERITIES,
  alertSchema,
  provenanceSchema,
  severitySchema,
  type Alert,
  type Provenance,
  type Severity,
} from "./schema/alert.js";

export {
  DECISION_CONFIDENCE,
  DECISION_FLAGS,
  decisionFlagSchema,
  decisionSchema,
  evidenceSchema,
  type Decision,
  type DecisionFlag,
  type Evidence,
} from "./schema/decision.js";

export {
  loadGeneratedAlerts,
  generateSyntheticRecords,
  type GenerateOptions,
} from "./load/generate.js";

export { LoaderIoError, loadJsonl, loadJsonlFile, readUtf8File } from "./load/jsonl.js";

export {
  normalizeRawRecord,
  type LoadBatch,
  type NormalizeResult,
  type RejectedRecord,
} from "./load/normalize.js";

export { stableStringify } from "./stable-json.js";

export {
  DEFAULT_WINDOW_MINUTES,
  caseMemberSchema,
  caseViewSchema,
  formatGroupSummary,
  formatPercent,
  groupAlerts,
  UngroupableTimestampError,
  type BuiltCase,
  type CaseMember,
  type CaseView,
  type GroupOptions,
} from "./group/cases.js";

export {
  VERDICTS,
  proposalSchema,
  proposeBaseline,
  verdictSchema,
  type Proposal,
  type Verdict,
} from "./baseline/rules.js";

export {
  formatScoreReport,
  labelSchema,
  loadLabels,
  scoreProposals,
  type Label,
  type ScoreReport,
} from "./baseline/score.js";

export { runCli, type CliIo } from "./cli.js";

export {
  POLICY_SOURCES,
  policy,
  policyResultSchema,
  policySourceSchema,
  tamperFloor,
  type PolicyResult,
  type PolicySource,
} from "./policy/engine.js";

export {
  caseDecisionSchema,
  decideCase,
  flagsFromRuleIds,
  rulesPlusTamper,
  type CaseDecision,
} from "./policy/decide.js";
