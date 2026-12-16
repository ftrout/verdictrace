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
