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

export {
  INPUT_TICKS_PER_TOKEN,
  INPUT_USD_PER_MILLION,
  MAX_OUTPUT_TOKENS,
  MONTH_CALL_CAP,
  MONTH_COST_USD,
  OUTPUT_TICKS_PER_TOKEN,
  OUTPUT_USD_PER_MILLION,
  REQUEST_TIMEOUT_MS,
  RESPONSES_URL,
  RUN_CALL_CAP,
  RUN_COST_USD,
  TRIAGE_MODEL_ID,
} from "./triage/config.js";

export {
  TRIAGE_REASONS,
  triageCases,
  type TriageBatch,
  type TriageLine,
  type TriageReason,
} from "./triage/client.js";

export { compareTriage, type CompareReport } from "./triage/compare.js";

export {
  CVE_ID_PATTERN,
  cveIdSchema,
  extractCveIds,
  extractCvesFromAlerts,
  parseCveId,
  type CveId,
} from "./enrich/cve.js";

export {
  enrichLineSchema,
  type CveEnrichment,
  type EnrichLine,
  type EpssFact,
  type KevFact,
  type NvdFact,
} from "./enrich/schema.js";

export { lookupCves } from "./enrich/lookup.js";

export { enrichCase, enrichmentSignal } from "./enrich/command.js";

export {
  ATTACK_CATALOG,
  catalogTechniqueSchema,
  lookupTechnique,
  tacticSchema,
  type AttackTactic,
  type CatalogTechnique,
} from "./attack/catalog.js";

export {
  ATTACK_ID_PATTERN,
  attackIdSchema,
  extractAttackIds,
  extractAttackIdsFromAlerts,
  parseAttackId,
  type AttackId,
} from "./attack/ids.js";

export {
  attackLineSchema,
  mappedTechniqueSchema,
  type AttackLine,
  type MappedTechnique,
} from "./attack/schema.js";

export { mapAttackAlerts, mapAttackCase, type AttackMapping } from "./attack/map.js";

export { attackCase, attackFloor, formatAttackSummary } from "./attack/command.js";

export {
  INJECTION_CATEGORIES,
  INJECTION_RULE_IDS,
  REDACTION_CATEGORIES,
  REDACTION_PLACEHOLDERS,
  caseGuardrailReportSchema,
  guardLineSchema,
  injectionFindingSchema,
  redactionResultSchema,
  type CaseGuardrailReport,
  type GuardLine,
  type InjectionFinding,
  type InvariantViolation,
  type RedactionResult,
} from "./guardrails/schema.js";

export {
  containsSensitive,
  containsSensitivePrompt,
  redactCasePayload,
  redactString,
  redactStructured,
  scanSensitive,
} from "./guardrails/redact.js";

export { scanInjection } from "./guardrails/injection.js";

export {
  checkCaseGuardrails,
  verifyVerdictInvariants,
  type PipelineOutputs,
} from "./guardrails/enforce.js";

export { executeGuard, formatGuardSummary, guardCase } from "./guardrails/command.js";

export { buildTriagePrompt } from "./triage/prompt.js";
