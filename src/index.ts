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

export { LoaderIoError, loadJsonl, loadJsonlFile } from "./load/jsonl.js";

export {
  normalizeRawRecord,
  type LoadBatch,
  type NormalizeResult,
  type RejectedRecord,
} from "./load/normalize.js";

export { runCli, type CliIo } from "./cli.js";
