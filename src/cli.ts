import { parseArgs, type ParseArgsOptionsConfig } from "node:util";

import { proposeBaseline, proposeCase } from "./baseline/rules.js";
import { formatScoreReport, scoreProposals } from "./baseline/score.js";
import {
  groupBatch,
  readAlerts,
  readScoringInputs,
  writeRejections,
  type CliIo,
} from "./cli-shared.js";
import { executeAttack, type AttackCommand } from "./attack/command.js";
import { executeEnrich, type EnrichCommand } from "./enrich/command.js";
import { executeGuard, type GuardCommand } from "./guardrails/command.js";
import { DEFAULT_WINDOW_MINUTES, formatGroupSummary, type BuiltCase } from "./group/cases.js";
import { stableStringify } from "./stable-json.js";
import { executeReview, type ReviewCommand } from "./review/command.js";
import { defaultDecisionsPath } from "./review/decisions.js";
import { DEFAULT_REVIEW_PORT } from "./review/server.js";
import {
  executeCompare,
  executeEval,
  executeTriage,
  type EvalCommand,
  type TriageCommand,
} from "./triage/command.js";

export type { CliIo } from "./cli-shared.js";

const USAGE = [
  "Usage: verdictrace <command> [options]",
  "",
  "Commands:",
  "  normalize <file>",
  "  group <file> [--window <minutes>] [--baseline]",
  "  score <file> --labels <file> [--window <minutes>]",
  "  triage <file> [--window <minutes>] [--live] [--api-key-file <path>] [--ledger <path>]",
  "  compare <file> --labels <file> [--from <triage.jsonl>] [--window <minutes>] [--live] [--api-key-file <path>] [--ledger <path>]",
  "  eval <file> --labels <file> [--from <triage.jsonl>] [--window <minutes>]",
  "  enrich <file> [--window <minutes>] [--live]",
  "  attack <file> [--window <minutes>]",
  "  guard <file> [--window <minutes>] [--redact]",
  "  review <file> [--window <minutes>] [--port <port>] [--decisions <path>] [--triage <triage.jsonl>]",
  "",
  "normalize writes one JSON alert per line to stdout, then a summary count on stderr.",
  "group writes one JSON case per line to stdout. The summary (alerts in, cases out, and the reduction) goes to stderr.",
  "score compares baseline verdicts with a labels file and prints a confusion count.",
  "triage writes one JSON line per case to stdout. The summary (tokens, cost, latency) goes to stderr.",
  "Mock mode is the default and does not contact the network. It replays fixtures/mocks/triage-v0.jsonl.",
  "A live call needs both --live and VERDICTRACE_LIVE=1, and a key in VERDICTRACE_XAI_API_KEY or --api-key-file.",
  "compare scores the rules verdict, the raw model verdict, and the final verdict against a labels file.",
  "compare --from <triage.jsonl> scores that saved triage output and does not call the model.",
  "compare --live makes a fresh set of live calls. It runs triage again and does not read a saved file.",
  "eval scores mock triage, or a saved triage file with --from, against a labels file and prints an offline eval card.",
  "eval has no --live flag. It does not contact the network or the xAI API.",
  "eval --from <triage.jsonl> scores that saved triage output and does not call the model or read the ledger.",
  "A mock eval run uses the default ledger path of triage.",
  "enrich writes one JSON line per case to stdout, with NVD, CISA KEV, and FIRST EPSS facts. The summary goes to stderr.",
  "Fixture mode is the default and does not contact the network. It reads fixtures/mocks/nvd-v0.json, kev-v0.json, and epss-v0.json.",
  "A live enrichment lookup needs both --live and VERDICTRACE_ENRICH_LIVE=1. NVD_API_KEY is optional and is sent only as the NVD apiKey header.",
  "attack writes one JSON line per case to stdout, with read-only MITRE ATT&CK techniques from a local catalog. The summary goes to stderr.",
  "ATT&CK mapping is offline. It does not contact attack.mitre.org or the xAI API.",
  "guard writes one JSON line per case to stdout, with injection findings, a redaction summary, and invariant checks. The summary goes to stderr.",
  "guard is offline. --redact includes a redacted case view. It does not contact the network or the xAI API.",
  "review serves a local analyst UI on 127.0.0.1. It runs the offline pipeline, redacts secrets and PII in the case view, and stores decisions on disk.",
  "review --triage <triage.jsonl> attaches a saved triage file and does not call the model. The default port is 4173. Port 0 picks an ephemeral port.",
  "Do not pass --live, --ledger, or --api-key-file together with --from.",
  "A run holds an exclusive lock next to the ledger. A second run exits 1 and makes no call.",
  "Remove a stale lock file by hand after confirming no verdictrace process is running.",
  "An existing ledger that is empty, whitespace, corrupt, inconsistent, or unreadable fails a live run before any call.",
  "Only a missing ledger starts a fresh month. Deleting the ledger resets the local count.",
  "Rejected alert records are written to stderr and do not stop normalize, group, triage, or compare.",
  "A labels file or saved triage file that cannot be parsed exits 1 without a score.",
  "Exit code 0 means the input files were read. Exit code 1 means a file could not be read, a live key was missing, a live run refused the ledger or its lock, an eval regression gate failed, or a timestamp's time bucket falls outside ISO-8601 years 0000-9999.",
  "That timestamp is rejected and not clamped, because clamping would put the alert in a different window.",
  "Exit code 2 means the command line was not understood, --live was set without VERDICTRACE_LIVE=1, or enrich --live was set without VERDICTRACE_ENRICH_LIVE=1.",
  "",
].join("\n");

type ParsedArgs =
  | { kind: "help" }
  | { kind: "usage" }
  | { kind: "normalize"; filePath: string }
  | { kind: "group"; baseline: boolean; filePath: string; windowMinutes: number }
  | { kind: "score"; filePath: string; labelsPath: string; windowMinutes: number }
  | (AttackCommand & { kind: "attack" })
  | (EnrichCommand & { kind: "enrich" })
  | (GuardCommand & { kind: "guard" })
  | (ReviewCommand & { kind: "review" })
  | (EvalCommand & { kind: "eval" })
  | (TriageCommand & { kind: "compare" })
  | (TriageCommand & { kind: "triage" });

const USAGE_ERROR = { kind: "usage" } as const;

type OptionName =
  | "api-key-file"
  | "baseline"
  | "decisions"
  | "from"
  | "labels"
  | "ledger"
  | "live"
  | "port"
  | "redact"
  | "triage"
  | "window";

const FLAGS: ReadonlySet<OptionName> = new Set<OptionName>(["baseline", "live", "redact"]);

type CommandLine = { filePath: string; values: Partial<Record<OptionName, string>> };

// One positional file and the allowed options, each at most once. Rejected:
// an empty argument, an unknown option, a flag with a value, a repeated option,
// a missing or empty value, a separate value that is "-" or starts with "-",
// "--", and a positional that starts with "-". Inline `--labels=-L` is the
// labels file `-L`. Flags map to "".
function parseCommandLine(
  args: readonly string[],
  allowed: readonly OptionName[],
): CommandLine | undefined {
  if (args.some((arg) => arg.length === 0)) {
    return undefined;
  }
  const options: ParseArgsOptionsConfig = {};
  for (const name of allowed) {
    options[name] = { type: FLAGS.has(name) ? "boolean" : "string" };
  }
  let tokens;
  try {
    // strict rejects unknown options, a boolean `--flag=value`, a missing value,
    // and a separate value that looks like an option (`-l`, `-5`). A separate
    // "-" is a value there; the loop below rejects it.
    ({ tokens } = parseArgs({
      allowPositionals: true,
      args: [...args],
      options,
      strict: true,
      tokens: true,
    }));
  } catch {
    return undefined;
  }

  let filePath: string | undefined;
  const values: Partial<Record<OptionName, string>> = {};
  for (const token of tokens) {
    if (token.kind === "option-terminator") {
      return undefined;
    }
    if (token.kind === "positional") {
      if (filePath !== undefined || token.value.startsWith("-")) {
        return undefined;
      }
      filePath = token.value;
      continue;
    }
    const name = token.name as OptionName;
    if (values[name] !== undefined) {
      return undefined;
    }
    if (FLAGS.has(name)) {
      values[name] = "";
      continue;
    }
    const value = token.value;
    if (value === undefined || value.length === 0) {
      return undefined;
    }
    // parseArgs accepts a separate "-" as a value. "-l" and "-5" are already
    // ambiguous. Inline `--labels=-L` keeps the leading dash.
    if (!token.inlineValue && value.startsWith("-")) {
      return undefined;
    }
    values[name] = value;
  }
  if (filePath === undefined) {
    return undefined;
  }
  return { filePath, values };
}

function parseWindowMinutes(text: string | undefined): number | null {
  if (text === undefined) {
    return DEFAULT_WINDOW_MINUTES;
  }
  if (!/^[1-9][0-9]{0,8}$/.test(text)) {
    return null;
  }
  return Number(text);
}

function parsePort(text: string | undefined): number | null {
  if (text === undefined) {
    return DEFAULT_REVIEW_PORT;
  }
  if (!/^(0|[1-9][0-9]{0,4})$/.test(text)) {
    return null;
  }
  const port = Number(text);
  if (port > 65535) {
    return null;
  }
  return port;
}

function parseGroup(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["baseline", "window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  if (line === undefined || windowMinutes === null) {
    return USAGE_ERROR;
  }
  return {
    baseline: line.values.baseline !== undefined,
    filePath: line.filePath,
    kind: "group",
    windowMinutes,
  };
}

function parseScore(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["labels", "window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  const labelsPath = line?.values.labels;
  if (line === undefined || windowMinutes === null || labelsPath === undefined) {
    return USAGE_ERROR;
  }
  return { filePath: line.filePath, kind: "score", labelsPath, windowMinutes };
}

function parseAttack(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  if (line === undefined || windowMinutes === null) {
    return USAGE_ERROR;
  }
  return {
    filePath: line.filePath,
    kind: "attack",
    windowMinutes,
  };
}

function parseGuard(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["redact", "window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  if (line === undefined || windowMinutes === null) {
    return USAGE_ERROR;
  }
  return {
    filePath: line.filePath,
    kind: "guard",
    redact: line.values.redact !== undefined,
    windowMinutes,
  };
}

function parseEnrich(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["live", "window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  if (line === undefined || windowMinutes === null) {
    return USAGE_ERROR;
  }
  return {
    filePath: line.filePath,
    kind: "enrich",
    live: line.values.live !== undefined,
    windowMinutes,
  };
}

function parseReview(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["decisions", "port", "triage", "window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  const port = parsePort(line?.values.port);
  if (line === undefined || windowMinutes === null || port === null) {
    return USAGE_ERROR;
  }
  return {
    decisionsPath: line.values.decisions ?? defaultDecisionsPath(),
    filePath: line.filePath,
    kind: "review",
    port,
    triagePath: line.values.triage,
    windowMinutes,
  };
}

function parseEval(args: readonly string[]): ParsedArgs {
  const line = parseCommandLine(args, ["from", "labels", "window"]);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  const labelsPath = line?.values.labels;
  if (line === undefined || windowMinutes === null || labelsPath === undefined) {
    return USAGE_ERROR;
  }
  return {
    filePath: line.filePath,
    fromPath: line.values.from,
    kind: "eval",
    labelsPath,
    windowMinutes,
  };
}

function parseTriageCommand(args: readonly string[], kind: "compare" | "triage"): ParsedArgs {
  const shared: OptionName[] = ["api-key-file", "ledger", "live", "window"];
  const line = parseCommandLine(args, kind === "compare" ? [...shared, "from", "labels"] : shared);
  const windowMinutes = parseWindowMinutes(line?.values.window);
  if (line === undefined || windowMinutes === null) {
    return USAGE_ERROR;
  }
  const { values } = line;
  const live = values.live !== undefined;
  if (kind === "compare" && values.labels === undefined) {
    return USAGE_ERROR;
  }
  // --from scores a saved file. A flag that only matters for a model call is a mistake there.
  if (
    values.from !== undefined &&
    (live || values["api-key-file"] !== undefined || values.ledger !== undefined)
  ) {
    return USAGE_ERROR;
  }
  return {
    apiKeyFile: values["api-key-file"],
    filePath: line.filePath,
    fromPath: values.from,
    kind,
    labelsPath: values.labels,
    ledgerPath: values.ledger,
    live,
    windowMinutes,
  };
}

function parseArgv(argv: readonly string[]): ParsedArgs {
  if (argv.length === 1 && (argv[0] === "-h" || argv[0] === "--help")) {
    return { kind: "help" };
  }
  const [command, ...rest] = argv;
  switch (command) {
    case "normalize": {
      const filePath = rest[0];
      if (rest.length !== 1 || filePath === undefined || filePath.length === 0) {
        return USAGE_ERROR;
      }
      return { filePath, kind: "normalize" };
    }
    case "group":
      return parseGroup(rest);
    case "score":
      return parseScore(rest);
    case "triage":
    case "compare":
      return parseTriageCommand(rest, command);
    case "eval":
      return parseEval(rest);
    case "enrich":
      return parseEnrich(rest);
    case "attack":
      return parseAttack(rest);
    case "guard":
      return parseGuard(rest);
    case "review":
      return parseReview(rest);
    default:
      return USAGE_ERROR;
  }
}

function serializeCase(item: BuiltCase, baseline: boolean): string {
  if (!baseline) {
    return stableStringify(item.view);
  }
  return stableStringify({
    ...item.view,
    proposal: proposeBaseline(item.alerts),
  });
}

async function runNormalize(filePath: string, io: CliIo): Promise<number> {
  const batch = await readAlerts(io, filePath);
  if (typeof batch === "number") {
    return batch;
  }
  for (const alert of batch.alerts) {
    io.stdout(`${JSON.stringify(alert)}\n`);
  }
  io.stderr(`summary normalized=${batch.alerts.length} rejected=${batch.rejected.length}\n`);
  writeRejections(io, batch);
  return 0;
}

async function runGroup(
  filePath: string,
  windowMinutes: number,
  baseline: boolean,
  io: CliIo,
): Promise<number> {
  const batch = await readAlerts(io, filePath);
  if (typeof batch === "number") {
    return batch;
  }
  const cases = groupBatch(io, batch, windowMinutes);
  if (typeof cases === "number") {
    return cases;
  }
  for (const item of cases) {
    io.stdout(`${serializeCase(item, baseline)}\n`);
  }
  io.stderr(`${formatGroupSummary(batch.alerts.length, cases.length, batch.rejected.length)}\n`);
  writeRejections(io, batch);
  return 0;
}

async function runScore(
  filePath: string,
  labelsPath: string,
  windowMinutes: number,
  io: CliIo,
): Promise<number> {
  const inputs = await readScoringInputs(io, filePath, labelsPath, windowMinutes);
  if (typeof inputs === "number") {
    return inputs;
  }
  const report = scoreProposals(
    inputs.cases.map((item) => ({ key: item.view.key, verdict: proposeCase(item).verdict })),
    inputs.labels,
    inputs.batch.rejected.length,
  );
  for (const line of formatScoreReport(report)) {
    io.stdout(`${line}\n`);
  }
  writeRejections(io, inputs.batch);
  return 0;
}

export async function runCli(
  argv: readonly string[],
  io: CliIo,
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const parsed = parseArgv(argv);
  switch (parsed.kind) {
    case "help":
      io.stdout(USAGE);
      return 0;
    case "usage":
      io.stderr(USAGE);
      return 2;
    case "normalize":
      return runNormalize(parsed.filePath, io);
    case "group":
      return runGroup(parsed.filePath, parsed.windowMinutes, parsed.baseline, io);
    case "score":
      return runScore(parsed.filePath, parsed.labelsPath, parsed.windowMinutes, io);
    case "triage":
      return executeTriage(parsed, io, env);
    case "compare":
      return executeCompare(parsed, io, env);
    case "eval":
      return executeEval(parsed, io);
    case "enrich":
      return executeEnrich(parsed, io, env);
    case "attack":
      return executeAttack(parsed, io);
    case "guard":
      return executeGuard(parsed, io);
    case "review":
      return executeReview(parsed, io);
  }
}
