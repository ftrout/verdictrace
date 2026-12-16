import { proposeBaseline } from "./baseline/rules.js";
import { formatScoreReport, loadLabels, scoreProposals } from "./baseline/score.js";
import { executeCompare, executeTriage, type TriageCommand } from "./triage/command.js";
import {
  DEFAULT_WINDOW_MINUTES,
  formatGroupSummary,
  groupAlerts,
  UngroupableTimestampError,
  type BuiltCase,
} from "./group/cases.js";
import { LoaderIoError, loadJsonlFile, readUtf8File } from "./load/jsonl.js";
import { escapeControlChars, type LoadBatch } from "./load/normalize.js";
import { stableStringify } from "./stable-json.js";

export type CliIo = {
  stdout: (chunk: string) => void;
  stderr: (chunk: string) => void;
};

const USAGE = [
  "Usage: verdictrace <command> [options]",
  "",
  "Commands:",
  "  normalize <file>",
  "  group <file> [--window <minutes>] [--baseline]",
  "  score <file> --labels <file> [--window <minutes>]",
  "  triage <file> [--window <minutes>] [--live] [--api-key-file <path>] [--ledger <path>]",
  "  compare <file> --labels <file> [--from <triage.jsonl>] [--window <minutes>] [--live] [--api-key-file <path>] [--ledger <path>]",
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
  "Do not pass --live, --ledger, or --api-key-file together with --from.",
  "A run holds an exclusive lock next to the ledger. A second run exits 1 and makes no call.",
  "Remove a stale lock file by hand after confirming no verdictrace process is running.",
  "An existing ledger that is empty, whitespace, corrupt, inconsistent, or unreadable fails a live run before any call.",
  "Only a missing ledger starts a fresh month. Deleting the ledger resets the local count.",
  "Rejected alert records are written to stderr and do not stop normalize, group, triage, or compare.",
  "A labels file or saved triage file that cannot be parsed exits 1 without a score.",
  "Exit code 0 means the input files were read. Exit code 1 means a file could not be read, a live key was missing, a live run refused the ledger or its lock, or a timestamp's time bucket falls outside ISO-8601 years 0000-9999.",
  "That timestamp is rejected and not clamped, because clamping would put the alert in a different window.",
  "Exit code 2 means the command line was not understood, or --live was set without VERDICTRACE_LIVE=1.",
  "",
].join("\n");

type ParsedArgs =
  | { kind: "help" }
  | { kind: "usage" }
  | { kind: "normalize"; filePath: string }
  | { kind: "group"; baseline: boolean; filePath: string; windowMinutes: number }
  | { kind: "score"; filePath: string; labelsPath: string; windowMinutes: number }
  | (TriageCommand & { kind: "compare" })
  | (TriageCommand & { kind: "triage" });

function parseWindowMinutes(text: string): number | null {
  if (!/^[1-9][0-9]{0,8}$/.test(text)) {
    return null;
  }
  const value = Number(text);
  if (!Number.isSafeInteger(value)) {
    return null;
  }
  return value;
}

function parseGroup(args: readonly string[]): ParsedArgs {
  let filePath: string | undefined;
  let windowMinutes = DEFAULT_WINDOW_MINUTES;
  let baseline = false;
  let sawWindow = false;
  let sawBaseline = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === undefined || arg.length === 0) {
      return { kind: "usage" };
    }
    if (arg === "--baseline") {
      if (sawBaseline) {
        return { kind: "usage" };
      }
      sawBaseline = true;
      baseline = true;
      continue;
    }
    if (arg.startsWith("--baseline=")) {
      return { kind: "usage" };
    }
    if (arg === "--window" || arg.startsWith("--window=")) {
      if (sawWindow) {
        return { kind: "usage" };
      }
      sawWindow = true;
      const inline = arg.startsWith("--window=") ? arg.slice("--window=".length) : undefined;
      const text = inline ?? args[index + 1];
      if (inline === undefined) {
        index += 1;
      }
      if (text === undefined || text.length === 0 || text.startsWith("-")) {
        return { kind: "usage" };
      }
      const parsed = parseWindowMinutes(text);
      if (parsed === null) {
        return { kind: "usage" };
      }
      windowMinutes = parsed;
      continue;
    }
    if (arg.startsWith("-")) {
      return { kind: "usage" };
    }
    if (filePath !== undefined) {
      return { kind: "usage" };
    }
    filePath = arg;
  }

  if (filePath === undefined) {
    return { kind: "usage" };
  }
  return { kind: "group", baseline, filePath, windowMinutes };
}

function parseScore(args: readonly string[]): ParsedArgs {
  let filePath: string | undefined;
  let labelsPath: string | undefined;
  let windowMinutes = DEFAULT_WINDOW_MINUTES;
  let sawWindow = false;
  let sawLabels = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === undefined || arg.length === 0) {
      return { kind: "usage" };
    }
    if (arg === "--labels" || arg.startsWith("--labels=")) {
      if (sawLabels) {
        return { kind: "usage" };
      }
      sawLabels = true;
      const inline = arg.startsWith("--labels=") ? arg.slice("--labels=".length) : undefined;
      const text = inline ?? args[index + 1];
      if (inline === undefined) {
        index += 1;
      }
      if (text === undefined || text.length === 0 || text.startsWith("-")) {
        return { kind: "usage" };
      }
      labelsPath = text;
      continue;
    }
    if (arg === "--window" || arg.startsWith("--window=")) {
      if (sawWindow) {
        return { kind: "usage" };
      }
      sawWindow = true;
      const inline = arg.startsWith("--window=") ? arg.slice("--window=".length) : undefined;
      const text = inline ?? args[index + 1];
      if (inline === undefined) {
        index += 1;
      }
      if (text === undefined || text.length === 0 || text.startsWith("-")) {
        return { kind: "usage" };
      }
      const parsed = parseWindowMinutes(text);
      if (parsed === null) {
        return { kind: "usage" };
      }
      windowMinutes = parsed;
      continue;
    }
    if (arg.startsWith("-")) {
      return { kind: "usage" };
    }
    if (filePath !== undefined) {
      return { kind: "usage" };
    }
    filePath = arg;
  }

  if (filePath === undefined || labelsPath === undefined) {
    return { kind: "usage" };
  }
  return { kind: "score", filePath, labelsPath, windowMinutes };
}

function takeValue(
  arg: string,
  name: string,
  args: readonly string[],
  index: number,
): { next: number; value: string } | undefined {
  const prefix = `${name}=`;
  if (arg === name) {
    const value = args[index + 1];
    if (value === undefined || value.length === 0 || value.startsWith("-")) {
      return undefined;
    }
    return { next: index + 1, value };
  }
  if (arg.startsWith(prefix)) {
    const value = arg.slice(prefix.length);
    if (value.length === 0) {
      return undefined;
    }
    return { next: index, value };
  }
  return undefined;
}

function parseTriageCommand(args: readonly string[], kind: "compare" | "triage"): ParsedArgs {
  let filePath: string | undefined;
  let labelsPath: string | undefined;
  let ledgerPath: string | undefined;
  let fromPath: string | undefined;
  let apiKeyFile: string | undefined;
  let windowMinutes = DEFAULT_WINDOW_MINUTES;
  let live = false;
  let sawWindow = false;
  let sawLive = false;
  let sawLedger = false;
  let sawKey = false;
  let sawLabels = false;
  let sawFrom = false;

  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === undefined || arg.length === 0) {
      return { kind: "usage" };
    }
    if (arg === "--live") {
      if (sawLive) {
        return { kind: "usage" };
      }
      sawLive = true;
      live = true;
      continue;
    }
    if (arg.startsWith("--live=")) {
      return { kind: "usage" };
    }
    if (arg === "--window" || arg.startsWith("--window=")) {
      if (sawWindow) {
        return { kind: "usage" };
      }
      sawWindow = true;
      const taken = takeValue(arg, "--window", args, index);
      if (taken === undefined) {
        return { kind: "usage" };
      }
      const parsed = parseWindowMinutes(taken.value);
      if (parsed === null) {
        return { kind: "usage" };
      }
      windowMinutes = parsed;
      index = taken.next;
      continue;
    }
    if (arg === "--from" || arg.startsWith("--from=")) {
      if (kind !== "compare" || sawFrom) {
        return { kind: "usage" };
      }
      sawFrom = true;
      const taken = takeValue(arg, "--from", args, index);
      if (taken === undefined) {
        return { kind: "usage" };
      }
      fromPath = taken.value;
      index = taken.next;
      continue;
    }
    if (arg === "--labels" || arg.startsWith("--labels=")) {
      if (kind === "triage" || sawLabels) {
        return { kind: "usage" };
      }
      sawLabels = true;
      const taken = takeValue(arg, "--labels", args, index);
      if (taken === undefined) {
        return { kind: "usage" };
      }
      labelsPath = taken.value;
      index = taken.next;
      continue;
    }
    if (arg === "--ledger" || arg.startsWith("--ledger=")) {
      if (sawLedger) {
        return { kind: "usage" };
      }
      sawLedger = true;
      const taken = takeValue(arg, "--ledger", args, index);
      if (taken === undefined) {
        return { kind: "usage" };
      }
      ledgerPath = taken.value;
      index = taken.next;
      continue;
    }
    if (arg === "--api-key-file" || arg.startsWith("--api-key-file=")) {
      if (sawKey) {
        return { kind: "usage" };
      }
      sawKey = true;
      const taken = takeValue(arg, "--api-key-file", args, index);
      if (taken === undefined) {
        return { kind: "usage" };
      }
      apiKeyFile = taken.value;
      index = taken.next;
      continue;
    }
    if (arg.startsWith("-")) {
      return { kind: "usage" };
    }
    if (filePath !== undefined) {
      return { kind: "usage" };
    }
    filePath = arg;
  }

  if (filePath === undefined) {
    return { kind: "usage" };
  }
  if (kind === "compare" && labelsPath === undefined) {
    return { kind: "usage" };
  }
  if (fromPath !== undefined && (live || apiKeyFile !== undefined || ledgerPath !== undefined)) {
    return { kind: "usage" };
  }
  return {
    apiKeyFile,
    filePath,
    fromPath,
    kind,
    labelsPath,
    ledgerPath,
    live,
    windowMinutes,
  };
}

function parseArgs(argv: readonly string[]): ParsedArgs {
  if (argv.length === 1 && (argv[0] === "-h" || argv[0] === "--help")) {
    return { kind: "help" };
  }
  const command = argv[0];
  if (command === "normalize") {
    if (argv.length !== 2) {
      return { kind: "usage" };
    }
    const filePath = argv[1];
    if (filePath === undefined || filePath.length === 0) {
      return { kind: "usage" };
    }
    return { kind: "normalize", filePath };
  }
  if (command === "group") {
    return parseGroup(argv.slice(1));
  }
  if (command === "score") {
    return parseScore(argv.slice(1));
  }
  if (command === "triage") {
    return parseTriageCommand(argv.slice(1), "triage");
  }
  if (command === "compare") {
    return parseTriageCommand(argv.slice(1), "compare");
  }
  return { kind: "usage" };
}

function writeLoaderError(io: CliIo, error: LoaderIoError): void {
  io.stderr(`${escapeControlChars(error.message)}\n`);
}

function writeUngroupable(io: CliIo, error: unknown): number | undefined {
  if (error instanceof UngroupableTimestampError) {
    io.stderr(`${error.message}\n`);
    return 1;
  }
  return undefined;
}

function writeRejections(io: CliIo, batch: LoadBatch): void {
  for (const rejected of batch.rejected) {
    io.stderr(`${escapeControlChars(rejected.message)}\n`);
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
  let batch: LoadBatch;
  try {
    batch = await loadJsonlFile(filePath);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      writeLoaderError(io, error);
      return 1;
    }
    throw error;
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
  let batch: LoadBatch;
  try {
    batch = await loadJsonlFile(filePath);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      writeLoaderError(io, error);
      return 1;
    }
    throw error;
  }

  let cases: BuiltCase[];
  try {
    cases = groupAlerts(batch.alerts, { windowMinutes });
  } catch (error) {
    const code = writeUngroupable(io, error);
    if (code !== undefined) {
      return code;
    }
    throw error;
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
  let batch: LoadBatch;
  let labelsText: string;
  try {
    batch = await loadJsonlFile(filePath);
    labelsText = await readUtf8File(labelsPath);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      writeLoaderError(io, error);
      return 1;
    }
    throw error;
  }

  const loaded = loadLabels(labelsText);
  if (!loaded.ok) {
    for (const message of loaded.messages) {
      io.stderr(`${escapeControlChars(message)}\n`);
    }
    return 1;
  }

  let cases: BuiltCase[];
  try {
    cases = groupAlerts(batch.alerts, { windowMinutes });
  } catch (error) {
    const code = writeUngroupable(io, error);
    if (code !== undefined) {
      return code;
    }
    throw error;
  }
  const report = scoreProposals(
    cases.map((item) => ({
      key: item.view.key,
      verdict: proposeBaseline(item.alerts).verdict,
    })),
    loaded.labels,
    batch.rejected.length,
  );
  for (const line of formatScoreReport(report)) {
    io.stdout(`${line}\n`);
  }
  writeRejections(io, batch);
  return 0;
}

export async function runCli(
  argv: readonly string[],
  io: CliIo,
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const parsed = parseArgs(argv);
  if (parsed.kind === "help") {
    io.stdout(USAGE);
    return 0;
  }
  if (parsed.kind === "usage") {
    io.stderr(USAGE);
    return 2;
  }
  if (parsed.kind === "normalize") {
    return runNormalize(parsed.filePath, io);
  }
  if (parsed.kind === "group") {
    return runGroup(parsed.filePath, parsed.windowMinutes, parsed.baseline, io);
  }
  if (parsed.kind === "triage") {
    return executeTriage(parsed, io, env);
  }
  if (parsed.kind === "compare") {
    return executeCompare(parsed, io, env);
  }
  return runScore(parsed.filePath, parsed.labelsPath, parsed.windowMinutes, io);
}
