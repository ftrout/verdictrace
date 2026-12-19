import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { loadLabels, type Label } from "../baseline/score.js";
import {
  groupBatch,
  readAlerts,
  readScoringInputs,
  readText,
  writeRejections,
  type CliIo,
} from "../cli-shared.js";
import type { BuiltCase } from "../group/cases.js";
import { escapeControlChars, type LoadBatch } from "../load/normalize.js";
import { stableStringify } from "../stable-json.js";
import { formatTriageSummary, liveTransport, triageCases, type TriageBatch } from "./client.js";
import { compareTriage, formatCompareReport, loadTriageLines, recordedCalls } from "./compare.js";
import { evalTriage, failedGates, formatEvalCard } from "./eval.js";
import { MockFileError, defaultMockPath, loadMockFile, mockTransport } from "./mock.js";
import { redactSecrets } from "./redact.js";

export type TriageCommand = {
  apiKeyFile: string | undefined;
  filePath: string;
  fromPath: string | undefined;
  labelsPath: string | undefined;
  ledgerPath: string | undefined;
  live: boolean;
  windowMinutes: number;
};

export type EvalCommand = {
  filePath: string;
  fromPath: string | undefined;
  labelsPath: string;
  windowMinutes: number;
};

export function defaultLedgerPath(): string {
  return join(process.cwd(), ".verdictrace", "ledger.json");
}

type Ready = { apiKey: string; kind: "live" } | { kind: "mock" };

const LEDGER_FALLBACK = "ledger cannot be read; no model call was made";

async function readKeyFile(path: string): Promise<{ key: string | undefined } | undefined> {
  try {
    const text = await readFile(path, "utf8");
    const trimmed = text.replace(/^\uFEFF/, "").trim();
    return { key: trimmed.length > 0 ? trimmed : undefined };
  } catch {
    return undefined;
  }
}

async function resolveMode(
  command: TriageCommand,
  env: NodeJS.ProcessEnv,
  io: CliIo,
): Promise<Ready | number> {
  if (!command.live) {
    return { kind: "mock" };
  }
  if (env.VERDICTRACE_LIVE !== "1") {
    io.stderr("live triage requires --live and VERDICTRACE_LIVE=1\n");
    return 2;
  }
  let key: string | undefined;
  if (command.apiKeyFile !== undefined) {
    const read = await readKeyFile(command.apiKeyFile);
    if (read === undefined) {
      io.stderr("cannot read api key file\n");
      return 1;
    }
    key = read.key;
  } else {
    const fromEnv = env.VERDICTRACE_XAI_API_KEY;
    key = typeof fromEnv === "string" && fromEnv.trim().length > 0 ? fromEnv.trim() : undefined;
  }
  if (key === undefined) {
    io.stderr("live triage needs VERDICTRACE_XAI_API_KEY or --api-key-file\n");
    return 1;
  }
  return { apiKey: key, kind: "live" };
}

function writeLedgerProblem(io: CliIo, batch: TriageBatch): void {
  if (!batch.ledgerOk) {
    io.stderr(`${batch.ledgerError ?? LEDGER_FALLBACK}\n`);
  }
}

// Runs triage for the cases in the chosen mode. A live run that refused the
// ledger, a missing mock file, or any other failure is reported here and
// becomes exit 1. Error text is redacted before it is printed.
async function runTriage(
  command: TriageCommand,
  mode: Ready,
  cases: readonly BuiltCase[],
  io: CliIo,
): Promise<TriageBatch | number> {
  const knownKey = mode.kind === "live" ? mode.apiKey : undefined;
  let result: TriageBatch;
  try {
    const transport =
      mode.kind === "live"
        ? liveTransport(mode.apiKey)
        : mockTransport(await loadMockFile(defaultMockPath()));
    // One call at a time for live and mock. The next reservation is not taken
    // until this call's actual cost is stored, so the dollar caps see that cost.
    result = await triageCases(cases, {
      concurrency: 1,
      ledgerPath: command.ledgerPath ?? defaultLedgerPath(),
      transport,
      ...(knownKey !== undefined ? { knownKey } : {}),
    });
  } catch (error) {
    if (error instanceof MockFileError) {
      io.stderr("cannot read recorded mocks\n");
      return 1;
    }
    const message = error instanceof Error ? error.message : "triage failed";
    io.stderr(`${redactSecrets(message, knownKey)}\n`);
    return 1;
  }
  if (mode.kind === "live" && !result.ledgerOk) {
    writeLedgerProblem(io, result);
    return 1;
  }
  return result;
}

function writeTriageSummary(io: CliIo, result: TriageBatch, batch: LoadBatch): void {
  writeLedgerProblem(io, result);
  io.stderr(`${formatTriageSummary(result.lines, batch.rejected.length, result.calls)}\n`);
}

export async function executeTriage(
  command: TriageCommand,
  io: CliIo,
  env: NodeJS.ProcessEnv,
): Promise<number> {
  const mode = await resolveMode(command, env, io);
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
  const result = await runTriage(command, mode, cases, io);
  if (typeof result === "number") {
    return result;
  }
  for (const line of result.lines) {
    io.stdout(`${stableStringify(line)}\n`);
  }
  writeTriageSummary(io, result, batch);
  writeRejections(io, batch);
  return 0;
}

async function executeCompareFrom(
  command: TriageCommand,
  labelsPath: string,
  fromPath: string,
  io: CliIo,
): Promise<number> {
  const inputs = await readScoringInputs(io, command.filePath, labelsPath, command.windowMinutes);
  if (typeof inputs === "number") {
    return inputs;
  }
  const triageText = await readText(io, fromPath);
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
  const report = compareTriage(saved.lines, inputs.cases, inputs.labels, calls);
  for (const line of formatCompareReport(report)) {
    io.stdout(`${line}\n`);
  }
  io.stderr("scored saved triage; no model call was made\n");
  writeRejections(io, inputs.batch);
  return 0;
}

export async function executeCompare(
  command: TriageCommand,
  io: CliIo,
  env: NodeJS.ProcessEnv,
): Promise<number> {
  if (command.labelsPath === undefined) {
    return 2;
  }
  if (command.fromPath !== undefined) {
    return executeCompareFrom(command, command.labelsPath, command.fromPath, io);
  }
  const mode = await resolveMode(command, env, io);
  if (typeof mode === "number") {
    return mode;
  }
  const inputs = await readScoringInputs(
    io,
    command.filePath,
    command.labelsPath,
    command.windowMinutes,
  );
  if (typeof inputs === "number") {
    return inputs;
  }
  const result = await runTriage(command, mode, inputs.cases, io);
  if (typeof result === "number") {
    return result;
  }
  const report = compareTriage(result.lines, inputs.cases, inputs.labels, result.calls);
  for (const line of formatCompareReport(report)) {
    io.stdout(`${line}\n`);
  }
  writeTriageSummary(io, result, inputs.batch);
  writeRejections(io, inputs.batch);
  return 0;
}

function writeEvalError(io: CliIo, message: string): number {
  io.stderr(`${escapeControlChars(message)}\n`);
  return 1;
}

function writeEvalCard(io: CliIo, report: ReturnType<typeof evalTriage>): void {
  for (const line of formatEvalCard(report)) {
    io.stdout(`${line}\n`);
  }
}

function writeFailedGates(io: CliIo, report: ReturnType<typeof evalTriage>): number {
  const failed = failedGates(report);
  if (failed.length === 0) {
    return 0;
  }
  for (const gate of failed) {
    io.stderr(`gate failed: ${gate}\n`);
  }
  return 1;
}

async function readEvalInputs(
  io: CliIo,
  filePath: string,
  labelsPath: string,
  windowMinutes: number,
): Promise<{ batch: LoadBatch; cases: BuiltCase[]; labels: Label[] } | number> {
  const batch = await readAlerts(io, filePath);
  if (typeof batch === "number") {
    return batch;
  }
  const labelsText = await readText(io, labelsPath);
  if (typeof labelsText === "number") {
    return labelsText;
  }
  const loaded = loadLabels(labelsText);
  if (!loaded.ok) {
    return writeEvalError(io, loaded.messages[0] ?? "invalid labels");
  }
  const cases = groupBatch(io, batch, windowMinutes);
  if (typeof cases === "number") {
    return cases;
  }
  return { batch, cases, labels: loaded.labels };
}

async function executeEvalFrom(command: EvalCommand, io: CliIo): Promise<number> {
  const inputs = await readEvalInputs(
    io,
    command.filePath,
    command.labelsPath,
    command.windowMinutes,
  );
  if (typeof inputs === "number") {
    return inputs;
  }
  const fromPath = command.fromPath;
  if (fromPath === undefined) {
    return 2;
  }
  const triageText = await readText(io, fromPath);
  if (typeof triageText === "number") {
    return triageText;
  }
  const saved = loadTriageLines(triageText);
  if (!saved.ok) {
    return writeEvalError(io, saved.messages[0] ?? "invalid triage record");
  }
  const calls = recordedCalls(saved.lines);
  if (calls === undefined) {
    return writeEvalError(
      io,
      "saved triage file call count is inconsistent. No model call was made.",
    );
  }
  const report = evalTriage(saved.lines, inputs.cases, inputs.labels);
  writeEvalCard(io, report);
  io.stderr("scored saved triage; no model call was made\n");
  writeRejections(io, inputs.batch);
  return writeFailedGates(io, report);
}

export async function executeEval(command: EvalCommand, io: CliIo): Promise<number> {
  if (command.fromPath !== undefined) {
    return executeEvalFrom(command, io);
  }
  const inputs = await readEvalInputs(
    io,
    command.filePath,
    command.labelsPath,
    command.windowMinutes,
  );
  if (typeof inputs === "number") {
    return inputs;
  }
  const triageCommand: TriageCommand = {
    apiKeyFile: undefined,
    filePath: command.filePath,
    fromPath: undefined,
    labelsPath: command.labelsPath,
    ledgerPath: undefined,
    live: false,
    windowMinutes: command.windowMinutes,
  };
  const result = await runTriage(triageCommand, { kind: "mock" }, inputs.cases, io);
  if (typeof result === "number") {
    return result;
  }
  const report = evalTriage(result.lines, inputs.cases, inputs.labels);
  writeEvalCard(io, report);
  writeTriageSummary(io, result, inputs.batch);
  writeRejections(io, inputs.batch);
  return writeFailedGates(io, report);
}
