import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { loadLabels } from "../baseline/score.js";
import type { CliIo } from "../cli.js";
import { groupAlerts, UngroupableTimestampError, type BuiltCase } from "../group/cases.js";
import { LoaderIoError, loadJsonlFile, readUtf8File } from "../load/jsonl.js";
import { escapeControlChars, type LoadBatch } from "../load/normalize.js";
import { stableStringify } from "../stable-json.js";
import { formatTriageSummary, liveTransport, triageCases, type TriageBatch } from "./client.js";
import { compareTriage, formatCompareReport, loadTriageLines, recordedCalls } from "./compare.js";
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

export function defaultLedgerPath(): string {
  return join(process.cwd(), ".verdictrace", "ledger.json");
}

type Ready = { apiKey: string; kind: "live" } | { kind: "mock" };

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

function writeLoaderError(io: CliIo, error: LoaderIoError): void {
  io.stderr(`${escapeControlChars(error.message)}\n`);
}

function writeRejections(io: CliIo, batch: LoadBatch): void {
  for (const rejected of batch.rejected) {
    io.stderr(`${escapeControlChars(rejected.message)}\n`);
  }
}

async function loadCases(
  command: TriageCommand,
  io: CliIo,
): Promise<{ batch: LoadBatch; cases: BuiltCase[] } | number> {
  let batch: LoadBatch;
  try {
    batch = await loadJsonlFile(command.filePath);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      writeLoaderError(io, error);
      return 1;
    }
    throw error;
  }
  try {
    const cases = groupAlerts(batch.alerts, { windowMinutes: command.windowMinutes });
    return { batch, cases };
  } catch (error) {
    if (error instanceof UngroupableTimestampError) {
      io.stderr(`${error.message}\n`);
      return 1;
    }
    throw error;
  }
}

function writeLines(io: CliIo, batch: TriageBatch, rejected: number): void {
  for (const line of batch.lines) {
    io.stdout(`${stableStringify(line)}\n`);
  }
  if (!batch.ledgerOk) {
    io.stderr(`${batch.ledgerError ?? "ledger cannot be read; no model call was made"}\n`);
  }
  io.stderr(`${formatTriageSummary(batch.lines, rejected, batch.calls)}\n`);
}

function refuseLiveLedger(io: CliIo, batch: TriageBatch, live: boolean): number | undefined {
  if (!live || batch.ledgerOk) {
    return undefined;
  }
  io.stderr(`${batch.ledgerError ?? "ledger cannot be read; no model call was made"}\n`);
  return 1;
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
  const loaded = await loadCases(command, io);
  if (typeof loaded === "number") {
    return loaded;
  }
  const knownKey = mode.kind === "live" ? mode.apiKey : undefined;
  try {
    const transport =
      mode.kind === "live"
        ? liveTransport(mode.apiKey)
        : mockTransport(await loadMockFile(defaultMockPath()));
    const result = await triageCases(loaded.cases, {
      ledgerPath: command.ledgerPath ?? defaultLedgerPath(),
      transport,
      ...(knownKey !== undefined ? { knownKey } : {}),
    });
    const refused = refuseLiveLedger(io, result, mode.kind === "live");
    if (refused !== undefined) {
      return refused;
    }
    writeLines(io, result, loaded.batch.rejected.length);
    writeRejections(io, loaded.batch);
    return 0;
  } catch (error) {
    if (error instanceof MockFileError) {
      io.stderr("cannot read recorded mocks\n");
      return 1;
    }
    const message = error instanceof Error ? error.message : "triage failed";
    io.stderr(`${redactSecrets(message, knownKey)}\n`);
    return 1;
  }
}

async function executeCompareFrom(command: TriageCommand, io: CliIo): Promise<number> {
  if (command.labelsPath === undefined || command.fromPath === undefined) {
    return 2;
  }
  let labelsText: string;
  let triageText: string;
  let loaded: { batch: LoadBatch; cases: BuiltCase[] } | number;
  try {
    labelsText = await readUtf8File(command.labelsPath);
    triageText = await readUtf8File(command.fromPath);
    loaded = await loadCases(command, io);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      writeLoaderError(io, error);
      return 1;
    }
    throw error;
  }
  if (typeof loaded === "number") {
    return loaded;
  }
  const labels = loadLabels(labelsText);
  if (!labels.ok) {
    for (const message of labels.messages) {
      io.stderr(`${escapeControlChars(message)}\n`);
    }
    return 1;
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
  const report = compareTriage(saved.lines, loaded.cases, labels.labels, calls);
  for (const line of formatCompareReport(report)) {
    io.stdout(`${line}\n`);
  }
  io.stderr("scored saved triage; no model call was made\n");
  writeRejections(io, loaded.batch);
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
    return executeCompareFrom(command, io);
  }
  const mode = await resolveMode(command, env, io);
  if (typeof mode === "number") {
    return mode;
  }
  let labelsText: string;
  let loaded: { batch: LoadBatch; cases: BuiltCase[] } | number;
  try {
    labelsText = await readUtf8File(command.labelsPath);
    loaded = await loadCases(command, io);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      writeLoaderError(io, error);
      return 1;
    }
    throw error;
  }
  if (typeof loaded === "number") {
    return loaded;
  }
  const labels = loadLabels(labelsText);
  if (!labels.ok) {
    for (const message of labels.messages) {
      io.stderr(`${escapeControlChars(message)}\n`);
    }
    return 1;
  }
  const knownKey = mode.kind === "live" ? mode.apiKey : undefined;
  try {
    const transport =
      mode.kind === "live"
        ? liveTransport(mode.apiKey)
        : mockTransport(await loadMockFile(defaultMockPath()));
    const result = await triageCases(loaded.cases, {
      ledgerPath: command.ledgerPath ?? defaultLedgerPath(),
      transport,
      ...(knownKey !== undefined ? { knownKey } : {}),
    });
    const refused = refuseLiveLedger(io, result, mode.kind === "live");
    if (refused !== undefined) {
      return refused;
    }
    const report = compareTriage(result.lines, loaded.cases, labels.labels, result.calls);
    for (const line of formatCompareReport(report)) {
      io.stdout(`${line}\n`);
    }
    if (!result.ledgerOk) {
      io.stderr(`${result.ledgerError ?? "ledger cannot be read; no model call was made"}\n`);
    }
    io.stderr(`${formatTriageSummary(result.lines, loaded.batch.rejected.length, result.calls)}\n`);
    writeRejections(io, loaded.batch);
    return 0;
  } catch (error) {
    if (error instanceof MockFileError) {
      io.stderr("cannot read recorded mocks\n");
      return 1;
    }
    const message = error instanceof Error ? error.message : "triage failed";
    io.stderr(`${redactSecrets(message, knownKey)}\n`);
    return 1;
  }
}
