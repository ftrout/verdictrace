import { loadLabels, type Label } from "./baseline/score.js";
import { groupAlerts, UngroupableTimestampError, type BuiltCase } from "./group/cases.js";
import { LoaderIoError, loadJsonlFile, readUtf8File } from "./load/jsonl.js";
import { escapeControlChars, type LoadBatch } from "./load/normalize.js";

export type CliIo = {
  stdout: (chunk: string) => void;
  stderr: (chunk: string) => void;
};

// Each helper writes its own error to stderr and returns an exit code instead
// of a value. Callers return that code unchanged.

export function writeRejections(io: CliIo, batch: LoadBatch): void {
  for (const rejected of batch.rejected) {
    io.stderr(`${escapeControlChars(rejected.message)}\n`);
  }
}

async function readOrExit<T>(io: CliIo, read: () => Promise<T>): Promise<T | number> {
  try {
    return await read();
  } catch (error) {
    if (error instanceof LoaderIoError) {
      io.stderr(`${escapeControlChars(error.message)}\n`);
      return 1;
    }
    throw error;
  }
}

export function readAlerts(io: CliIo, filePath: string): Promise<LoadBatch | number> {
  return readOrExit(io, () => loadJsonlFile(filePath));
}

export function readText(io: CliIo, filePath: string): Promise<string | number> {
  return readOrExit(io, () => readUtf8File(filePath));
}

export function parseLabels(io: CliIo, text: string): Label[] | number {
  const loaded = loadLabels(text);
  if (!loaded.ok) {
    for (const message of loaded.messages) {
      io.stderr(`${escapeControlChars(message)}\n`);
    }
    return 1;
  }
  return loaded.labels;
}

export function groupBatch(
  io: CliIo,
  batch: LoadBatch,
  windowMinutes: number,
): BuiltCase[] | number {
  try {
    return groupAlerts(batch.alerts, { windowMinutes });
  } catch (error) {
    if (error instanceof UngroupableTimestampError) {
      io.stderr(`${error.message}\n`);
      return 1;
    }
    throw error;
  }
}

export type ScoringInputs = { batch: LoadBatch; cases: BuiltCase[]; labels: Label[] };

// Order: read the alerts, read the labels file, parse the labels, then group.
export async function readScoringInputs(
  io: CliIo,
  filePath: string,
  labelsPath: string,
  windowMinutes: number,
): Promise<ScoringInputs | number> {
  const batch = await readAlerts(io, filePath);
  if (typeof batch === "number") {
    return batch;
  }
  const labelsText = await readText(io, labelsPath);
  if (typeof labelsText === "number") {
    return labelsText;
  }
  const labels = parseLabels(io, labelsText);
  if (typeof labels === "number") {
    return labels;
  }
  const cases = groupBatch(io, batch, windowMinutes);
  if (typeof cases === "number") {
    return cases;
  }
  return { batch, cases, labels };
}
