import { readFile } from "node:fs/promises";

import { jsonlRows, nodeErrorCode } from "../shared.js";
import {
  escapeControlChars,
  normalizeOwnedRecord,
  stabilizeAlertIds,
  type LoadBatch,
  type RejectedRecord,
} from "./normalize.js";

export class LoaderIoError extends Error {
  readonly path: string;
  readonly code: string;

  constructor(path: string, code: string) {
    super(`cannot read ${path}: ${code}`);
    this.name = "LoaderIoError";
    this.path = path;
    this.code = code;
  }
}

export function loadJsonl(text: string, sourceFile: string): LoadBatch {
  const alerts: LoadBatch["alerts"] = [];
  const rejected: RejectedRecord[] = [];
  for (const { line, lineNumber } of jsonlRows(text)) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch (error) {
      const detail = error instanceof Error ? error.message : "parse error";
      rejected.push({
        line: lineNumber,
        message: `line ${lineNumber}: invalid JSON: ${escapeControlChars(detail)}`,
      });
      continue;
    }

    // JSON.parse returned a fresh object, so the alert can keep it as raw.
    const result = normalizeOwnedRecord(parsed, { source_file: sourceFile, line: lineNumber });
    if (result.ok) {
      alerts.push(result.alert);
      continue;
    }
    rejected.push({
      line: lineNumber,
      message: `line ${lineNumber}: ${result.message}`,
    });
  }

  return { alerts: stabilizeAlertIds(alerts), rejected };
}

export async function readUtf8File(filePath: string): Promise<string> {
  try {
    return await readFile(filePath, "utf8");
  } catch (error) {
    throw new LoaderIoError(filePath, nodeErrorCode(error) ?? "UNKNOWN");
  }
}

export async function loadJsonlFile(filePath: string): Promise<LoadBatch> {
  const text = await readUtf8File(filePath);
  return loadJsonl(text, filePath);
}
