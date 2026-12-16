import { readFile } from "node:fs/promises";

import {
  escapeControlChars,
  normalizeRawRecord,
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

function nodeErrorCode(error: unknown): string {
  if (typeof error === "object" && error !== null && "code" in error) {
    const code = error.code;
    if (typeof code === "string") {
      return code;
    }
  }
  return "UNKNOWN";
}

function parseJson(line: string): unknown {
  return JSON.parse(line) as unknown;
}

export function loadJsonl(text: string, sourceFile: string): LoadBatch {
  const alerts: LoadBatch["alerts"] = [];
  const rejected: RejectedRecord[] = [];
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const lines = body.split(/\r?\n/);

  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    const line = lines[index] ?? "";
    if (line.trim().length === 0) {
      continue;
    }

    let parsed: unknown;
    try {
      parsed = parseJson(line);
    } catch (error) {
      const detail = error instanceof Error ? error.message : "parse error";
      rejected.push({
        line: lineNumber,
        message: `line ${lineNumber}: invalid JSON: ${escapeControlChars(detail)}`,
      });
      continue;
    }

    const result = normalizeRawRecord(parsed, { source_file: sourceFile, line: lineNumber });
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
    throw new LoaderIoError(filePath, nodeErrorCode(error));
  }
}

export async function loadJsonlFile(filePath: string): Promise<LoadBatch> {
  const text = await readUtf8File(filePath);
  return loadJsonl(text, filePath);
}
