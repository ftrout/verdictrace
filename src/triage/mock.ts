import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { isRecord, jsonlRows } from "../shared.js";
import type { Transport } from "./client.js";

export class MockFileError extends Error {
  constructor() {
    super("cannot read recorded mocks");
    this.name = "MockFileError";
  }
}

export function defaultMockPath(): string {
  return fileURLToPath(new URL("../../fixtures/mocks/triage-v0.jsonl", import.meta.url));
}

export function parseMockText(text: string): Map<string, unknown> {
  const records = new Map<string, unknown>();
  for (const { line } of jsonlRows(text)) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line) as unknown;
    } catch {
      throw new MockFileError();
    }
    if (!isRecord(parsed) || typeof parsed.case_key !== "string" || parsed.case_key.length === 0) {
      throw new MockFileError();
    }
    if (!Object.hasOwn(parsed, "body") || records.has(parsed.case_key)) {
      throw new MockFileError();
    }
    records.set(parsed.case_key, parsed.body);
  }
  return records;
}

export async function loadMockFile(path: string): Promise<Map<string, unknown>> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch {
    throw new MockFileError();
  }
  return parseMockText(text);
}

export function mockTransport(records: ReadonlyMap<string, unknown>): Transport {
  return (_body, init) => {
    const recorded = records.get(init.caseKey);
    if (recorded === undefined) {
      return Promise.reject(new Error("recorded mock is missing for this case"));
    }
    return Promise.resolve(recorded);
  };
}
