import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { caseKeyFromRequest, type ResponsesRequest } from "./prompt.js";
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseMockText(text: string): Map<string, unknown> {
  const records = new Map<string, unknown>();
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const lines = body.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? "";
    if (line.trim().length === 0) {
      continue;
    }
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
  return (body: ResponsesRequest) => {
    const key = caseKeyFromRequest(body);
    if (key === undefined) {
      return Promise.reject(new Error("recorded mock is missing for this case"));
    }
    const recorded = records.get(key);
    if (recorded === undefined) {
      return Promise.reject(new Error("recorded mock is missing for this case"));
    }
    return Promise.resolve(recorded);
  };
}
