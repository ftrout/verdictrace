import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { isRecord } from "../shared.js";
import { compareText } from "../stable-json.js";
import {
  ENRICH_ATTEMPTS,
  ENRICH_TIMEOUT_MS,
  EPSS_CVE_PARAM_LIMIT,
  EPSS_URL,
  KEV_CATALOG_URL,
  MAX_CVES_PER_RUN,
  MAX_RESPONSE_BYTES,
  NVD_CVE_BATCH,
  NVD_CVE_URL,
  USER_AGENT,
} from "./config.js";
import { parseCveId, type CveId } from "./cve.js";
import {
  epssFactFor,
  kevFactFor,
  nvdFactFor,
  parseEpssResponse,
  parseKevCatalog,
  parseNvdBatch,
} from "./parse.js";
import {
  emptyEpss,
  emptyKev,
  emptyNvd,
  type CveEnrichment,
  type EpssFact,
  type KevFact,
  type LookupStatus,
  type NvdFact,
} from "./schema.js";

export class EnrichFixtureError extends Error {
  constructor() {
    super("cannot read enrichment fixtures");
    this.name = "EnrichFixtureError";
  }
}

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

export type LookupOptions = {
  epssParamLimit?: number;
  fetchImpl?: FetchLike;
  nvdApiKey?: string;
  nvdBatchSize?: number;
  timeoutMs?: number;
};

type SourceMaps = {
  epss: Map<CveId, EpssFact> | undefined;
  epssFailure: LookupStatus;
  epssFailures: Map<CveId, LookupStatus>;
  kev: Map<CveId, KevFact> | undefined;
  kevFailure: LookupStatus;
  nvd: Map<CveId, NvdFact> | undefined;
  nvdFailure: LookupStatus;
  nvdFailures: Map<CveId, LookupStatus>;
};

type ChunkedRecords<T> = {
  failures: Map<CveId, LookupStatus>;
  records: Map<CveId, T> | undefined;
  sourceFailure: LookupStatus;
};

function fixturePath(name: string): string {
  return fileURLToPath(new URL(`../../fixtures/mocks/${name}`, import.meta.url));
}

export function defaultNvdFixturePath(): string {
  return fixturePath("nvd-v0.json");
}

export function defaultKevFixturePath(): string {
  return fixturePath("kev-v0.json");
}

export function defaultEpssFixturePath(): string {
  return fixturePath("epss-v0.json");
}

async function readJsonFile(path: string): Promise<unknown> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch {
    throw new EnrichFixtureError();
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new EnrichFixtureError();
  }
}

function isTimeout(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("name" in error)) {
    return false;
  }
  return error.name === "TimeoutError" || error.name === "AbortError";
}

function uniqueSorted(ids: readonly CveId[]): CveId[] {
  return [...new Set(ids)].sort(compareText);
}

function chunk<T>(items: readonly T[], size: number): T[][] {
  const groups: T[][] = [];
  for (let index = 0; index < items.length; index += size) {
    groups.push(items.slice(index, index + size));
  }
  return groups;
}

function epssChunks(ids: readonly CveId[], limit: number): CveId[][] {
  const groups: CveId[][] = [];
  let current: CveId[] = [];
  let length = 0;
  for (const id of ids) {
    const extra = current.length === 0 ? id.length : id.length + 1;
    if (current.length > 0 && length + extra > limit) {
      groups.push(current);
      current = [];
      length = 0;
    }
    current.push(id);
    length += current.length === 1 ? id.length : id.length + 1;
  }
  if (current.length > 0) {
    groups.push(current);
  }
  return groups;
}

function contentLengthOverCap(response: Response): boolean {
  const header = response.headers.get("content-length");
  if (header === null || header.trim().length === 0) {
    return false;
  }
  const length = Number(header);
  return Number.isFinite(length) && length > MAX_RESPONSE_BYTES;
}

async function cancelBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // The body may already be closed or locked.
  }
}

function asBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  throw new Error("response chunk is not bytes");
}

async function readBody(response: Response): Promise<unknown> {
  if (contentLengthOverCap(response)) {
    await cancelBody(response);
    throw new Error("response too large");
  }
  const stream = response.body;
  if (stream === null) {
    throw new Error("response body is missing");
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) {
        break;
      }
      const value = asBytes(chunk.value);
      total += value.byteLength;
      if (total > MAX_RESPONSE_BYTES) {
        await reader.cancel();
        throw new Error("response too large");
      }
      chunks.push(value);
    }
  } catch (error) {
    try {
      await reader.cancel();
    } catch {
      // Ignore a cancel failure after the size check already failed.
    }
    throw error;
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  return JSON.parse(text) as unknown;
}

function markChunkFailure(
  failures: Map<CveId, LookupStatus>,
  ids: readonly CveId[],
  status: LookupStatus,
): void {
  const recorded = status === "timeout" ? "timeout" : "error";
  for (const id of ids) {
    failures.set(id, recorded);
  }
}

async function fetchJson(
  url: string,
  headers: Record<string, string>,
  options: LookupOptions,
): Promise<{ body: unknown; status: LookupStatus }> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? ENRICH_TIMEOUT_MS;
  let last: LookupStatus = "error";
  for (let attempt = 0; attempt < ENRICH_ATTEMPTS; attempt += 1) {
    try {
      const response = await fetchImpl(url, {
        headers,
        method: "GET",
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!response.ok) {
        last = "error";
        continue;
      }
      try {
        return { body: await readBody(response), status: "ok" };
      } catch {
        last = "error";
      }
    } catch (error) {
      last = isTimeout(error) ? "timeout" : "error";
    }
  }
  return { body: undefined, status: last };
}

function nvdHeaders(apiKey: string | undefined): Record<string, string> {
  const headers: Record<string, string> = {
    accept: "application/json",
    "user-agent": USER_AGENT,
  };
  if (apiKey !== undefined && apiKey.length > 0) {
    headers.apiKey = apiKey;
  }
  return headers;
}

function publicHeaders(): Record<string, string> {
  return {
    accept: "application/json",
    "user-agent": USER_AGENT,
  };
}

async function loadFixtureMaps(): Promise<SourceMaps> {
  const [nvdBody, kevBody, epssBody] = await Promise.all([
    readJsonFile(defaultNvdFixturePath()),
    readJsonFile(defaultKevFixturePath()),
    readJsonFile(defaultEpssFixturePath()),
  ]);
  if (!isRecord(nvdBody) || !isRecord(epssBody)) {
    throw new EnrichFixtureError();
  }
  const nvd = new Map<CveId, NvdFact>();
  for (const [key, value] of Object.entries(nvdBody)) {
    const expected = parseCveId(key);
    const parsed = parseNvdBatch(value);
    if (expected === undefined || parsed === undefined || parsed.get(expected) === undefined) {
      throw new EnrichFixtureError();
    }
    nvd.set(expected, parsed.get(expected) ?? emptyNvd("error"));
  }
  const kev = parseKevCatalog(kevBody);
  const epss = parseEpssResponse(epssBody);
  if (kev === undefined || epss === undefined) {
    throw new EnrichFixtureError();
  }
  return {
    epss,
    epssFailure: "error",
    epssFailures: new Map(),
    kev,
    kevFailure: "error",
    nvd,
    nvdFailure: "error",
    nvdFailures: new Map(),
  };
}

async function liveNvd(
  ids: readonly CveId[],
  options: LookupOptions,
): Promise<ChunkedRecords<NvdFact>> {
  if (ids.length === 0) {
    return { failures: new Map(), records: new Map(), sourceFailure: "error" };
  }
  const records = new Map<CveId, NvdFact>();
  const failures = new Map<CveId, LookupStatus>();
  let sourceFailure: LookupStatus = "error";
  let anyOk = false;
  const batchSize = options.nvdBatchSize ?? NVD_CVE_BATCH;
  for (const group of chunk(ids, batchSize)) {
    const url = `${NVD_CVE_URL}?cveIds=${group.map(encodeURIComponent).join(",")}`;
    const result = await fetchJson(url, nvdHeaders(options.nvdApiKey), options);
    if (result.status !== "ok") {
      sourceFailure = result.status;
      markChunkFailure(failures, group, result.status);
      continue;
    }
    const parsed = parseNvdBatch(result.body);
    if (parsed === undefined) {
      sourceFailure = "error";
      markChunkFailure(failures, group, "error");
      continue;
    }
    anyOk = true;
    for (const [id, fact] of parsed) {
      records.set(id, fact);
    }
  }
  if (!anyOk) {
    return { failures, records: undefined, sourceFailure };
  }
  return { failures, records, sourceFailure: "error" };
}

async function liveKev(
  ids: readonly CveId[],
  options: LookupOptions,
): Promise<{ failure: LookupStatus; records: Map<CveId, KevFact> | undefined }> {
  if (ids.length === 0) {
    return { failure: "error", records: new Map() };
  }
  const result = await fetchJson(KEV_CATALOG_URL, publicHeaders(), options);
  if (result.status !== "ok") {
    return { failure: result.status, records: undefined };
  }
  const parsed = parseKevCatalog(result.body);
  if (parsed === undefined) {
    return { failure: "error", records: undefined };
  }
  return { failure: "error", records: parsed };
}

async function liveEpss(
  ids: readonly CveId[],
  options: LookupOptions,
): Promise<ChunkedRecords<EpssFact>> {
  if (ids.length === 0) {
    return { failures: new Map(), records: new Map(), sourceFailure: "error" };
  }
  const records = new Map<CveId, EpssFact>();
  const failures = new Map<CveId, LookupStatus>();
  let sourceFailure: LookupStatus = "error";
  let anyOk = false;
  const paramLimit = options.epssParamLimit ?? EPSS_CVE_PARAM_LIMIT;
  for (const group of epssChunks(ids, paramLimit)) {
    const url = `${EPSS_URL}?cve=${group.map(encodeURIComponent).join(",")}`;
    const result = await fetchJson(url, publicHeaders(), options);
    if (result.status !== "ok") {
      sourceFailure = result.status;
      markChunkFailure(failures, group, result.status);
      continue;
    }
    const parsed = parseEpssResponse(result.body);
    if (parsed === undefined) {
      sourceFailure = "error";
      markChunkFailure(failures, group, "error");
      continue;
    }
    anyOk = true;
    for (const [id, fact] of parsed) {
      records.set(id, fact);
    }
  }
  if (!anyOk) {
    return { failures, records: undefined, sourceFailure };
  }
  return { failures, records, sourceFailure: "error" };
}

function factsFor(id: CveId, maps: SourceMaps): CveEnrichment {
  return {
    cve_id: id,
    epss: epssFactFor(maps.epss, id, maps.epssFailure, maps.epssFailures),
    kev: kevFactFor(maps.kev, id, maps.kevFailure),
    nvd: nvdFactFor(maps.nvd, id, maps.nvdFailure, maps.nvdFailures),
  };
}

function limitedFact(id: CveId): CveEnrichment {
  return {
    cve_id: id,
    epss: emptyEpss("error"),
    kev: emptyKev("error", null),
    nvd: emptyNvd("error"),
  };
}

export async function lookupCves(
  ids: readonly CveId[],
  mode: "fixture" | "live",
  options: LookupOptions = {},
): Promise<Map<CveId, CveEnrichment>> {
  const unique = uniqueSorted(ids);
  const allowed = unique.slice(0, MAX_CVES_PER_RUN);
  const overflow = unique.slice(MAX_CVES_PER_RUN);
  const maps: SourceMaps =
    mode === "fixture"
      ? await loadFixtureMaps()
      : await (async () => {
          const [nvd, kev, epss] = await Promise.all([
            liveNvd(allowed, options),
            liveKev(allowed, options),
            liveEpss(allowed, options),
          ]);
          return {
            epss: epss.records,
            epssFailure: epss.sourceFailure,
            epssFailures: epss.failures,
            kev: kev.records,
            kevFailure: kev.failure,
            nvd: nvd.records,
            nvdFailure: nvd.sourceFailure,
            nvdFailures: nvd.failures,
          };
        })();

  const found = new Map<CveId, CveEnrichment>();
  for (const id of allowed) {
    found.set(id, factsFor(id, maps));
  }
  for (const id of overflow) {
    found.set(id, limitedFact(id));
  }
  return found;
}
