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
  fetchImpl?: FetchLike;
  nvdApiKey?: string;
  timeoutMs?: number;
};

type SourceMaps = {
  epss: Map<CveId, EpssFact> | undefined;
  epssFailure: LookupStatus;
  kev: Map<CveId, KevFact> | undefined;
  kevFailure: LookupStatus;
  nvd: Map<CveId, NvdFact> | undefined;
  nvdFailure: LookupStatus;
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

function epssChunks(ids: readonly CveId[]): CveId[][] {
  const groups: CveId[][] = [];
  let current: CveId[] = [];
  let length = 0;
  for (const id of ids) {
    const extra = current.length === 0 ? id.length : id.length + 1;
    if (current.length > 0 && length + extra > EPSS_CVE_PARAM_LIMIT) {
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

async function readBody(response: Response): Promise<unknown> {
  const buffer = await response.arrayBuffer();
  if (buffer.byteLength > MAX_RESPONSE_BYTES) {
    throw new Error("response too large");
  }
  const text = new TextDecoder("utf-8", { fatal: false }).decode(buffer);
  return JSON.parse(text) as unknown;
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
    kev,
    kevFailure: "error",
    nvd,
    nvdFailure: "error",
  };
}

async function liveNvd(
  ids: readonly CveId[],
  options: LookupOptions,
): Promise<{ failure: LookupStatus; records: Map<CveId, NvdFact> | undefined }> {
  if (ids.length === 0) {
    return { failure: "error", records: new Map() };
  }
  const records = new Map<CveId, NvdFact>();
  let failure: LookupStatus = "error";
  let anyOk = false;
  for (const group of chunk(ids, NVD_CVE_BATCH)) {
    const url = `${NVD_CVE_URL}?cveIds=${group.map(encodeURIComponent).join(",")}`;
    const result = await fetchJson(url, nvdHeaders(options.nvdApiKey), options);
    if (result.status !== "ok") {
      failure = result.status;
      continue;
    }
    const parsed = parseNvdBatch(result.body);
    if (parsed === undefined) {
      failure = "error";
      continue;
    }
    anyOk = true;
    for (const [id, fact] of parsed) {
      records.set(id, fact);
    }
  }
  if (!anyOk) {
    return { failure, records: undefined };
  }
  return { failure: "error", records };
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
): Promise<{ failure: LookupStatus; records: Map<CveId, EpssFact> | undefined }> {
  if (ids.length === 0) {
    return { failure: "error", records: new Map() };
  }
  const records = new Map<CveId, EpssFact>();
  let failure: LookupStatus = "error";
  let anyOk = false;
  for (const group of epssChunks(ids)) {
    const url = `${EPSS_URL}?cve=${group.map(encodeURIComponent).join(",")}`;
    const result = await fetchJson(url, publicHeaders(), options);
    if (result.status !== "ok") {
      failure = result.status;
      continue;
    }
    const parsed = parseEpssResponse(result.body);
    if (parsed === undefined) {
      failure = "error";
      continue;
    }
    anyOk = true;
    for (const [id, fact] of parsed) {
      records.set(id, fact);
    }
  }
  if (!anyOk) {
    return { failure, records: undefined };
  }
  return { failure: "error", records };
}

function factsFor(id: CveId, maps: SourceMaps): CveEnrichment {
  return {
    cve_id: id,
    epss: epssFactFor(maps.epss, id, maps.epssFailure),
    kev: kevFactFor(maps.kev, id, maps.kevFailure),
    nvd: nvdFactFor(maps.nvd, id, maps.nvdFailure),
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
            epssFailure: epss.failure,
            kev: kev.records,
            kevFailure: kev.failure,
            nvd: nvd.records,
            nvdFailure: nvd.failure,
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
