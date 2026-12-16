// Effective SARIF level is result.level, otherwise the rule's
// defaultConfiguration.level, otherwise "warning" (SARIF 2.1.0).
// The rule is taken from the driver, or from an extension selected by
// result.rule.toolComponent, looking up ruleIndex before ruleId.
// Node 22+ runs this file directly; the CodeQL workflow calls it with node.

import { readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

interface GateFileCount {
  file: string;
  count: number;
}

interface GateReport {
  files: GateFileCount[];
  total: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unknownArray(value: unknown): readonly unknown[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map((item: unknown): unknown => item);
}

function nonNegativeInteger(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) {
    return value;
  }
  return undefined;
}

function text(value: unknown): string | undefined {
  if (typeof value === "string") {
    return value;
  }
  return undefined;
}

function parseJson(textValue: string): unknown {
  return JSON.parse(textValue) as unknown;
}

function errorCode(error: unknown): string {
  if (isRecord(error) && typeof error.code === "string") {
    return error.code;
  }
  return "UNKNOWN";
}

function rulesOf(component: unknown): readonly unknown[] {
  if (!isRecord(component)) {
    return [];
  }
  return unknownArray(component.rules);
}

function resolveComponent(run: unknown, result: unknown): unknown {
  const tool = isRecord(run) ? run.tool : undefined;
  const driver = isRecord(tool) ? tool.driver : undefined;
  const rule = isRecord(result) ? result.rule : undefined;
  const reference = isRecord(rule) ? rule.toolComponent : undefined;
  if (!isRecord(reference)) {
    return driver;
  }

  const extensions = isRecord(tool) ? unknownArray(tool.extensions) : [];
  const index = nonNegativeInteger(reference.index);
  if (index !== undefined) {
    return extensions[index];
  }

  const guid = text(reference.guid);
  if (guid !== undefined) {
    if (isRecord(driver) && driver.guid === guid) {
      return driver;
    }
    return extensions.find((extension) => isRecord(extension) && extension.guid === guid);
  }

  return driver;
}

function ruleIndex(result: unknown): number | undefined {
  if (!isRecord(result)) {
    return undefined;
  }
  const rule = isRecord(result.rule) ? result.rule : undefined;
  const nested = rule === undefined ? undefined : nonNegativeInteger(rule.index);
  if (nested !== undefined) {
    return nested;
  }
  return nonNegativeInteger(result.ruleIndex);
}

function ruleId(result: unknown): string | undefined {
  if (!isRecord(result)) {
    return undefined;
  }
  const rule = isRecord(result.rule) ? result.rule : undefined;
  const nested = rule === undefined ? undefined : text(rule.id);
  if (nested !== undefined) {
    return nested;
  }
  return text(result.ruleId);
}

function findRule(run: unknown, result: unknown): unknown {
  const rules = rulesOf(resolveComponent(run, result));
  const index = ruleIndex(result);
  if (index !== undefined && index < rules.length) {
    const indexed = rules[index];
    if (indexed !== undefined) {
      return indexed;
    }
  }

  const id = ruleId(result);
  if (id === undefined) {
    return undefined;
  }
  return rules.find((rule) => isRecord(rule) && rule.id === id);
}

function configuredLevel(rule: unknown): string | undefined {
  if (!isRecord(rule)) {
    return undefined;
  }
  const configuration = rule.defaultConfiguration;
  if (!isRecord(configuration)) {
    return undefined;
  }
  return text(configuration.level);
}

export function effectiveLevel(run: unknown, result: unknown): string {
  if (isRecord(result) && result.level != null) {
    const level = text(result.level);
    if (level !== undefined) {
      return level;
    }
  }
  return configuredLevel(findRule(run, result)) ?? "warning";
}

export function countErrorResults(log: unknown): number {
  if (!isRecord(log)) {
    return 0;
  }
  let count = 0;
  for (const run of unknownArray(log.runs)) {
    if (!isRecord(run)) {
      continue;
    }
    for (const result of unknownArray(run.results)) {
      if (effectiveLevel(run, result) === "error") {
        count += 1;
      }
    }
  }
  return count;
}

function sarifFiles(dir: string): string[] {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch (error: unknown) {
    throw new Error(`Cannot read SARIF directory ${dir}: ${errorCode(error)}`, { cause: error });
  }

  const files: string[] = [];
  for (const name of names) {
    if (!name.endsWith(".sarif")) {
      continue;
    }
    const file = resolve(dir, name);
    if (statSync(file).isFile()) {
      files.push(file);
    }
  }
  files.sort();
  return files;
}

function gateDirectory(dir: string): GateReport {
  const files = sarifFiles(dir);
  if (files.length === 0) {
    throw new Error(`No SARIF files in ${dir}`);
  }

  const counts: GateFileCount[] = [];
  let total = 0;
  for (const file of files) {
    let parsed: unknown;
    try {
      parsed = parseJson(readFileSync(file, "utf8"));
    } catch (error: unknown) {
      const detail = error instanceof Error ? error.message : "unknown error";
      throw new Error(`Invalid SARIF in ${file}: ${detail}`, { cause: error });
    }
    if (!isRecord(parsed)) {
      throw new Error(`Invalid SARIF in ${file}: document is not an object`);
    }
    const count = countErrorResults(parsed);
    counts.push({ file, count });
    total += count;
  }
  return { files: counts, total };
}

function main(): number {
  const dir = process.argv[2];
  if (process.argv.length !== 3 || dir === undefined || dir.length === 0) {
    console.error("usage: sarif-gate <sarif-dir>");
    return 1;
  }

  try {
    const report = gateDirectory(dir);
    for (const file of report.files) {
      console.log(`${file.file} error-level results: ${file.count}`);
    }
    console.log(`error-level results: ${report.total}`);
    if (report.total !== 0) {
      console.log(`CodeQL reported ${report.total} error-level result(s)`);
      return 1;
    }
    return 0;
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : "SARIF gate failed";
    console.error(message);
    return 1;
  }
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) {
    return false;
  }
  try {
    return realpathSync(resolve(entry)) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectRun()) {
  process.exitCode = main();
}
