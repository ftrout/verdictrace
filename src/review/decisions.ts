import { randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";

import { nodeErrorCode } from "../shared.js";
import { compareText, stableStringify } from "../stable-json.js";
import { reviewDecisionFileSchema, reviewDecisionSchema, type ReviewDecision } from "./schema.js";

export class ReviewStoreError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReviewStoreError";
  }
}

export function defaultDecisionsPath(): string {
  return join(process.cwd(), ".verdictrace", "review-decisions.json");
}

async function syncDirectory(path: string): Promise<void> {
  try {
    const handle = await open(path, constants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    return;
  }
}

function sortedDecisions(decisions: readonly ReviewDecision[]): ReviewDecision[] {
  return [...decisions].sort((left, right) => compareText(left.case_key, right.case_key));
}

export function decisionsByKey(decisions: readonly ReviewDecision[]): Map<string, ReviewDecision> {
  const map = new Map<string, ReviewDecision>();
  for (const decision of decisions) {
    map.set(decision.case_key, decision);
  }
  return map;
}

// Missing file starts empty. An existing file that is empty, whitespace,
// corrupt, unreadable, or schema-invalid fails closed.
export async function loadDecisions(path: string): Promise<ReviewDecision[]> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") {
      return [];
    }
    throw new ReviewStoreError("review decisions file cannot be read");
  }
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  if (body.trim().length === 0) {
    throw new ReviewStoreError("review decisions file is corrupt");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body) as unknown;
  } catch {
    throw new ReviewStoreError("review decisions file is corrupt");
  }
  const result = reviewDecisionFileSchema.safeParse(parsed);
  if (!result.success) {
    throw new ReviewStoreError("review decisions file is corrupt");
  }
  const seen = new Set<string>();
  for (const decision of result.data.decisions) {
    if (seen.has(decision.case_key)) {
      throw new ReviewStoreError("review decisions file is corrupt");
    }
    seen.add(decision.case_key);
    const checked = reviewDecisionSchema.safeParse(decision);
    if (!checked.success) {
      throw new ReviewStoreError("review decisions file is corrupt");
    }
  }
  return sortedDecisions(result.data.decisions);
}

// Write, fsync, then rename, then fsync the directory. A crash leaves either
// the old file or the new one, never an empty file.
export async function saveDecisions(
  path: string,
  decisions: readonly ReviewDecision[],
): Promise<void> {
  const file = {
    decisions: sortedDecisions(decisions).map((decision) => reviewDecisionSchema.parse(decision)),
    version: 1 as const,
  };
  await mkdir(dirname(path), { recursive: true });
  const temporary = `${path}.${randomBytes(12).toString("hex")}.tmp`;
  let created = false;
  try {
    const handle = await open(temporary, "wx", 0o600);
    created = true;
    try {
      await handle.writeFile(`${stableStringify(file)}\n`, { encoding: "utf8" });
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, path);
  } catch (error) {
    if (created) {
      await rm(temporary, { force: true });
    }
    throw error;
  }
  await syncDirectory(dirname(path));
}

export function upsertDecision(
  decisions: readonly ReviewDecision[],
  next: ReviewDecision,
): ReviewDecision[] {
  const parsed = reviewDecisionSchema.parse(next);
  const kept = decisions.filter((item) => item.case_key !== parsed.case_key);
  kept.push(parsed);
  return sortedDecisions(kept);
}
