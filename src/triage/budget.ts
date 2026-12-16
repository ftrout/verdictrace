import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

import { z } from "zod";

import {
  MONTH_CALL_CAP,
  MONTH_COST_TICKS,
  RUN_CALL_CAP,
  RUN_COST_TICKS,
  TRIAGE_MODEL_ID,
} from "./config.js";

const entrySchema = z.strictObject({
  at: z.string().regex(/^\d{4}-\d{2}-\d{2}T/),
  calls: z.number().int().positive(),
  cost_ticks: z
    .number()
    .int()
    .nonnegative()
    .refine((value) => Number.isSafeInteger(value), "cost ticks are out of range"),
  model: z.string().min(1).max(128),
});

const ledgerSchema = z.strictObject({
  calls: z.array(entrySchema),
  version: z.literal(1),
});

type LedgerEntry = z.infer<typeof entrySchema>;
type LedgerFile = z.infer<typeof ledgerSchema>;

export class LedgerUnavailable extends Error {
  constructor() {
    super("ledger unreadable");
    this.name = "LedgerUnavailable";
  }
}

function monthPrefix(date: Date): string {
  return date.toISOString().slice(0, 7);
}

function emptyFile(): LedgerFile {
  return { calls: [], version: 1 };
}

async function readLedger(path: string): Promise<LedgerFile> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    const code =
      typeof error === "object" && error !== null && "code" in error ? error.code : undefined;
    if (code === "ENOENT") {
      return emptyFile();
    }
    throw new LedgerUnavailable();
  }
  if (text.trim().length === 0) {
    return emptyFile();
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    throw new LedgerUnavailable();
  }
  const result = ledgerSchema.safeParse(parsed);
  if (!result.success) {
    throw new LedgerUnavailable();
  }
  return result.data;
}

async function writeLedger(path: string, file: LedgerFile): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  const temporary = `${path}.${process.pid}.tmp`;
  await writeFile(temporary, `${JSON.stringify(file)}\n`, { encoding: "utf8", mode: 0o600 });
  try {
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
}

export class Ledger {
  readonly path: string;
  readonly now: () => Date;
  calls = 0;
  stopped = false;
  private readonly file: LedgerFile;
  private readonly month: string;
  private monthCalls: number;
  private monthTicks: bigint;
  private runTicks = 0n;

  private constructor(path: string, now: () => Date, file: LedgerFile) {
    this.path = path;
    this.now = now;
    this.file = file;
    this.month = monthPrefix(now());
    let calls = 0;
    let ticks = 0n;
    for (const entry of file.calls) {
      if (!entry.at.startsWith(this.month)) {
        continue;
      }
      calls += entry.calls;
      ticks += BigInt(entry.cost_ticks);
    }
    this.monthCalls = calls;
    this.monthTicks = ticks;
  }

  static async open(path: string, now: () => Date): Promise<Ledger> {
    const file = await readLedger(path);
    return new Ledger(path, now, file);
  }

  async reserve(estimate: bigint): Promise<boolean> {
    if (this.stopped) {
      return false;
    }
    if (estimate < 0n) {
      this.stopped = true;
      return false;
    }
    if (this.calls + 1 > RUN_CALL_CAP || this.monthCalls + 1 > MONTH_CALL_CAP) {
      this.stopped = true;
      return false;
    }
    if (
      this.runTicks + estimate > RUN_COST_TICKS ||
      this.monthTicks + estimate > MONTH_COST_TICKS
    ) {
      this.stopped = true;
      return false;
    }
    if (!Number.isSafeInteger(Number(estimate))) {
      this.stopped = true;
      return false;
    }

    this.calls += 1;
    this.runTicks += estimate;
    this.monthCalls += 1;
    this.monthTicks += estimate;
    const entry: LedgerEntry = {
      at: this.now().toISOString(),
      calls: 1,
      cost_ticks: Number(estimate),
      model: TRIAGE_MODEL_ID,
    };
    this.file.calls.push(entry);
    try {
      await writeLedger(this.path, this.file);
    } catch {
      this.file.calls.pop();
      this.calls -= 1;
      this.runTicks -= estimate;
      this.monthCalls -= 1;
      this.monthTicks -= estimate;
      this.stopped = true;
      throw new LedgerUnavailable();
    }
    return true;
  }

  async reconcile(estimate: bigint, actual: bigint): Promise<void> {
    const charged = actual >= 0n ? actual : estimate;
    const delta = charged - estimate;
    this.runTicks += delta;
    this.monthTicks += delta;
    if (this.runTicks > RUN_COST_TICKS || this.monthTicks > MONTH_COST_TICKS) {
      this.stopped = true;
    }
    const last = this.file.calls[this.file.calls.length - 1];
    if (last !== undefined && Number.isSafeInteger(Number(charged))) {
      last.cost_ticks = Number(charged);
    }
    try {
      await writeLedger(this.path, this.file);
    } catch {
      this.stopped = true;
    }
  }
}
