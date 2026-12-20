import { constants } from "node:fs";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";

import { z } from "zod";

import { escapeControlChars } from "../load/normalize.js";
import { nodeErrorCode } from "../shared.js";
import {
  MONTH_CALL_CAP,
  MONTH_COST_TICKS,
  RUN_CALL_CAP,
  RUN_COST_TICKS,
  TRIAGE_MODEL_ID,
} from "./config.js";

const entrySchema = z.strictObject({
  at: z.string().regex(/^\d{4}-\d{2}-\d{2}T/),
  calls: z
    .number()
    .int()
    .positive()
    .refine((value) => Number.isSafeInteger(value), "call count is out of range"),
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

export type LedgerEntry = z.infer<typeof entrySchema>;
type LedgerFile = z.infer<typeof ledgerSchema>;

export type LedgerProblem = "corrupt" | "empty" | "inconsistent" | "unreadable";

const LEDGER_MESSAGES: Record<LedgerProblem, string> = {
  corrupt: "ledger file is corrupt; refusing to continue. No model call was made.",
  empty: "ledger file is empty; refusing to reset the monthly cap. No model call was made.",
  inconsistent: "ledger month data is inconsistent; refusing to continue. No model call was made.",
  unreadable: "ledger file cannot be read. No model call was made.",
};

export class LedgerUnavailable extends Error {
  readonly problem: LedgerProblem;

  constructor(problem: LedgerProblem) {
    super(LEDGER_MESSAGES[problem]);
    this.name = "LedgerUnavailable";
    this.problem = problem;
  }
}

export class LedgerLocked extends Error {
  constructor(lockPath: string, detail: string) {
    super(
      `ledger is locked (${escapeControlChars(detail)}). No model call was made. If no other verdictrace process is running, remove ${escapeControlChars(lockPath)} manually and retry.`,
    );
    this.name = "LedgerLocked";
  }
}

export function ledgerLockPath(ledgerPath: string): string {
  return `${ledgerPath}.lock`;
}

type LockHooks = {
  exit?: (code: number) => void;
};

function monthPrefix(date: Date): string {
  return date.toISOString().slice(0, 7);
}

function emptyFile(): LedgerFile {
  return { calls: [], version: 1 };
}

// A timestamp counts toward the UTC month named by its prefix. An offset that
// falls in a different UTC month would under-count that month, so it is refused.
function assertConsistent(file: LedgerFile): void {
  const totals = new Map<string, { calls: number; ticks: bigint }>();
  for (const entry of file.calls) {
    const parsed = new Date(entry.at);
    if (!Number.isFinite(parsed.getTime())) {
      throw new LedgerUnavailable("inconsistent");
    }
    const prefix = entry.at.slice(0, 7);
    if (parsed.toISOString().slice(0, 7) !== prefix) {
      throw new LedgerUnavailable("inconsistent");
    }
    const current = totals.get(prefix) ?? { calls: 0, ticks: 0n };
    const calls = current.calls + entry.calls;
    const ticks = current.ticks + BigInt(entry.cost_ticks);
    if (!Number.isSafeInteger(calls) || ticks > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new LedgerUnavailable("inconsistent");
    }
    totals.set(prefix, { calls, ticks });
  }
}

async function readLedger(path: string): Promise<LedgerFile> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") {
      return emptyFile();
    }
    throw new LedgerUnavailable("unreadable");
  }
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  if (body.trim().length === 0) {
    throw new LedgerUnavailable("empty");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body) as unknown;
  } catch {
    throw new LedgerUnavailable("corrupt");
  }
  const result = ledgerSchema.safeParse(parsed);
  if (!result.success) {
    throw new LedgerUnavailable("corrupt");
  }
  assertConsistent(result.data);
  return result.data;
}

// Earlier months keep one entry per month and model with the summed calls and
// cost, dated the first of that month. The current month and any later month
// keep one entry per call. Totals per month are unchanged, so the caps are too.
function compactPastMonths(file: LedgerFile, month: string): LedgerFile {
  const past = new Map<string, LedgerEntry>();
  const kept: LedgerEntry[] = [];
  for (const entry of file.calls) {
    const prefix = entry.at.slice(0, 7);
    if (prefix >= month) {
      kept.push(entry);
      continue;
    }
    const key = JSON.stringify([prefix, entry.model]);
    const total = past.get(key);
    if (total === undefined) {
      past.set(key, { ...entry, at: `${prefix}-01T00:00:00.000Z` });
    } else {
      total.calls += entry.calls;
      total.cost_ticks += entry.cost_ticks;
    }
  }
  const compacted = [...past.values()].sort((left, right) =>
    left.at === right.at ? (left.model < right.model ? -1 : 1) : left.at < right.at ? -1 : 1,
  );
  return { calls: [...compacted, ...kept], version: file.version };
}

async function syncDirectory(path: string): Promise<void> {
  // Makes the rename durable on POSIX. Some platforms cannot open a directory;
  // the file itself was already synced, so that is not an error.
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

// Write, fsync, then rename, then fsync the directory. A crash leaves either
// the old ledger or the new one, never an empty file.
async function writeLedger(path: string, file: LedgerFile): Promise<void> {
  const temporary = `${path}.${process.pid}.tmp`;
  try {
    const handle = await open(
      temporary,
      constants.O_CREAT | constants.O_TRUNC | constants.O_WRONLY,
      0o600,
    );
    try {
      await handle.writeFile(`${JSON.stringify(file)}\n`, { encoding: "utf8" });
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
  await syncDirectory(dirname(path));
}

const LOCK_AT = /^at=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)$/;
const LOCK_PID = /^pid=([0-9]+)$/;

async function describeLock(lockPath: string): Promise<string> {
  try {
    const text = await readFile(lockPath, "utf8");
    let pid: string | undefined;
    let at: string | undefined;
    for (const line of text.split(/\r?\n/)) {
      const pidMatch = LOCK_PID.exec(line);
      if (pidMatch?.[1] !== undefined) {
        pid = pidMatch[1];
      }
      const atMatch = LOCK_AT.exec(line);
      if (atMatch?.[1] !== undefined) {
        at = atMatch[1];
      }
    }
    if (pid !== undefined && at !== undefined) {
      return `pid ${pid} since ${at}`;
    }
  } catch {
    return "an unreadable lock file";
  }
  return "an existing lock file";
}

function stopProcess(code: number): void {
  process.exit(code);
}

// The lock file is created with O_EXCL and is never stolen. A crash or SIGKILL
// leaves it in place; the operator removes it by hand.
export async function acquireLedgerLock(
  ledgerPath: string,
  hooks: LockHooks = {},
): Promise<() => Promise<void>> {
  const lockPath = ledgerLockPath(ledgerPath);
  const exit = hooks.exit ?? stopProcess;
  await mkdir(dirname(lockPath), { recursive: true });
  const at = new Date().toISOString();
  const body = `pid=${process.pid}\nat=${at}\n`;
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(lockPath, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  } catch (error) {
    if (nodeErrorCode(error) === "EEXIST") {
      throw new LedgerLocked(lockPath, await describeLock(lockPath));
    }
    throw new LedgerUnavailable("unreadable");
  }
  try {
    await handle.writeFile(body, { encoding: "utf8" });
    await handle.close();
  } catch (error) {
    await handle.close().catch(() => undefined);
    await rm(lockPath, { force: true });
    throw error;
  }

  let onSigint: () => void = () => undefined;
  let onSigterm: () => void = () => undefined;
  const detach = (): void => {
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
  };
  let releasePromise: Promise<void> | undefined;
  const release = (): Promise<void> => {
    if (releasePromise !== undefined) {
      return releasePromise;
    }
    detach();
    releasePromise = removeOwnedLock(lockPath, body);
    return releasePromise;
  };
  onSigint = (): void => {
    void release().finally(() => {
      exit(130);
    });
  };
  onSigterm = (): void => {
    void release().finally(() => {
      exit(143);
    });
  };
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);
  return release;
}

async function removeOwnedLock(lockPath: string, body: string): Promise<void> {
  try {
    const current = await readFile(lockPath, "utf8");
    if (current !== body) {
      return;
    }
    await rm(lockPath);
  } catch (error) {
    if (nodeErrorCode(error) === "ENOENT") {
      return;
    }
    process.stderr.write(
      "ledger lock could not be removed. If no verdictrace process is running, delete the lock file manually.\n",
    );
  }
}

// A reservation is the ledger entry written for one call before it is made.
export type Reservation = { entry: LedgerEntry; estimate: bigint };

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
  private directoryReady = false;
  // reserve and reconcile run one at a time, so the ledger file is never
  // written twice at once. A reservation still uses the estimate; the actual
  // cost replaces it in reconcile. Model calls themselves are not queued and
  // can overlap; only the ledger writes around them (each one fsynced) are.
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(path: string, now: () => Date, file: LedgerFile) {
    this.path = path;
    this.now = now;
    this.month = monthPrefix(now());
    this.file = compactPastMonths(file, this.month);
    let calls = 0;
    let ticks = 0n;
    for (const entry of this.file.calls) {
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

  private exclusive<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task, task);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async persist(): Promise<void> {
    if (!this.directoryReady) {
      await mkdir(dirname(this.path), { recursive: true });
      this.directoryReady = true;
    }
    await writeLedger(this.path, this.file);
  }

  // Returns null when a cap would be passed. Throws LedgerUnavailable when the
  // reservation cannot be written; no call may be made then.
  reserve(estimate: bigint): Promise<Reservation | null> {
    return this.exclusive(() => this.reserveNow(estimate));
  }

  reconcile(reservation: Reservation, actual: bigint): Promise<void> {
    return this.exclusive(() => this.reconcileNow(reservation, actual));
  }

  private async reserveNow(estimate: bigint): Promise<Reservation | null> {
    if (this.stopped) {
      return null;
    }
    if (estimate < 0n) {
      this.stopped = true;
      return null;
    }
    if (this.calls + 1 > RUN_CALL_CAP || this.monthCalls + 1 > MONTH_CALL_CAP) {
      this.stopped = true;
      return null;
    }
    if (
      this.runTicks + estimate > RUN_COST_TICKS ||
      this.monthTicks + estimate > MONTH_COST_TICKS
    ) {
      this.stopped = true;
      return null;
    }
    if (!Number.isSafeInteger(Number(estimate))) {
      this.stopped = true;
      return null;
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
      await this.persist();
    } catch {
      const index = this.file.calls.lastIndexOf(entry);
      if (index >= 0) {
        this.file.calls.splice(index, 1);
      }
      this.calls -= 1;
      this.runTicks -= estimate;
      this.monthCalls -= 1;
      this.monthTicks -= estimate;
      this.stopped = true;
      throw new LedgerUnavailable("unreadable");
    }
    return { entry, estimate };
  }

  private async reconcileNow(reservation: Reservation, actual: bigint): Promise<void> {
    const { entry, estimate } = reservation;
    const charged = actual >= 0n ? actual : estimate;
    const delta = charged - estimate;
    this.runTicks += delta;
    this.monthTicks += delta;
    if (this.runTicks > RUN_COST_TICKS || this.monthTicks > MONTH_COST_TICKS) {
      this.stopped = true;
    }
    if (Number.isSafeInteger(Number(charged))) {
      entry.cost_ticks = Number(charged);
    }
    try {
      await this.persist();
    } catch {
      this.stopped = true;
    }
  }
}
