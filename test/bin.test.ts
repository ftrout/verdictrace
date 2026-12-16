import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const ALERT_COUNT = 80_001;
const RUNS = 5;

const ALERT_LINE =
  '{"event_type":"alert","timestamp":"2024-06-01T00:00:00.000Z","alert":{"signature":"SYNTHETIC ET INFO Lab Heartbeat","severity":3}}\n';

function compileBin(outDir: string): string {
  execFileSync(
    process.execPath,
    [
      join(repoRoot, "node_modules", "typescript", "lib", "tsc.js"),
      "-p",
      "tsconfig.build.json",
      "--outDir",
      outDir,
      "--pretty",
      "false",
    ],
    { cwd: repoRoot, stdio: "pipe" },
  );
  return join(outDir, "bin.js");
}

function countAlertLines(stdout: string): number {
  const lines = stdout.split("\n").filter((line) => line.length > 0);
  const alerts = lines.filter((line) => line.startsWith("{"));
  for (const line of alerts) {
    JSON.parse(line);
  }
  const extras = lines.filter((line) => !line.startsWith("{"));
  if (extras.some((line) => !line.startsWith("summary "))) {
    throw new Error(`unexpected stdout line: ${extras.join(" | ")}`);
  }
  return alerts.length;
}

function runNormalize(
  binPath: string,
  filePath: string,
): Promise<{ code: number | null; stderr: string; stdout: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, "normalize", filePath], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdout = child.stdout;
    const stderr = child.stderr;
    stdout.setEncoding("utf8");
    stderr.setEncoding("utf8");
    let out = "";
    let err = "";
    stdout.on("data", (chunk: string) => {
      out += chunk;
    });
    stderr.on("data", (chunk: string) => {
      err += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      resolve({ code, stderr: err, stdout: out });
    });
  });
}

function runHead(
  binPath: string,
  filePath: string,
): Promise<{ code: number | null; head: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [binPath, "normalize", filePath], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    const head = spawn("head", ["-1"], { stdio: ["pipe", "pipe", "pipe"] });
    const childStdout = child.stdout;
    const childStderr = child.stderr;
    const headStdin = head.stdin;
    const headStdout = head.stdout;

    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      head.kill("SIGKILL");
    }, 20_000);

    childStdout.pipe(headStdin);
    childStdout.on("error", () => {
      // The reader may close the pipe before this process finishes writing.
    });
    headStdin.on("error", () => {
      // head exits after one line and closes its stdin.
    });
    childStderr.setEncoding("utf8");
    headStdout.setEncoding("utf8");
    let err = "";
    let out = "";
    childStderr.on("data", (chunk: string) => {
      err += chunk;
    });
    headStdout.on("data", (chunk: string) => {
      out += chunk;
    });

    let childCode: number | null = null;
    let childClosed = false;
    let headClosed = false;
    const finish = (): void => {
      if (!childClosed || !headClosed) {
        return;
      }
      clearTimeout(timer);
      resolve({ code: childCode, head: out, stderr: err });
    };
    child.on("error", reject);
    head.on("error", reject);
    child.on("close", (code) => {
      childCode = code;
      childClosed = true;
      finish();
    });
    head.on("close", () => {
      headClosed = true;
      finish();
    });
  });
}

describe("piped normalize", () => {
  let directory: string;
  let binPath: string;
  let bigPath: string;

  beforeAll(async () => {
    directory = await mkdtemp(join(tmpdir(), "verdictrace-pipe-"));
    // Emit next to the repo so Node can resolve zod from node_modules.
    binPath = compileBin(join(repoRoot, "dist"));
    bigPath = join(directory, "big.jsonl");
    await writeFile(bigPath, ALERT_LINE.repeat(ALERT_COUNT));
  }, 60_000);

  afterAll(async () => {
    await rm(directory, { recursive: true, force: true });
  });

  it("keeps every alert line when stdout is a pipe", async () => {
    const counts: number[] = [];
    for (let run = 0; run < RUNS; run += 1) {
      const result = await runNormalize(binPath, bigPath);
      expect(result.code).toBe(0);
      expect(result.stderr).not.toContain("EPIPE");
      expect(result.stderr).not.toMatch(/\bat\b/);
      counts.push(countAlertLines(result.stdout));
    }
    expect(counts).toEqual(Array.from({ length: RUNS }, () => ALERT_COUNT));
  }, 120_000);

  it("exits 0 without a stack trace when the reader stops at head -1", async () => {
    const result = await runHead(binPath, bigPath);
    expect(result.code).toBe(0);
    expect(result.head.trim().startsWith("{")).toBe(true);
    expect(result.head.trim().split("\n")).toHaveLength(1);
    expect(result.stderr).not.toContain("EPIPE");
    expect(result.stderr).not.toContain("Unhandled");
    expect(result.stderr).not.toMatch(/^\s+at /m);
  }, 30_000);
});
