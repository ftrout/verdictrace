#!/usr/bin/env node
import { runCli } from "./cli.js";

// `normalize big.jsonl | head -1` closes stdout while writes are still queued.
// Without this listener Node prints an unhandled EPIPE stack and exits 1.
// The consumer already stopped reading, so leave quietly with code 0.
process.stdout.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code === "EPIPE") {
    process.exit(0);
  }
  throw error;
});

// A closed or full stderr must not turn a successful run into exit 1.
// Stdout errors other than EPIPE still fail the process.
process.stderr.on("error", (error: NodeJS.ErrnoException) => {
  if (error.code === "EPIPE" || error.code === "ENOSPC") {
    return;
  }
  throw error;
});

const code = await runCli(process.argv.slice(2), {
  stdout: (chunk: string) => {
    process.stdout.write(chunk);
  },
  stderr: (chunk: string) => {
    process.stderr.write(chunk);
  },
});

// process.exit() returns before the pipe drains, so a large stdout is truncated.
process.exitCode = code;
