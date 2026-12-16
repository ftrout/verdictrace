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
