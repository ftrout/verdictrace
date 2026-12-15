import { LoaderIoError, loadJsonlFile } from "./load/jsonl.js";
import { escapeControlChars, type LoadBatch } from "./load/normalize.js";

export type CliIo = {
  stdout: (chunk: string) => void;
  stderr: (chunk: string) => void;
};

const USAGE = [
  "Usage: verdictrace normalize <file>",
  "",
  "Normalize Suricata and Sysmon JSON lines into alerts.",
  "Writes one JSON object per alert to stdout, then a summary count.",
  "Rejected records are written to stderr and do not stop the batch.",
  "",
].join("\n");

export async function runCli(argv: readonly string[], io: CliIo): Promise<number> {
  const command = argv[0];
  if (command === "-h" || command === "--help") {
    io.stdout(USAGE);
    return 0;
  }
  if (command !== "normalize" || argv.length !== 2) {
    io.stderr(USAGE);
    return 2;
  }

  const filePath = argv[1];
  if (filePath === undefined || filePath.length === 0) {
    io.stderr(USAGE);
    return 2;
  }

  let batch: LoadBatch;
  try {
    batch = await loadJsonlFile(filePath);
  } catch (error) {
    if (error instanceof LoaderIoError) {
      io.stderr(`${error.message}\n`);
      return 1;
    }
    throw error;
  }

  for (const alert of batch.alerts) {
    io.stdout(`${JSON.stringify(alert)}\n`);
  }
  io.stdout(`summary normalized=${batch.alerts.length} rejected=${batch.rejected.length}\n`);
  for (const rejected of batch.rejected) {
    io.stderr(`${escapeControlChars(rejected.message)}\n`);
  }
  return 0;
}
