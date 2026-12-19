import { writeRejections, type CliIo } from "../cli-shared.js";
import { ReviewStoreError, loadDecisions } from "./decisions.js";
import { loadReviewBundle } from "./prepare.js";
import { createReviewServer, DEFAULT_REVIEW_PORT, type ReviewServer } from "./server.js";

export type ReviewCommand = {
  decisionsPath: string;
  filePath: string;
  port: number;
  triagePath: string | undefined;
  windowMinutes: number;
};

export { DEFAULT_REVIEW_PORT };

function waitForShutdown(): Promise<void> {
  return new Promise((resolve) => {
    const stop = (): void => {
      process.off("SIGINT", stop);
      process.off("SIGTERM", stop);
      resolve();
    };
    process.on("SIGINT", stop);
    process.on("SIGTERM", stop);
  });
}

export async function executeReview(command: ReviewCommand, io: CliIo): Promise<number> {
  const loaded = await loadReviewBundle(
    io,
    command.filePath,
    command.windowMinutes,
    command.triagePath,
  );
  if (typeof loaded === "number") {
    return loaded;
  }

  let decisions;
  try {
    decisions = await loadDecisions(command.decisionsPath);
  } catch (error) {
    if (error instanceof ReviewStoreError) {
      io.stderr(`${error.message}\n`);
      return 1;
    }
    throw error;
  }

  let server: ReviewServer;
  try {
    server = await createReviewServer({
      bundle: loaded.bundle,
      decisions,
      decisionsPath: command.decisionsPath,
      port: command.port,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : "review server failed to start";
    io.stderr(`${message}\n`);
    return 1;
  }

  io.stderr(
    `review listening on http://127.0.0.1:${server.port} cases=${loaded.bundle.cases.length} decisions=${command.decisionsPath}\n`,
  );
  writeRejections(io, loaded.batch);

  try {
    await waitForShutdown();
  } finally {
    await server.close();
  }
  return 0;
}
