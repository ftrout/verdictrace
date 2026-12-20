import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createNetServer, type Socket } from "node:net";

import { type Verdict } from "../baseline/rules.js";
import { VERDICT_RANK } from "../policy/engine.js";
import { stableStringify } from "../stable-json.js";
import { REVIEW_CSS, REVIEW_HTML, REVIEW_JS } from "./assets.js";
import { decisionsByKey, saveDecisions, upsertDecision } from "./decisions.js";
import { summarizeReview } from "./prepare.js";
import {
  MIN_DOWNGRADE_NOTE_LENGTH,
  reviewDecisionDraftSchema,
  reviewDecisionInputSchema,
  reviewDecisionSchema,
  type ReviewBundle,
  type ReviewCase,
  type ReviewDecision,
  type ReviewDecisionDraft,
  type ReviewSummary,
} from "./schema.js";

export const REVIEW_HOST = "127.0.0.1";
export const DEFAULT_REVIEW_PORT = 4173;
export const MAX_DECISION_BODY_BYTES = 64 * 1024;

const FAVICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" rx="3" fill="#6ea8ff"/></svg>';

export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  "Cache-Control": "no-store",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

export type ReviewServerOptions = {
  bundle: ReviewBundle;
  decisions: readonly ReviewDecision[];
  decisionsPath: string;
  now?: () => Date;
  port?: number;
};

export type ReviewServer = {
  close: () => Promise<void>;
  port: number;
  url: string;
};

type ServerState = {
  bundle: ReviewBundle;
  casesByKey: Map<string, ReviewCase>;
  decisions: ReviewDecision[];
  decisionsPath: string;
  now: () => Date;
  port: number;
  writeQueue: Promise<void>;
};

function send(
  res: ServerResponse,
  status: number,
  headers: Record<string, string>,
  body: string | Buffer,
): void {
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
  res.end(body);
}

function sendJson(
  res: ServerResponse,
  status: number,
  value: unknown,
  extra: Record<string, string> = {},
): void {
  send(
    res,
    status,
    { "Content-Type": "application/json; charset=utf-8", ...extra },
    `${stableStringify(value)}\n`,
  );
}

function sendText(
  res: ServerResponse,
  status: number,
  contentType: string,
  body: string,
  extra: Record<string, string> = {},
): void {
  send(res, status, { "Content-Type": contentType, ...extra }, body);
}

function methodNotAllowed(res: ServerResponse, allow: string): void {
  send(
    res,
    405,
    { Allow: allow, "Content-Type": "application/json; charset=utf-8" },
    '{"error":"method not allowed"}\n',
  );
}

function currentSummary(state: ServerState): ReviewSummary {
  const keys = new Set(state.decisions.map((item) => item.case_key));
  return summarizeReview(state.bundle.cases, keys);
}

function casesPayload(state: ServerState): unknown {
  return {
    cases: state.bundle.cases,
    decisions: state.decisions,
    summary: currentSummary(state),
  };
}

function exportPayload(state: ServerState): unknown {
  return {
    cases: state.bundle.cases,
    decisions: state.decisions,
    summary: currentSummary(state),
  };
}

function mediaType(header: string | undefined): string | undefined {
  if (header === undefined) {
    return undefined;
  }
  const [type] = header.split(";", 1);
  return type?.trim().toLowerCase();
}

function originAllowed(origin: string, port: number): boolean {
  return origin === `http://127.0.0.1:${port}` || origin === `http://localhost:${port}`;
}

function readHostHeader(head: string): string | undefined {
  const lines = head.split("\r\n").slice(1);
  let found: string | undefined;
  for (const line of lines) {
    const separator = line.indexOf(":");
    if (separator <= 0) {
      continue;
    }
    if (line.slice(0, separator).trim().toLowerCase() !== "host") {
      continue;
    }
    if (found !== undefined) {
      return "";
    }
    found = line.slice(separator + 1).trim();
  }
  return found;
}

function writeHostRejected(socket: Socket): void {
  const body = '{"error":"host not allowed"}\n';
  const headers = [
    "HTTP/1.1 403 Forbidden",
    ...Object.entries(SECURITY_HEADERS).map(([name, value]) => `${name}: ${value}`),
    "Content-Type: application/json; charset=utf-8",
    `Content-Length: ${Buffer.byteLength(body)}`,
    "Connection: close",
    "",
    body,
  ];
  socket.end(headers.join("\r\n"));
}

function hostAllowed(hostHeader: string | undefined, port: number): boolean {
  if (hostHeader === undefined) {
    return false;
  }
  const host = hostHeader.trim();
  if (host.length === 0) {
    return false;
  }
  const separator = host.lastIndexOf(":");
  if (separator <= 0 || separator === host.length - 1) {
    return false;
  }
  const hostname = host.slice(0, separator).toLowerCase();
  const hostPort = host.slice(separator + 1);
  if (hostname !== "127.0.0.1" && hostname !== "localhost") {
    return false;
  }
  return hostPort === String(port);
}

function readBody(req: IncomingMessage, limit: number): Promise<Buffer | "too_large"> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    let overflow = false;
    const finish = (value: Buffer | "too_large"): void => {
      if (settled) {
        return;
      }
      settled = true;
      resolve(value);
    };
    req.on("data", (chunk: Buffer | string) => {
      if (overflow) {
        return;
      }
      const buffer = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
      size += buffer.length;
      if (size > limit) {
        overflow = true;
        chunks.length = 0;
        finish("too_large");
        return;
      }
      chunks.push(buffer);
    });
    req.on("end", () => {
      finish(Buffer.concat(chunks));
    });
    req.on("error", (error: Error) => {
      if (!settled) {
        settled = true;
        reject(error);
      }
    });
  });
}

function rejectOversized(req: IncomingMessage, res: ServerResponse): void {
  sendJson(res, 413, { error: "payload too large" }, { Connection: "close" });
  const closeRequest = (): void => {
    req.destroy();
  };
  if (res.writableFinished) {
    closeRequest();
    return;
  }
  res.once("finish", closeRequest);
}

function compactDecision(decision: ReviewDecision): ReviewDecision {
  const next: ReviewDecision = {
    action: decision.action,
    case_key: decision.case_key,
    updated_at: decision.updated_at,
    verdict: decision.verdict,
  };
  if (decision.note !== undefined && decision.note.length > 0) {
    next.note = decision.note;
  }
  if (decision.reviewer !== undefined && decision.reviewer.length > 0) {
    next.reviewer = decision.reviewer;
  }
  return reviewDecisionSchema.parse(next);
}

function justified(draft: ReviewDecisionDraft): boolean {
  return (
    draft.reviewer !== undefined &&
    draft.reviewer.length > 0 &&
    draft.note !== undefined &&
    Array.from(draft.note).length >= MIN_DOWNGRADE_NOTE_LENGTH
  );
}

// The analyst verdict for this case, or the error to send. Escalate never
// ranks below the automated final; an override below it needs justification.
function resolveVerdict(
  item: ReviewCase,
  draft: ReviewDecisionDraft,
): { verdict: Verdict } | { error: string } {
  if (draft.action === "approve") {
    if (draft.verdict !== undefined && draft.verdict !== item.final) {
      return { error: "invalid verdict" };
    }
    return { verdict: item.final };
  }
  if (draft.verdict === undefined) {
    return { error: "invalid decision" };
  }
  const lower = VERDICT_RANK[draft.verdict] < VERDICT_RANK[item.final];
  if (draft.action === "escalate" && lower) {
    return { error: "escalate cannot lower the verdict" };
  }
  if (draft.action === "override" && lower && !justified(draft)) {
    return { error: "downgrade requires reviewer and note" };
  }
  return { verdict: draft.verdict };
}

async function handleDecision(
  state: ServerState,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  const origin = req.headers.origin;
  if (typeof origin === "string" && origin.length > 0 && !originAllowed(origin, state.port)) {
    sendJson(res, 403, { error: "origin not allowed" });
    return;
  }
  if (mediaType(req.headers["content-type"]) !== "application/json") {
    sendJson(res, 415, { error: "content-type must be application/json" });
    return;
  }
  const declared = req.headers["content-length"];
  if (typeof declared === "string" && declared.length > 0) {
    const length = Number(declared);
    if (!Number.isFinite(length) || length > MAX_DECISION_BODY_BYTES) {
      rejectOversized(req, res);
      return;
    }
  }
  let body: Buffer | "too_large";
  try {
    body = await readBody(req, MAX_DECISION_BODY_BYTES);
  } catch {
    sendJson(res, 400, { error: "invalid body" });
    return;
  }
  if (body === "too_large") {
    rejectOversized(req, res);
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString("utf8")) as unknown;
  } catch {
    sendJson(res, 400, { error: "invalid JSON" });
    return;
  }
  const draft = reviewDecisionDraftSchema.safeParse(parsed);
  if (!draft.success) {
    sendJson(res, 400, { error: "invalid decision" });
    return;
  }
  const item = state.casesByKey.get(draft.data.case_key);
  if (item === undefined) {
    sendJson(res, 400, { error: "unknown case_key" });
    return;
  }
  const resolved = resolveVerdict(item, draft.data);
  if ("error" in resolved) {
    sendJson(res, 400, { error: resolved.error });
    return;
  }
  const verdict = resolved.verdict;
  const input = reviewDecisionInputSchema.safeParse(parsed);
  if (!input.success) {
    sendJson(res, 400, { error: "invalid decision" });
    return;
  }
  const decision = compactDecision({
    action: input.data.action,
    case_key: input.data.case_key,
    updated_at: state.now().toISOString(),
    verdict,
    ...(input.data.note !== undefined && input.data.note.length > 0
      ? { note: input.data.note }
      : {}),
    ...(input.data.reviewer !== undefined && input.data.reviewer.length > 0
      ? { reviewer: input.data.reviewer }
      : {}),
  });

  const persist = state.writeQueue.then(async () => {
    const next = upsertDecision(state.decisions, decision);
    await saveDecisions(state.decisionsPath, next);
    state.decisions = next;
  });
  state.writeQueue = persist.catch(() => undefined);
  try {
    await persist;
  } catch {
    sendJson(res, 500, { error: "could not persist decision" });
    return;
  }
  sendJson(res, 200, { decision, summary: currentSummary(state) });
}

async function handle(
  state: ServerState,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  if (!hostAllowed(req.headers.host, state.port)) {
    sendJson(res, 403, { error: "host not allowed" });
    return;
  }
  let url: URL;
  try {
    url = new URL(req.url ?? "/", `http://${REVIEW_HOST}:${state.port}`);
  } catch {
    sendJson(res, 400, { error: "invalid URL" });
    return;
  }
  const method = req.method ?? "GET";
  const path = url.pathname;

  if (path === "/") {
    if (method !== "GET") {
      methodNotAllowed(res, "GET");
      return;
    }
    sendText(res, 200, "text/html; charset=utf-8", REVIEW_HTML);
    return;
  }
  if (path === "/favicon.svg" || path === "/favicon.ico") {
    if (method !== "GET") {
      methodNotAllowed(res, "GET");
      return;
    }
    sendText(res, 200, "image/svg+xml; charset=utf-8", FAVICON_SVG);
    return;
  }
  if (path === "/styles.css") {
    if (method !== "GET") {
      methodNotAllowed(res, "GET");
      return;
    }
    sendText(res, 200, "text/css; charset=utf-8", REVIEW_CSS);
    return;
  }
  if (path === "/app.js") {
    if (method !== "GET") {
      methodNotAllowed(res, "GET");
      return;
    }
    sendText(res, 200, "text/javascript; charset=utf-8", REVIEW_JS);
    return;
  }
  if (path === "/api/cases") {
    if (method !== "GET") {
      methodNotAllowed(res, "GET");
      return;
    }
    sendJson(res, 200, casesPayload(state));
    return;
  }
  if (path === "/api/export") {
    if (method !== "GET") {
      methodNotAllowed(res, "GET");
      return;
    }
    sendText(
      res,
      200,
      "application/json; charset=utf-8",
      `${stableStringify(exportPayload(state))}\n`,
      {
        "Content-Disposition": 'attachment; filename="verdictrace-review.json"',
      },
    );
    return;
  }
  if (path === "/api/decisions") {
    if (method !== "POST") {
      methodNotAllowed(res, "POST");
      return;
    }
    await handleDecision(state, req, res);
    return;
  }
  sendJson(res, 404, { error: "not found" });
}

export async function createReviewServer(options: ReviewServerOptions): Promise<ReviewServer> {
  const requestedPort = options.port ?? DEFAULT_REVIEW_PORT;
  const state: ServerState = {
    bundle: options.bundle,
    casesByKey: new Map(options.bundle.cases.map((item) => [item.case_key, item])),
    decisions: [...options.decisions],
    decisionsPath: options.decisionsPath,
    now: options.now ?? (() => new Date()),
    port: requestedPort,
    writeQueue: Promise.resolve(),
  };

  const server = createServer((req, res) => {
    void handle(state, req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: "internal error" });
      } else {
        res.end();
      }
    });
  });

  const sockets = new Set<Socket>();
  const gate = createNetServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => {
      sockets.delete(socket);
    });
    let buffer = Buffer.alloc(0);
    const onData = (chunk: Buffer): void => {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf("\r\n\r\n");
      if (end === -1) {
        if (buffer.length > 16_384) {
          socket.destroy();
        }
        return;
      }
      socket.off("data", onData);
      const host = readHostHeader(buffer.subarray(0, end).toString("latin1"));
      if (!hostAllowed(host, state.port)) {
        writeHostRejected(socket);
        return;
      }
      socket.unshift(buffer);
      server.emit("connection", socket);
    };
    socket.on("data", onData);
    socket.on("error", () => {
      socket.destroy();
    });
  });

  await new Promise<void>((resolve, reject) => {
    gate.once("error", reject);
    gate.listen(requestedPort, REVIEW_HOST, () => {
      gate.off("error", reject);
      const bound = gate.address();
      if (bound !== null && typeof bound !== "string") {
        state.port = bound.port;
      }
      resolve();
    });
  });

  const address = gate.address();
  if (address === null || typeof address === "string") {
    gate.close();
    throw new Error("review server did not bind a TCP port");
  }
  if (address.address !== REVIEW_HOST) {
    gate.close();
    throw new Error("review server must bind 127.0.0.1");
  }
  state.port = address.port;

  return {
    close: () =>
      new Promise((resolve, reject) => {
        for (const socket of sockets) {
          socket.destroy();
        }
        gate.close((error) => {
          server.close();
          if (error) {
            reject(error);
            return;
          }
          resolve();
        });
      }),
    port: address.port,
    url: `http://${REVIEW_HOST}:${address.port}`,
  };
}

export { decisionsByKey };
