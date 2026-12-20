import { MIN_DOWNGRADE_NOTE_LENGTH } from "./schema.js";

export const REVIEW_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Verdictrace Review</title>
    <link rel="icon" href="/favicon.svg" type="image/svg+xml" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <header class="topbar">
      <div class="brand">
        <p class="eyebrow">Local analyst review</p>
        <h1>Verdictrace</h1>
      </div>
      <dl class="stats" id="stats"></dl>
      <a class="export" id="export" href="/api/export">Export JSON</a>
    </header>
    <main class="layout">
      <section class="queue" aria-label="Case queue">
        <div class="filters">
          <label>
            Search
            <input id="search" type="search" autocomplete="off" placeholder="Key, host, user, IP, signature, CVE, ATT&amp;CK" />
          </label>
          <label>
            Verdict
            <select id="filter-verdict">
              <option value="">All verdicts</option>
              <option value="likely_malicious">Likely malicious</option>
              <option value="needs_review">Needs review</option>
              <option value="likely_benign">Likely benign</option>
            </select>
          </label>
          <label>
            Status
            <select id="filter-status">
              <option value="">All cases</option>
              <option value="unreviewed">Unreviewed</option>
              <option value="reviewed">Reviewed</option>
            </select>
          </label>
          <label class="check">
            <input id="filter-flagged" type="checkbox" />
            Flagged only
          </label>
        </div>
        <p class="hint">Use j/k or arrow keys to move through the queue.</p>
        <ul id="queue" class="queue-list"></ul>
      </section>
      <section class="detail" id="detail" aria-live="polite">
        <p class="empty">Select a case to review.</p>
      </section>
    </main>
    <script src="/app.js" defer></script>
  </body>
</html>
`;

export const REVIEW_CSS = `:root {
  color-scheme: dark;
  --bg: #0b1220;
  --panel: #121a2b;
  --panel-2: #182338;
  --line: #2a3a55;
  --text: #e7eefc;
  --muted: #93a4c3;
  --accent: #6ea8ff;
  --malicious: #ff6b7a;
  --review: #f0c14d;
  --benign: #5dcea6;
  --flag: #d08cff;
  --shadow: 0 12px 40px rgba(0, 0, 0, 0.28);
  font-family: "Segoe UI", "Helvetica Neue", sans-serif;
}

* {
  box-sizing: border-box;
}

html,
body {
  margin: 0;
  min-height: 100%;
  max-width: 100%;
  overflow-x: hidden;
  background: radial-gradient(circle at top, #15213a 0%, var(--bg) 42%);
  color: var(--text);
}

body {
  min-height: 100vh;
}

.topbar {
  display: grid;
  grid-template-columns: auto 1fr auto;
  gap: 1rem;
  align-items: center;
  padding: 1rem 1.25rem;
  border-bottom: 1px solid var(--line);
  background: rgba(11, 18, 32, 0.92);
  position: sticky;
  top: 0;
  z-index: 2;
}

.brand h1,
.brand p,
.hint,
.empty,
.meta,
.panel h2,
.queue-item p {
  margin: 0;
}

.eyebrow {
  color: var(--muted);
  font-size: 0.75rem;
  letter-spacing: 0.08em;
  text-transform: uppercase;
}

.stats {
  display: flex;
  flex-wrap: wrap;
  gap: 0.6rem;
  margin: 0;
}

.stat {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 999px;
  padding: 0.35rem 0.7rem;
  min-width: 6.5rem;
}

.stat dt {
  color: var(--muted);
  font-size: 0.7rem;
}

.stat dd {
  margin: 0;
  font-weight: 650;
}

.export,
button,
select,
input,
textarea {
  font: inherit;
}

.export,
button.primary {
  background: var(--accent);
  color: #08111f;
  border: 0;
  border-radius: 0.6rem;
  padding: 0.65rem 0.9rem;
  text-decoration: none;
  font-weight: 700;
  cursor: pointer;
}

.layout {
  display: grid;
  grid-template-columns: minmax(280px, 380px) minmax(0, 1fr);
  min-height: calc(100vh - 5.5rem);
}

.queue,
.detail {
  min-width: 0;
  padding: 1rem;
}

.queue {
  border-right: 1px solid var(--line);
  background: rgba(18, 26, 43, 0.7);
}

.filters {
  display: grid;
  gap: 0.7rem;
}

.filters label,
.decision label {
  display: grid;
  gap: 0.3rem;
  color: var(--muted);
  font-size: 0.85rem;
}

.check {
  display: flex !important;
  align-items: center;
  gap: 0.5rem;
  white-space: nowrap;
}

input,
select,
textarea {
  width: 100%;
  max-width: 100%;
  background: var(--panel-2);
  color: var(--text);
  border: 1px solid var(--line);
  border-radius: 0.5rem;
  padding: 0.55rem 0.65rem;
}

input[type="checkbox"] {
  width: auto;
  padding: 0;
}

textarea {
  min-height: 6rem;
  resize: vertical;
}

.hint,
.empty,
.muted {
  color: var(--muted);
}

.hint {
  margin: 0.8rem 0;
  font-size: 0.8rem;
}

.queue-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: grid;
  gap: 0.55rem;
}

.queue-item {
  width: 100%;
  text-align: left;
  background: var(--panel);
  color: inherit;
  border: 1px solid var(--line);
  border-radius: 0.75rem;
  padding: 0.75rem;
  cursor: pointer;
}

.queue-item.active {
  border-color: var(--accent);
  box-shadow: var(--shadow);
}

.queue-item .row,
.verdict-head,
.chips,
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  align-items: center;
}

.queue-item .meta-line,
.queue-item .key {
  font-size: 0.78rem;
  color: var(--muted);
  overflow-wrap: anywhere;
  word-break: break-word;
}

.badge {
  border-radius: 999px;
  padding: 0.15rem 0.5rem;
  font-size: 0.75rem;
  font-weight: 700;
}

.badge.likely_malicious {
  background: rgba(255, 107, 122, 0.16);
  color: var(--malicious);
}

.badge.needs_review {
  background: rgba(240, 193, 77, 0.16);
  color: var(--review);
}

.badge.likely_benign {
  background: rgba(93, 206, 166, 0.16);
  color: var(--benign);
}

.badge.flagged {
  background: rgba(208, 140, 255, 0.16);
  color: var(--flag);
}

.detail-grid,
.panels {
  display: grid;
  gap: 0.9rem;
}

.panel {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 0.9rem;
  max-width: 100%;
  min-width: 0;
  padding: 1rem;
  box-shadow: var(--shadow);
}

.panel h2 {
  font-size: 1rem;
  margin-bottom: 0.7rem;
}

.columns {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 0.5rem;
}

.column {
  background: var(--panel-2);
  border-radius: 0.6rem;
  padding: 0.55rem;
}

.column span {
  display: block;
  color: var(--muted);
  font-size: 0.72rem;
}

.meta-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0.45rem 1rem;
}

.meta-grid > *,
.meta-grid div {
  min-width: 0;
  overflow-wrap: anywhere;
  word-break: break-word;
}

.alert,
.finding,
.cve,
.technique {
  background: var(--panel-2);
  border-radius: 0.6rem;
  padding: 0.7rem;
  margin-top: 0.5rem;
  overflow-wrap: anywhere;
}

pre.alert-body {
  margin: 0.4rem 0 0;
  white-space: pre-wrap;
  font-size: 0.8rem;
}

.feedback {
  min-height: 1.2rem;
  color: var(--benign);
}

[hidden] {
  display: none !important;
}

.badge.analyst {
  background: transparent;
  border: 1px solid currentColor;
}

.badge.warn,
.feedback.error,
.warning,
.required {
  color: var(--malicious);
}

.badge.warn {
  background: rgba(255, 107, 122, 0.16);
}

.warning {
  margin: 0;
  font-weight: 650;
}

.notice {
  margin: 0;
  color: var(--review);
}

.field-hint {
  margin: 0;
  font-size: 0.8rem;
  color: var(--muted);
}

.banner {
  display: grid;
  gap: 0.35rem;
  padding: 0.9rem 1rem;
  border: 1px solid var(--malicious);
  border-radius: 0.9rem;
  background: rgba(255, 107, 122, 0.1);
  overflow-wrap: anywhere;
}

.untrusted-tag {
  margin-right: 0.4rem;
  padding: 0 0.35rem;
  border: 1px solid var(--line);
  border-radius: 0.3rem;
  font-size: 0.68rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

.untrusted {
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
}

button.primary.danger {
  background: var(--malicious);
}

button:disabled,
select:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

@media (max-width: 980px) {
  .topbar {
    position: static;
    grid-template-columns: 1fr;
  }

  .layout,
  .columns,
  .meta-grid {
    grid-template-columns: minmax(0, 1fr);
  }

  .queue {
    border-right: 0;
    border-bottom: 1px solid var(--line);
  }

  .export {
    display: inline-block;
    text-align: center;
  }
}
`;

export const REVIEW_JS = `"use strict";

const state = {
  cases: [],
  decisions: {},
  summary: null,
  selected: null,
  visible: [],
};

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (key === "className") {
        node.className = value;
      } else if (key === "text") {
        node.textContent = value;
      } else if (key.startsWith("on") && typeof value === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (value !== undefined && value !== null) {
        node.setAttribute(key, String(value));
      }
    }
  }
  for (const child of children || []) {
    if (child) {
      node.append(child);
    }
  }
  return node;
}

function text(value) {
  if (value === null || value === undefined || value === "") {
    return "—";
  }
  return String(value);
}

function verdictLabel(verdict) {
  if (verdict === "likely_malicious") {
    return "Likely malicious";
  }
  if (verdict === "needs_review") {
    return "Needs review";
  }
  if (verdict === "likely_benign") {
    return "Likely benign";
  }
  return text(verdict);
}

function decisionFor(caseKey) {
  return state.decisions[caseKey] || null;
}

const RANK = { likely_benign: 0, needs_review: 1, likely_malicious: 2 };
const VERDICTS = ["likely_malicious", "needs_review", "likely_benign"];
const MIN_NOTE = ${MIN_DOWNGRADE_NOTE_LENGTH};

// The verdicts the server accepts for this action on a case whose automated
// verdict is final: approve keeps final, escalate never ranks below it.
function allowedVerdicts(action, final) {
  if (action === "approve") {
    return [final];
  }
  if (action === "escalate") {
    return VERDICTS.filter((verdict) => verdict !== "likely_benign" && RANK[verdict] >= RANK[final]);
  }
  return VERDICTS.slice();
}

function isLower(verdict, final) {
  return RANK[verdict] < RANK[final];
}

function noteLength(value) {
  return Array.from(String(value || "").trim()).length;
}

function actionLabel(action) {
  if (action === "approve") {
    return "Approved";
  }
  if (action === "escalate") {
    return "Escalated";
  }
  return "Override";
}

// "stale": an approval of a verdict the pipeline no longer gives.
// "downgraded": the analyst verdict ranks below the automated one.
function decisionStatus(item, decision) {
  if (!decision) {
    return null;
  }
  if (decision.action === "approve" && decision.verdict !== item.final) {
    return "stale";
  }
  return isLower(decision.verdict, item.final) ? "downgraded" : null;
}

function unjustified(decision) {
  return !decision.reviewer || noteLength(decision.note) < MIN_NOTE;
}

function haystack(item) {
  const parts = [
    item.case_key,
    item.case.host,
    item.case.user,
    item.case.src_ip,
    item.case.dest_ip,
  ];
  for (const member of item.case.members || []) {
    parts.push(member.signature, member.rule, member.id);
  }
  for (const alert of item.alerts || []) {
    if (alert && typeof alert === "object") {
      parts.push(alert.signature, alert.rule, alert.host, alert.user, alert.src_ip, alert.dest_ip);
    }
  }
  for (const cve of item.cves || []) {
    parts.push(cve.cve_id);
  }
  for (const technique of item.techniques || []) {
    parts.push(technique.technique_id, technique.name);
  }
  return parts.filter(Boolean).join(" ").toLowerCase();
}

function matches(item) {
  const query = document.getElementById("search").value.trim().toLowerCase();
  const verdict = document.getElementById("filter-verdict").value;
  const status = document.getElementById("filter-status").value;
  const flaggedOnly = document.getElementById("filter-flagged").checked;
  if (verdict && item.final !== verdict) {
    return false;
  }
  const reviewed = Boolean(decisionFor(item.case_key));
  if (status === "reviewed" && !reviewed) {
    return false;
  }
  if (status === "unreviewed" && reviewed) {
    return false;
  }
  if (flaggedOnly && !item.flagged) {
    return false;
  }
  if (query && !haystack(item).includes(query)) {
    return false;
  }
  return true;
}

function renderStats() {
  const root = document.getElementById("stats");
  root.replaceChildren();
  const summary = state.summary || {
    total: 0,
    reviewed: 0,
    unreviewed: 0,
    flagged: 0,
    by_final: { likely_malicious: 0, needs_review: 0, likely_benign: 0 },
  };
  const rows = [
    ["Cases", summary.total],
    ["Malicious", summary.by_final.likely_malicious],
    ["Needs review", summary.by_final.needs_review],
    ["Benign", summary.by_final.likely_benign],
    ["Reviewed", summary.reviewed],
    ["Unreviewed", summary.unreviewed],
    ["Flagged", summary.flagged],
  ];
  for (const [label, value] of rows) {
    root.append(
      el("div", { className: "stat" }, [
        el("dt", { text: label }),
        el("dd", { text: String(value) }),
      ]),
    );
  }
}

function renderQueue() {
  const root = document.getElementById("queue");
  root.replaceChildren();
  state.visible = state.cases.filter(matches);
  if (state.visible.length === 0) {
    root.append(el("li", { className: "empty", text: "No cases match the current filters." }));
    return;
  }
  for (const item of state.visible) {
    const decision = decisionFor(item.case_key);
    const status = decisionStatus(item, decision);
    const title = text((item.case.members && item.case.members[0] && item.case.members[0].signature) || item.case_key);
    const button = el(
      "button",
      {
        className: "queue-item" + (state.selected === item.case_key ? " active" : ""),
        type: "button",
        onClick: () => selectCase(item.case_key),
      },
      [
        el("div", { className: "row" }, [
          el("span", { className: "badge " + item.final, text: verdictLabel(item.final) }),
          item.flagged ? el("span", { className: "badge flagged", text: "Flagged" }) : null,
          el("span", {
            className: "muted",
            text: decision ? actionLabel(decision.action) + " →" : "Unreviewed",
          }),
          decision
            ? el("span", { className: "badge analyst " + decision.verdict, text: verdictLabel(decision.verdict) })
            : null,
          status === "downgraded" ? el("span", { className: "badge warn", text: "Downgraded" }) : null,
          status === "stale"
            ? el("span", { className: "badge warn", text: "Automated verdict changed since review" })
            : null,
        ]),
        el("p", {
          className: "meta-line",
          text: text(item.case.host) + " · " + text(item.case.user) + " · " + item.case.alert_count + " alerts",
        }),
        item.injection.detected
          ? el("p", { className: "meta-line" }, [
              el("span", { className: "untrusted-tag", text: "Untrusted text" }),
              el("span", { className: "untrusted", text: title }),
            ])
          : el("p", { className: "meta-line", text: title }),
      ],
    );
    root.append(el("li", null, [button]));
  }
}

function field(label, value) {
  return el("div", null, [
    el("div", { className: "muted", text: label }),
    el("div", { text: text(value) }),
  ]);
}

function renderDetail() {
  const root = document.getElementById("detail");
  root.replaceChildren();
  const item = state.cases.find((entry) => entry.case_key === state.selected);
  if (!item) {
    root.append(el("p", { className: "empty", text: "Select a case to review." }));
    return;
  }
  const decision = decisionFor(item.case_key);
  const verdictHead = el("div", { className: "panel" }, [
    el("div", { className: "verdict-head" }, [
      el("span", { className: "badge " + item.final, text: verdictLabel(item.final) }),
      el("span", { className: "muted", text: "decided_by: " + item.decided_by }),
      el("span", { className: "muted", text: "auto_close: " + String(item.auto_close) }),
    ]),
    el("div", { className: "columns" }, [
      column("Rules", item.rules),
      column("Tamper", item.tamper),
      column("Enrich", item.enrichment),
      column("ATT&CK", item.attack),
      column("LLM", item.llm),
    ]),
  ]);

  const action = el("select", { id: "decision-action" }, [
    el("option", { value: "approve", text: "Approve automated verdict" }),
    el("option", { value: "override", text: "Override verdict" }),
    el("option", { value: "escalate", text: "Escalate" }),
  ]);
  const verdict = el("select", { id: "decision-verdict" });
  const reviewer = el("input", { id: "decision-reviewer", maxlength: "120" });
  const note = el("textarea", { id: "decision-note", maxlength: "2000" });
  const required = () => el("span", { className: "required", text: " (required)", hidden: "" });
  const reviewerMark = required();
  const noteMark = required();
  const noteHint = el("p", { className: "field-hint", id: "decision-note-hint", hidden: "" });
  note.setAttribute("aria-describedby", "decision-note-hint");
  const warning = el("p", { className: "warning", id: "decision-warning", hidden: "" });
  const submit = el("button", { className: "primary", type: "submit", text: "Save decision" });
  const notices = [];
  const status = decisionStatus(item, decision);
  if (status === "stale") {
    notices.push(el("p", { className: "notice", text: "Automated verdict changed since review." }));
  } else if (status === "downgraded" && unjustified(decision)) {
    notices.push(el("p", { className: "notice", text: "No justification recorded for this downgrade." }));
  }
  verdict.append(el("option", { value: decision ? decision.verdict : item.final }));
  if (decision) {
    action.value = decision.action;
    reviewer.value = decision.reviewer || "";
    note.value = decision.note || "";
  }

  // Rebuild the verdict choices for the action and show the downgrade
  // requirements. Nothing here decides what is accepted; the server does.
  function sync() {
    const previous = verdict.value;
    const allowed = allowedVerdicts(action.value, item.final);
    verdict.replaceChildren();
    for (const value of allowed) {
      const lower = action.value === "override" && isLower(value, item.final);
      verdict.append(
        el("option", { value: value, text: verdictLabel(value) + (lower ? " (lower than automated)" : "") }),
      );
    }
    verdict.value = allowed.includes(previous) ? previous : allowed.includes(item.final) ? item.final : allowed[allowed.length - 1];
    verdict.disabled = action.value === "approve";
    const downgrade = action.value === "override" && isLower(verdict.value, item.final);
    for (const node of [reviewerMark, noteMark, noteHint, warning]) {
      node.hidden = !downgrade;
    }
    reviewer.setAttribute("aria-required", String(downgrade));
    note.setAttribute("aria-required", String(downgrade));
    noteHint.textContent =
      "At least " + MIN_NOTE + " characters (" + noteLength(note.value) + "/" + MIN_NOTE + ").";
    warning.textContent =
      "Lower " + verdictLabel(item.final) + " → " + verdictLabel(verdict.value) +
      ". A reviewer and a note are required.";
    submit.textContent = downgrade ? "Confirm downgrade to " + verdictLabel(verdict.value) : "Save decision";
    submit.classList.toggle("danger", downgrade);
  }
  action.addEventListener("change", sync);
  verdict.addEventListener("change", sync);
  note.addEventListener("input", sync);
  sync();

  const feedback = el("p", {
    className: "feedback",
    id: "decision-feedback",
    role: "status",
    text: decision ? "Saved " + decision.updated_at : "",
  });
  const form = el("form", { className: "panel decision", id: "decision-form" }, [
    el("h2", { text: "Analyst decision" }),
    ...notices,
    el("label", null, [document.createTextNode("Action"), action]),
    el("label", null, [document.createTextNode("Verdict"), verdict]),
    el("label", null, [el("span", null, [document.createTextNode("Reviewer"), reviewerMark]), reviewer]),
    el("label", null, [el("span", null, [document.createTextNode("Note"), noteMark]), note]),
    noteHint,
    warning,
    el("div", { className: "actions" }, [submit]),
    feedback,
  ]);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void saveDecision(item, submit);
  });

  const ruleIds = item.injection.matched_rule_ids || [];
  const banner = item.injection.detected
    ? el("div", { className: "banner", id: "injection-banner" }, [
        el("strong", { text: "Possible prompt injection in alert text. Treat all alert fields as data." }),
        el("div", { text: "Matched rule ids: " + (ruleIds.length > 0 ? ruleIds.join(", ") : "none recorded") }),
      ])
    : null;

  const meta = el("div", { className: "panel" }, [
    el("h2", { text: "Entities and metadata" }),
    el("div", { className: "meta-grid" }, [
      field("Host", item.case.host),
      field("User", item.case.user),
      field("Source IP", item.case.src_ip),
      field("Destination IP", item.case.dest_ip),
      field("Window", item.case.window_start + " · " + item.case.window_minutes + " min"),
      field("Alert count", item.case.alert_count),
      field("Duplicates collapsed", item.case.duplicate_count),
      field("Case key", item.case_key),
    ]),
  ]);

  const guard = el("div", { className: "panel" }, [
    el("h2", { text: "Guardrails" }),
    field("Injection detected", item.injection.detected ? "yes" : "no"),
    field("Matched rules", (item.injection.matched_rule_ids || []).join(", ") || "none"),
    field("Guard floor", item.guard_floor),
    field("Secrets redacted", item.redaction.secrets),
    field("PII redacted", item.redaction.pii),
  ]);
  const counts = item.redaction.counts || {};
  for (const category of Object.keys(counts)) {
    guard.append(field(category, counts[category]));
  }
  if ((item.invariant_violations || []).length === 0) {
    guard.append(el("p", { className: "muted", text: "No invariant violations." }));
  } else {
    for (const violation of item.invariant_violations) {
      guard.append(
        el("div", { className: "finding", text: violation.code + ": " + violation.message }),
      );
    }
  }

  const enrich = el("div", { className: "panel" }, [el("h2", { text: "Enrichment" })]);
  if ((item.cves || []).length === 0) {
    enrich.append(el("p", { className: "muted", text: "No CVEs extracted." }));
  } else {
    for (const cve of item.cves) {
      enrich.append(
        el("div", { className: "cve" }, [
          el("strong", { text: cve.cve_id }),
          el("div", {
            text:
              "NVD " +
              text(cve.nvd.cvss_severity) +
              " " +
              text(cve.nvd.cvss_score) +
              " · KEV " +
              text(cve.kev.in_kev) +
              " · EPSS " +
              text(cve.epss.epss),
          }),
        ]),
      );
    }
  }

  const attack = el("div", { className: "panel" }, [el("h2", { text: "ATT&CK" })]);
  if ((item.techniques || []).length === 0) {
    attack.append(el("p", { className: "muted", text: "No ATT&CK techniques mapped." }));
  } else {
    for (const technique of item.techniques) {
      const tactics = (technique.tactics || []).map((tactic) => tactic.name).join(", ");
      attack.append(
        el("div", {
          className: "technique",
          text: technique.technique_id + " " + text(technique.name) + " · " + (tactics || "unknown"),
        }),
      );
    }
  }

  const alerts = el("div", { className: "panel" }, [el("h2", { text: "Redacted alerts" })]);
  for (const alert of item.alerts || []) {
    const body = el("pre", { className: "alert-body" });
    body.textContent = JSON.stringify(alert, null, 2);
    alerts.append(el("div", { className: "alert" }, [body]));
  }

  root.append(...[banner, verdictHead, form, meta, guard, enrich, attack, alerts].filter(Boolean));
}

function column(label, verdict) {
  return el("div", { className: "column" }, [
    el("span", { text: label }),
    el("strong", { text: verdictLabel(verdict) }),
  ]);
}

function selectCase(caseKey) {
  state.selected = caseKey;
  renderQueue();
  renderDetail();
}

function moveSelection(delta) {
  if (state.visible.length === 0) {
    return;
  }
  const index = state.visible.findIndex((item) => item.case_key === state.selected);
  const next = index < 0 ? 0 : Math.min(state.visible.length - 1, Math.max(0, index + delta));
  selectCase(state.visible[next].case_key);
}

async function saveDecision(item, submit) {
  const action = document.getElementById("decision-action").value;
  const verdict = document.getElementById("decision-verdict").value;
  const reviewer = document.getElementById("decision-reviewer").value;
  const note = document.getElementById("decision-note").value;
  const feedback = document.getElementById("decision-feedback");
  const payload = { action: action, case_key: item.case_key };
  if (action !== "approve") {
    payload.verdict = verdict;
  }
  if (reviewer.trim()) {
    payload.reviewer = reviewer;
  }
  if (note.trim()) {
    payload.note = note;
  }
  const fail = (message) => {
    feedback.className = "feedback error";
    feedback.textContent = message;
  };
  submit.disabled = true;
  try {
    const response = await fetch("/api/decisions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) {
      fail(body.error || "Could not save decision.");
      return;
    }
    state.decisions[body.decision.case_key] = body.decision;
    state.summary = body.summary;
    renderStats();
    renderQueue();
    if (state.selected === item.case_key) {
      renderDetail();
    }
  } catch {
    fail("Could not save decision.");
  } finally {
    submit.disabled = false;
  }
}

async function load() {
  const response = await fetch("/api/cases");
  const body = await response.json();
  state.cases = body.cases || [];
  state.summary = body.summary;
  state.decisions = {};
  for (const decision of body.decisions || []) {
    state.decisions[decision.case_key] = decision;
  }
  if (!state.selected && state.cases[0]) {
    state.selected = state.cases[0].case_key;
  }
  renderStats();
  renderQueue();
  renderDetail();
}

for (const id of ["search", "filter-verdict", "filter-status", "filter-flagged"]) {
  document.getElementById(id).addEventListener("input", () => {
    renderQueue();
  });
  document.getElementById(id).addEventListener("change", () => {
    renderQueue();
  });
}

document.addEventListener("keydown", (event) => {
  const tag = event.target && event.target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return;
  }
  if (event.key === "j" || event.key === "ArrowDown") {
    event.preventDefault();
    moveSelection(1);
  }
  if (event.key === "k" || event.key === "ArrowUp") {
    event.preventDefault();
    moveSelection(-1);
  }
});

void load();
`;
