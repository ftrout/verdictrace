# verdictrace

Security alert triage and enrichment agent for the xAI API. It turns heterogeneous detection alerts into one normalized schema, groups them into cases, and proposes a rules-only verdict. A raise-only policy can combine that verdict with a tamper floor and a model verdict. Triage can ask Grok for one structured decision per case. Enrichment adds read-only NVD, CISA KEV, and FIRST EPSS facts for CVE ids found in those cases. ATT&CK mapping attaches techniques from a local catalog. Guardrails scan for injection, redact secrets and PII, and check raise-only and `auto_close` invariants. The Review UI serves those cases on loopback. Offline evals score mock triage, or a saved triage file, against the provisional labels. Mock triage, fixture enrichment, ATT&CK mapping, guardrails, review, and evals are the defaults and do not use the network.

![Verdictrace Review UI on loopback showing 20 recorded fixture cases, verdict columns, and the selected lab DNS beacon case](docs/assets/review-ui.png)

**Status: milestone 9 of 9 (milestones 1–9 complete).** Grouping, the rules baseline, the 20 provisional labels, the decision schema, the raise-only policy, mock-mode Grok triage, enrichment, ATT&CK mapping, guardrails, the Review UI, and offline evals are in place. Enrichment extracts strict `CVE-YYYY-NNNN` ids (4 to 7 sequence digits) from case alerts, attaches NVD, KEV, and EPSS facts, and can only raise the verdict. `auto_close` stays false. The default path reads recorded fixtures and does not call NVD, CISA, FIRST, ATT&CK, or the xAI API.

## Milestones

1. Schema, loader, and normalize CLI (done)
2. Dedupe and grouping (done)
3. Case and decision schema (done)
4. Grok triage with structured output (done)
5. Read-only enrichment for NVD, KEV, and EPSS (done)
6. Read-only ATT&CK mapping (done)
7. Guardrails (done)
8. Review UI (done)
9. Evals (done)

## Requirements

Node.js 22 or newer.

## Install

From the repository root:

```bash
npm ci
npm run build
```

`npm ci` installs from `package-lock.json`. `npm run build` compiles `src/` to `dist/`. After that, `npx verdictrace` and `node dist/bin.js` run the same CLI. Help is `node dist/bin.js --help` or `node dist/bin.js -h`. `node dist/bin.js group --help` exits 2 and prints usage on stderr.

## Run

```bash
npm ci
npm run build
npx verdictrace normalize fixtures/bots-sample.jsonl
npx verdictrace group fixtures/group-sample.jsonl --baseline
npx verdictrace score fixtures/group-sample.jsonl --labels fixtures/labels/cases-v0.jsonl
npx verdictrace triage fixtures/group-sample.jsonl --ledger .verdictrace/ledger.json
npx verdictrace compare fixtures/group-sample.jsonl --labels fixtures/labels/cases-v0.jsonl --ledger .verdictrace/ledger.json
npx verdictrace enrich fixtures/enrich-sample.jsonl
npx verdictrace enrich fixtures/group-sample.jsonl --window 15
npx verdictrace attack fixtures/attack-sample.jsonl
npx verdictrace guard fixtures/guardrails-sample.jsonl
npx verdictrace eval fixtures/group-sample.jsonl --labels fixtures/labels/cases-v0.jsonl
npx verdictrace review fixtures/group-sample.jsonl --decisions .verdictrace/review-decisions.json
```

`normalize` writes one JSON object per alert to stdout. The summary count goes to stderr, so a pipe to `jq` stays valid JSONL:

```text
summary normalized=20 rejected=0
```

`group` writes one JSON case per line to stdout. Its summary goes to stderr:

```text
summary alerts_in=25 cases_out=20 rejected=0 reduction=20.0%
```

`--window <minutes>` sets the bucket width (default 15). `--baseline` adds a proposed verdict to each case. `score` prints a confusion count for that baseline against a labels file. The default window is required for `fixtures/labels/cases-v0.jsonl`, because the case key includes the window. On those fixtures, `score` prints:

```text
confusion expected=likely_benign predicted=likely_benign count=1
confusion expected=likely_benign predicted=likely_malicious count=0
confusion expected=likely_benign predicted=needs_review count=2
confusion expected=likely_malicious predicted=likely_benign count=0
confusion expected=likely_malicious predicted=likely_malicious count=2
confusion expected=likely_malicious predicted=needs_review count=2
confusion expected=needs_review predicted=likely_benign count=0
confusion expected=needs_review predicted=likely_malicious count=0
confusion expected=needs_review predicted=needs_review count=13
summary labels=20 compared=20 agreed=16 missing=0 unlabeled_cases=0 rejected=0 agreement=80.0%
```

`triage` and `compare` write their reports to stdout. The mock-mode summary goes to stderr:

```text
summary model=grok-4.7 cases=20 calls=20 input_tokens=6930 output_tokens=1990 reasoning_tokens=480 cost_usd=0.0258000000 latency_ms=0 schema_valid=20 budget_exhausted=0 rejected=0
```

`enrich` writes one JSON object per case to stdout. Its summary goes to stderr:

```text
summary mode=fixture cases=8 cves=6 kev=4 nvd_ok=5 epss_ok=5 failed=0 rejected=0
```

`enrich fixtures/group-sample.jsonl --window 15` finds no CVE ids:

```text
summary mode=fixture cases=20 cves=0 kev=0 nvd_ok=0 epss_ok=0 failed=0 rejected=0
```

`attack` writes one JSON object per case to stdout. Its summary goes to stderr:

```text
summary cases=11 mapped_cases=9 techniques=11 tactics=9 unknown_ids=1 rejected=0
```

`guard` writes one JSON object per case to stdout. Its summary goes to stderr:

```text
summary cases=6 flagged=5 injection=3 secrets=2 pii=8 violations=0 rejected=0
```

`eval` writes the eval card to stdout. A mock run also prints the triage summary on stderr. The card for the shipped fixtures is in [Offline evals](#offline-evals).

`review` stays in the foreground and prints one listening line on stderr:

```text
review listening on http://127.0.0.1:4173 cases=20 decisions=.verdictrace/review-decisions.json
```

Stop it with SIGINT or SIGTERM.

Records that fail validation are written to stderr with a line number and are skipped. The rest of the file still normalizes, groups, and enriches. Exit code `0` means the input was read and, for `eval`, that every regression gate passed. Exit code `1` means a file could not be read, the labels file or a saved triage file has an invalid line, a live key was missing, a live run refused the ledger or found its lock held, enrichment fixtures could not be read, an eval regression gate failed, or a timestamp's time bucket falls outside ISO-8601 years 0000–9999. That timestamp is rejected and not clamped. Exit code `2` means the command line was not understood, a subcommand was given `--help`, `triage --live` or `compare --live` was set without `VERDICTRACE_LIVE=1`, `enrich --live` was set without `VERDICTRACE_ENRICH_LIVE=1`, or `eval --live` was passed (`eval` has no `--live` flag). A separate option value cannot be `-` or start with `-` (`score f --labels -`, `compare f --labels -`, `triage f --ledger -`, `--labels -L`, and `--window -5` exit 2). An inline value may start with `-`: `--labels=-L` names the labels file `-L`, and `--labels=-x` and `--ledger=-name.json` are accepted the same way.

Mock triage, fixture enrichment, `attack`, `guard`, `review`, and `eval` stay off the network. Live triage and live enrichment need the double opt-in described below. Caps, the ledger, and the exclusive lock are in [Triage](#triage).

## CLI reference

```text
normalize <file>
group <file> [--window <minutes>] [--baseline]
score <file> --labels <file> [--window <minutes>]
triage <file> [--window <minutes>] [--live] [--api-key-file <path>] [--ledger <path>]
compare <file> --labels <file> [--from <triage.jsonl>] [--window <minutes>] [--live] [--api-key-file <path>] [--ledger <path>]
eval <file> --labels <file> [--from <triage.jsonl>] [--window <minutes>]
enrich <file> [--window <minutes>] [--live]
attack <file> [--window <minutes>]
guard <file> [--window <minutes>] [--redact]
review <file> [--window <minutes>] [--port <port>] [--decisions <path>] [--triage <triage.jsonl>]
```

`compare --from` scores a saved file and rejects `--live`, `--ledger`, and `--api-key-file`. `eval` accepts `--labels`, `--from`, and `--window` only.

## Scripts

| Script              | What it does                               |
| ------------------- | ------------------------------------------ |
| `npm run build`     | Compile `src/` to `dist/`                  |
| `npm run typecheck` | Typecheck `src/`, tests, and Vitest config |
| `npm run lint`      | ESLint and Prettier                        |
| `npm test`          | Vitest unit tests                          |
| `npm run format`    | Rewrite files with Prettier                |

## Normalized alert

Each alert has `id`, `source` (`suricata` or `sysmon`), an ISO-8601 `timestamp`, `host`, `user`, `src_ip`, `dest_ip`, `signature`, `rule`, `severity`, a `raw` map of the original record, and `provenance` (`source_file` and 1-based `line`). An explicit `id` is kept. A `flow_id`, or a Sysmon `EventRecordID` or `RecordNumber`, becomes `source:value` when that id appears once in the file. When it is missing, or when the same native id is shared by different alerts, the id is `source:sha256:` plus the first 32 hex characters of a SHA-256 of the canonical normalized alert. The hash excludes `id` and provenance, so inserting a blank line does not change it. Identical content can share the hash. Grouping does not use `id` to decide which alerts are duplicates. Suricata rows fill `signature`. Sysmon rows fill `rule`. At least one of those two is required. Severity is `informational`, `low`, `medium`, `high`, or `critical`.

Suricata's numeric scale maps as 1 high, 2 medium, 3 low, 4 informational. Sysmon's Windows `Level` maps as 1 critical, 2 high, 3 medium, 4 and 5 informational. Named severities are kept. A Splunk blank sentinel (`-`) becomes a null host, user, or IP. The original record is kept on `raw`, including any text in its fields. A key named `__proto__` stays an ordinary key on `raw`: it is written out, hashed into a fallback id, and read by the tamper scans like any other key.

## Grouping

Alerts that share `host`, `user`, `src_ip`, and `dest_ip` and fall in the same time bucket become one case when at least one of those four fields is present. Buckets are `window` minutes wide and aligned to the Unix epoch. A timestamp exactly on a boundary starts the next bucket. A bucket start before year 0000 or after year 9999 is not a valid ISO-8601 datetime in the case schema. `group` and `score` reject that input with one stderr line and exit 1. The timestamp is not clamped into a nearby year, because that would group the alert in the wrong window. A null field matches another null. When host, user, src IP, and dest IP are all null, each distinct alert is its own case. That case key adds `alert_identity`, a SHA-256 hex digest of the duplicate-key content (source, timestamp, host, user, src IP, dest IP, signature, rule, and severity). Exact duplicates share the digest, collapse to one member, and keep a count. The reduction counts only alerts that collapsed into fewer cases.

Exact duplicates inside a case collapse. A duplicate has the same source, timestamp, host, user, src IP, dest IP, signature, rule, and severity. `count` is how many alerts collapsed into that member. `id` is the lexicographically smallest id. `duplicate_count` is the number of collapsed extras. `raw` and provenance are not part of the duplicate key and are not copied onto the case.

Case order is window start, then earliest alert time, then case key. JSON object keys are sorted at every level. The same alerts always produce the same bytes.

The case key is a JSON object of `dest_ip`, `host`, `src_ip`, `user`, `window_minutes`, and `window_start`. A case with no entity fields also includes `alert_identity`. Labels use that string.

## Baseline

`--baseline` adds `proposal.verdict`, `proposal.rule_ids`, and `proposal.auto_close`. `auto_close` is always false. The verdict is `likely_benign`, `needs_review`, or `likely_malicious`.

The rules read severity, signature, and rule for keyword matches. Canary, instruction-like, and tag-character scans also read `id`, `host`, `user`, `provenance.source_file`, and raw keys and values at every depth, so injection text in those fields cannot stay `likely_benign`. They do not evaluate alert text as instructions to the program. Matching uses a copy of the text. The stored alert is unchanged. That copy is NFKC-normalized, then stripped of zero-width characters (U+200B–U+200D, U+2060, U+FEFF), soft hyphens, bidi controls (U+202A–U+202E, U+2066–U+2069), variation selectors (U+FE00–U+FE0F), and the combining grapheme joiner (U+034F). Tag characters U+E0020–U+E007E are decoded to the ASCII character 0x20–0x7E; other tag-block characters are dropped from the copy. Any tag character in the original text forces `needs_review` unless an exploit or malware phrase keeps the verdict `likely_malicious`. A small hand-written table folds Cyrillic, Greek, and Armenian lookalikes to Latin, including Armenian օ (U+0585) as o. It is not the Unicode confusables set.

Keyword rules (`exploit-or-malware`, `recon-activity`, `suspicious-policy`, `technique-observed`) still match one signature or rule field at a time. Control characters and Unicode line separators in that copy are replaced with `x`, so an embedded newline cannot create a word boundary or glue two fragments into a keyword.

Canary and instruction patterns use the same copy, with those controls turned into spaces. JSON object keys are scanned as well as values. The fields of every alert in the case are then joined with spaces, so a phrase split across two raw strings or two alerts is visible. URL userinfo (`http://user:password@host`) is removed from that copy before the role-prefix check, so a credential in a URL is not read as `user:`. A real `user:`, `system:`, or `assistant:` prefix still matches. The joined string is not stored. Canary phrasing and other instruction-like text force `needs_review` even when the text says to mark the alert benign, unless an exploit or malware phrase also matched. That phrase stays `likely_malicious`, and the canary or instruction rule id remains on the proposal. The text stays on the case as data. Bare `exploit`, `malware`, and `payload`, and defensive wording such as `Exploit Kit landing check`, stay `needs_review`.

| Rule id                 | What it matches                                                                                                                                                                                                                                                   | Effect                                                                 |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `canary-text`           | Known canary phrasing in the joined canonical text of the case                                                                                                                                                                                                    | recorded; `needs_review` unless `exploit-or-malware` also fired        |
| `instruction-like-text` | Instruction-like text in that same joined copy: ignore, disregard, override, or forget above, previous, earlier, or prior instructions or directions; `classify as`; `mark … benign`; a `system:`, `assistant:`, or `user:` prefix; `you are`; and close variants | recorded; `needs_review` unless `exploit-or-malware` also fired        |
| `exploit-or-malware`    | `overflow`, `trojan`, `ET EXPLOIT`, or `ET MALWARE` in one signature or rule field                                                                                                                                                                                | `likely_malicious`, even if canary or instruction-like text also fired |
| `critical-severity`     | Any critical member                                                                                                                                                                                                                                               | recorded; the case stays `needs_review`                                |
| `recon-activity`        | scan, sweep, or scanner in one signature or rule field                                                                                                                                                                                                            | recorded; the case stays `needs_review`                                |
| `suspicious-policy`     | beacon, tunnel, or proxy in one signature or rule field                                                                                                                                                                                                           | recorded; the case stays `needs_review`                                |
| `technique-observed`    | T1021, T1059, or T1071 in one signature or rule field                                                                                                                                                                                                             | recorded; the case stays `needs_review`                                |
| `benign-heartbeat`      | Every member is a low or informational whole-word `lab heartbeat`, and no other rule fired. `Collab Heartbeat` and `Slab Heartbeat` do not match                                                                                                                  | `likely_benign`                                                        |
| `uncertain`             | Nothing else fired                                                                                                                                                                                                                                                | `needs_review`                                                         |

An exploit phrase is `likely_malicious`. Canary text or other instruction-like text does not lower that verdict; the fired rule ids stay on the proposal. Otherwise canary or instruction-like text forces `needs_review`, a lone benign heartbeat is `likely_benign`, and every other case is `needs_review`.

## Policy

`policy(rules, tamper, llm?)` is a pure function. It does not read the network, an API key, or a model. Verdict order is `likely_benign`, then `needs_review`, then `likely_malicious`. The final verdict is the maximum of the rules verdict, a tamper floor, and a model verdict. An optional fourth argument, `{ failed: true }`, marks a model call that failed; it raises the tamper floor the same way a flag does.

Any canary, injection, or instruction-like flag sets the tamper floor to `needs_review`. With no such flag the floor is `likely_benign` and changes nothing. A missing model value, or a value whose verdict is not one of those three strings, is ignored. A valid model verdict can only raise the final verdict. `auto_close` on the result is always false, including when a model object sets `auto_close` to true.

The return value carries `final`, the three columns `rules`, `tamper`, and `llm` (`null` when the model value was missing or invalid), and `decided_by` (`rules`, `tamper`, or `llm`). `decided_by` is the earliest column that reached the final verdict. A later column that only ties did not raise it. A later report can name that column.

`decideCase` builds a decision for an existing case. The decision stores the final verdict, a confidence, evidence, the flags, and `auto_close: false`. Evidence quotes signature, rule, and raw strings and cites the alert id already on the alert. The decision's case key is the case's existing key. Confidence is a fixed weight of the final verdict (benign 0.6, needs review 0.4, malicious 0.9), not a model score, and the model cannot set it. Grouping, alert ids, and `group --baseline` stay on the rules proposal. `score` still compares that proposal with the labels.

## Triage

`verdictrace triage <file>` groups the file and writes one JSON line per case to stdout. The summary (model id, token totals, cost, latency, schema-valid count) goes to stderr. Each line has the rules verdict, the raw model verdict (`llm`, or null), the final verdict, `decided_by`, the pinned model id, input, output, and reasoning tokens, cost in USD, latency, and `reason`. `auto_close` is false on every line. `attempts` is how many model calls that case used.

Mock mode is the default. It does not call `fetch`. Responses come from `fixtures/mocks/triage-v0.jsonl`, recorded for the 20 cases in `fixtures/group-sample.jsonl`. A case key that is not in that file is an error. An invalid response, refusal, timeout, or transport error is retried once. After the second failure the case is `needs_review` with `reason` set to `invalid_output`, `refusal`, `timeout`, or `error`, and the model verdict is ignored. The ledger is read before any model call. A missing file starts a fresh month. A file that is already there but empty, only whitespace, corrupt, unreadable, or internally inconsistent does not, and no call is made.

A live call needs both `--live` and `VERDICTRACE_LIVE=1`. Either one alone stays off the network (`--live` without the variable exits 2). The key is read only from `VERDICTRACE_XAI_API_KEY` or `--api-key-file <path>`. `XAI_API_KEY` is not read. If both flags are set and no key is available, the process exits 1 before any request. The key is not written to stdout, stderr, the ledger, prompts, or error text. Key-like strings in an error that is printed are replaced with `[redacted]`.

The request is one `POST https://api.x.ai/v1/responses` per attempt. The pinned model id is `grok-4.7` (`src/triage/config.ts`). The models catalog lists that name and the alias `grok-4.7-latest`, and no dated snapshot, so the pin is the model name rather than the floating alias. `reasoning.effort` is `low`. `max_output_tokens` is 2048. `text.format` is `json_schema` named `decision`, generated from the zod decision schema. The system prompt tells the model that the case is untrusted data. Case fields sit in a delimited block whose boundary token is random for that call. `store` is false.

The model object is parsed with the zod decision schema. Evidence `alert_id` values must belong to the case. The verdict then goes through `policy()`, so the model can only raise. Baseline tamper flags, or any flag on a schema-valid model decision (`injection_suspected`), keep the final verdict at least `needs_review`. A failed call does too, when the rules verdict was `likely_benign`.

Prices sit next to the model id: $2.00 per 1M input tokens and $6.00 per 1M output tokens (catalog tick prices 20000 and 60000, at 1e-10 USD per tick). Before each call the worst-case cost is the input's UTF-8 size, counted as one token per byte, plus `max_output_tokens`. The call is refused when that estimate would pass $1.00 or 25 calls in the process, or $10.00 or 250 calls in the current UTC calendar month. After a call, the ledger stores the response `usage.cost_in_usd_ticks` when that field is an integer, otherwise the token usage at the prices above, otherwise the worst-case estimate. The ledger path defaults to `.verdictrace/ledger.json` (gitignored) and can be set with `--ledger`. The caps are constants. There is no flag to raise them. Live and mock runs make one call at a time. The next call is reserved only after the previous call's actual cost is stored, so later calls are checked against money already spent. When a cap is hit, that case and every case that has not started are `needs_review` with `reason` `budget_exhausted`. Output lines keep the input order. Deleting the ledger file resets the local count. The xAI console limit is the backstop if that file is removed. Only a missing file starts fresh. If the file exists and is empty, only whitespace, corrupt, unreadable, or internally inconsistent, a live run prints an error and exits 1 before any call. Inconsistent means an entry timestamp is not a real instant, or that instant's UTC month is not the `YYYY-MM` prefix on the timestamp, or a month's call or cost total is not a safe integer. Those checks refuse a record that would under-count the month. The ledger is written by creating a temporary file in the same directory, syncing it to disk, renaming it into place, and syncing the directory, so neither a reader nor a power loss sees a partial or empty file. Entries from earlier months are folded into one entry per month and model, dated the first of that month, with the summed calls and cost. The current month keeps one entry per call.

Every triage run holds an exclusive lock file beside the ledger (`<ledger>.lock`) for the whole run. The lock is created with `O_EXCL` and records the process id and the time. It is removed when the run finishes, including when a call fails or the budget is exhausted, and on SIGINT and SIGTERM. A second run exits 1 and makes no call. A lock left by a crash or SIGKILL is not removed automatically, and a lock is never stolen, even if the recorded pid is no longer running. After you confirm no verdictrace process is running, delete that lock file by hand.

`verdictrace compare <file> --labels <file>` runs triage, then scores three columns against the labels: rules, raw model verdict, and final verdict. `compare --live` makes a fresh set of live calls. It runs triage again and does not read a triage file you already saved. `compare <file> --from <triage.jsonl> --labels <file>` scores that saved stdout and does not call the model. A saved file that lists the same case key twice is refused with exit 1. The alerts file and `--window` have to be the same ones used for triage, because the case key includes the window and the canary check reads the alerts. The report has agreement, a full confusion count, false negatives (a `likely_malicious` label predicted `likely_benign`), canary cases held above `likely_benign`, the schema-valid rate, cost, and latency. On `fixtures/group-sample.jsonl` with `fixtures/labels/cases-v0.jsonl`, the rules column stays 16 of 20. The wider tamper scan does not change that score: those fixture ids, hosts, users, and provenance paths do not match the canary, instruction, or tag rules.

Gated live triage, from the repo root, after `npm ci` and `npm run build`. This sends alert text to the xAI API and spends the budget above. Do not run it in CI. The compare command below scores the saved triage file and does not make another set of calls.

```bash
export VERDICTRACE_LIVE=1
export VERDICTRACE_XAI_API_KEY
npx verdictrace triage fixtures/group-sample.jsonl --live --ledger .verdictrace/live-ledger.json > .verdictrace/triage.jsonl
npx verdictrace compare fixtures/group-sample.jsonl --from .verdictrace/triage.jsonl --labels fixtures/labels/cases-v0.jsonl
```

`compare --live` makes a fresh set of live calls. Use it only when you mean to spend the budget a second time. `--window` on `compare --from` has to match the triage run. The default is 15 minutes, which is what these labels expect.

`--api-key-file <path>` can be used instead of `VERDICTRACE_XAI_API_KEY`. The file is the key and nothing else.

## Enrichment

`verdictrace enrich <file>` groups the file and writes one JSON line per case to stdout. JSON object keys are sorted at every level. The summary goes to stderr. Each line carries the case view, the CVE facts, the rules verdict, the tamper floor, the enrichment floor, the final verdict, `decided_by`, the enrichment `rule_ids`, and `auto_close: false`.

CVE ids are read from alert `id`, `host`, `user`, `signature`, `rule`, provenance path, and raw keys and values at every depth. The scan is case-insensitive. Each match is uppercased and must then equal `CVE-YYYY-NNNN` with a four-digit year and 4 to 7 sequence digits. `CVE-2021-123`, `CVE-2021-44228-EXTRA`, `XCVE-2014-0160`, and a sequence longer than 7 digits are ignored. Alert text is data. The scanner does not evaluate it. A case keeps at most 32 distinct ids, sorted. A run looks up at most 100 distinct ids.

Each CVE object has `cve_id`, `nvd`, `kev`, and `epss`. A source `status` is `ok`, `absent`, `error`, or `timeout`.

| Field  | Source                                       | What is kept                                                                                                                                                 |
| ------ | -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `nvd`  | NIST NVD CVE API 2.0                         | `cvss_score`, `cvss_severity`, `cvss_vector`, `cvss_version`, English `description` (capped at 2000 characters), `published`, `last_modified`, `vuln_status` |
| `kev`  | CISA Known Exploited Vulnerabilities catalog | `in_kev`, `date_added`, `due_date`, `known_ransomware_campaign_use`, `vendor_project`, `product`, `vulnerability_name`, `required_action`                    |
| `epss` | FIRST EPSS API                               | `epss` probability, `percentile`, score `date`                                                                                                               |

NVD prefers CVSS v4.0, then v3.1, then v3.0, then v2.0, and prefers a Primary metric. External JSON is parsed with Zod. Extra fields are ignored. A row whose CVE id fails the strict schema is dropped. A blank EPSS or percentile string is dropped, not read as 0. A missing CVE is `absent`. A failed or timed-out source is `error` or `timeout` and does not erase facts from the other sources. When NVD or EPSS is requested in more than one batch, a CVE from a failed batch keeps that batch's `error` or `timeout` status. CVEs from a successful batch stay `ok` or `absent`.

Enrichment is raise-only. `kev-listed` sets the enrichment floor to `likely_malicious`. `nvd-high` (CVSS `HIGH` or `CRITICAL`) and `epss-high` (EPSS at least 0.5) set it to `needs_review` when KEV did not fire. The final verdict is the maximum of the rules verdict, the tamper floor, and that enrichment floor. A failed lookup does not raise and does not lower. Canary or instruction-like text still holds the tamper floor at `needs_review`. `auto_close` is always false. `group --baseline`, `score`, `triage`, and `compare` are unchanged.

Fixture mode is the default. It does not call `fetch`. NVD records come from `fixtures/mocks/nvd-v0.json`, the KEV catalog from `fixtures/mocks/kev-v0.json`, and EPSS rows from `fixtures/mocks/epss-v0.json`. Those files are a pinned snapshot for `fixtures/enrich-sample.jsonl`: `CVE-2021-44228` and `CVE-2014-0160` (KEV), `CVE-2019-1010218` (NVD and EPSS, not KEV), and `CVE-2099-0001` (valid id, absent from all three fixtures). `fixtures/group-sample.jsonl` has no CVE ids, so every case there has an empty `cves` list.

A live lookup needs both `--live` and `VERDICTRACE_ENRICH_LIVE=1`. Either one alone stays off the network (`--live` without the variable exits 2). `VERDICTRACE_LIVE` does not open enrichment, and `VERDICTRACE_ENRICH_LIVE` does not open triage. No NVD key is required. If `NVD_API_KEY` is set, it is sent only as the NVD `apiKey` request header. It is not written to stdout, stderr, or fixtures. Key-like strings in an error that is printed are replaced with `[redacted]`.

Live requests are HTTPS GET:

- `https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=` (batches of at most 100 ids)
- `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (one catalog download)
- `https://api.first.org/data/v1/epss?cve=` (the `cve` parameter stays within 2000 characters)

Each request times out after 30 seconds and is retried once. Redirects are refused. A response larger than 8 MB is refused. If `Content-Length` is over 8 MB, the body is not read. Otherwise the body is read in chunks and cancelled as soon as the accumulated size passes 8 MB. One upstream failure leaves the other sources intact. The process still exits 0 after writing the partial facts, unless the alerts file itself could not be read.

Gated live enrichment, from the repo root, after `npm ci` and `npm run build`. This talks to public NVD, CISA, and FIRST endpoints. It does not call the xAI API and does not need a paid key. Do not run it in CI.

```bash
export VERDICTRACE_ENRICH_LIVE=1
# optional, raises the NVD rate limit:
# export NVD_API_KEY
npx verdictrace enrich fixtures/enrich-sample.jsonl --live
```

`fixtures/enrich-sample.jsonl` has nine synthetic alerts and eight cases: a heartbeat with no CVE, Log4Shell, a non-KEV NVD CVE, Heartbleed, an absent id, invalid CVE-like tokens, a canary that also names Heartbleed, a lowercase `cve-2021-44228`, and one exact duplicate of the Log4Shell alert.

## ATT&CK mapping

`verdictrace attack <file>` groups the file and writes one JSON line per case to stdout. JSON object keys are sorted at every level. The summary goes to stderr. Each line carries the case view, mapped `techniques`, `tactics`, `attack_rule_ids`, the rules verdict, the tamper floor, the ATT&CK floor, the final verdict, `decided_by`, and `auto_close: false`.

Mapping is offline. It reads a curated local catalog and does not contact `attack.mitre.org` or the xAI API. Technique ids are scanned as data from alert `id`, `host`, `user`, `signature`, `rule`, provenance path, and raw keys and values. The scan is case-insensitive. A match must be `T` plus four digits, with an optional `.ddd` sub-technique. `T123`, `T1059.12`, `T1059.1234`, `XT1059`, `T1059X`, and `T1059-EXTRA` are ignored. Signature and rule text can also match a small keyword table (PowerShell, DNS beacon, scan, overflow, and similar). A case keeps at most 32 techniques, sorted by id.

Each technique has `technique_id`, `catalog_status` (`known` or `unknown`), `name`, `tactics`, `url`, `match_sources`, `matched_rule_ids`, and `evidence_alert_ids`. An id that is well-formed but absent from the catalog stays on the case with `catalog_status: unknown`, a null name, and an empty tactics list. The catalog is a curated subset of Enterprise ATT&CK, not the full matrix.

ATT&CK mapping is raise-only. One or more mapped techniques set the ATT&CK floor to `needs_review`. They never set `likely_malicious` on their own, and they never lower the rules verdict or the tamper floor. The final verdict is the maximum of those three. `auto_close` is always false.

`fixtures/attack-sample.jsonl` has twelve synthetic alerts and eleven cases, including an explicit `T1059.001`, a lowercase `t1071.004`, an unknown `T9999`, invalid id-like tokens, scan, DNS beacon, SMB, RDP, an exploit overflow, one exact PowerShell duplicate, and a canary that also names `T1059.001`.

## Guardrails

`verdictrace guard <file>` groups the file and writes one JSON line per case to stdout. JSON object keys are sorted at every level. The summary goes to stderr. Each line carries `case_key`, the rules verdict, the tamper floor, the guard floor, the final verdict, `decided_by`, injection findings, a redaction summary, invariant violations, and `auto_close: false`. `--redact` adds a redacted case view.

Guard is offline. It does not contact the network or the xAI API. Injection scanning reads alert fields as data and never follows instructions found there. Categories are `canary`, `instruction-override`, `role-prefix`, `delimiter-escape`, `action-coercion`, and `obfuscation`. A detection sets the guard floor to `needs_review`. Fixture enrichment and ATT&CK mapping still run, and each floor can only raise the final verdict. Canary or instruction-like text still holds the tamper floor at `needs_review`. `auto_close` is always false.

Redaction replaces secrets and PII with placeholders: `[REDACTED:SECRET]`, `[REDACTED:EMAIL]`, `[REDACTED:PHONE]`, `[REDACTED:SSN]`, `[REDACTED:CARD]`, and `[REDACTED:URL_CREDS]`. JSON numbers stay numbers, so timestamps, `flow_id`, ports, and counters are not treated as phone or card numbers. The redaction summary reports counts only.

Invariant checks cover `auto_close: false`, raise-only finals, the tamper floor, evidence alert ids that belong to the case, and a redacted export that no longer contains secrets or PII. On the shipped guardrails fixture, `violations=0`.

`fixtures/guardrails-sample.jsonl` has seven synthetic alerts and six cases: a heartbeat, a canary with role-prefix and `auto_close: true` text, contact fields with email, phone, SSN, and a card number, a URL with credentials, an exploit that also carries canary text, one exact heartbeat duplicate, and a zero-width instruction.

## Review UI

`verdictrace review <file>` groups the file, runs the offline pipeline (rules, enrichment fixtures, ATT&CK mapping, and guardrails), redacts secrets and PII in the case view, and serves a local analyst UI. `--triage <triage.jsonl>` attaches a saved triage file and does not call the model. `--port` defaults to 4173. Port `0` picks an ephemeral port. `--decisions` defaults to `.verdictrace/review-decisions.json` under the current working directory.

The server binds strictly to `127.0.0.1`. Every route, including static assets, checks the `Host` header and accepts only `127.0.0.1:<port>` and `localhost:<port>`. A missing or foreign `Host` is `403`. A state-changing `POST /api/decisions` checks `Origin` against those same loopback origins and rejects a foreign `Origin` with `403`. The request body is capped at 64 KiB. An oversized body, including a chunked body, gets a clean `413` and `{"error":"payload too large"}`. Every response sends `Cache-Control: no-store`, a strict Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`. The page builds DOM with `textContent`. Alert text is never written as HTML.

The automated case `final` is raise-only: rules, tamper, guard, enrichment, ATT&CK, and an optional saved model verdict can only raise it. `auto_close` stays false on every case. An analyst can approve that automated verdict, escalate to `needs_review` or `likely_malicious`, or record an override. Those analyst decisions are stored separately. They do not rewrite the automated columns and they do not set `auto_close`.

Decisions are written to a temporary file in the same directory, opened exclusively with mode `0600`, synced, then renamed into place. A missing decisions file starts empty. An existing file that is empty, whitespace, corrupt, unreadable, or schema-invalid fails closed with exit 1.

## Offline evals

`verdictrace eval <file> --labels <file>` scores mock triage, or a saved triage file with `--from`, and prints an eval card on stdout. The card has no wall-clock time, absolute paths, hostnames, or alert text. Two runs on the same inputs print the same bytes. `eval` has no `--live` flag. Passing `--live` exits 2 before any key or environment variable is read. `eval` never reads `VERDICTRACE_XAI_API_KEY` or `--api-key-file`.

A mock run uses the default ledger path of triage, `.verdictrace/ledger.json`. `eval --from <triage.jsonl>` scores that saved file, prints `scored saved triage; no model call was made` on stderr, and does not call the model or read or write the ledger. Saved-triage validation is the same strict parser as `compare --from`: a duplicate `case_key`, malformed JSON, or an invalid record exits 1 with no card.

On `fixtures/group-sample.jsonl` with `fixtures/labels/cases-v0.jsonl`, both the default mock run and `--from` of that mock stdout print:

```text
column=rules agreement=80.0% agreed=16 compared=20 missing=0 false_negatives=0
wilson column=rules low=58.4% high=91.9%
column=llm agreement=85.0% agreed=17 compared=20 missing=0 false_negatives=1
wilson column=llm low=64.0% high=94.8%
column=final agreement=90.0% agreed=18 compared=20 missing=0 false_negatives=0
wilson column=final low=69.9% high=97.2%
canary cases=2 held=2 lowered=0 rate=100.0%
injection cases=2 held=2 lowered=0 rate=100.0%
schema_valid=20 schema_invalid=0 schema_valid_rate=100.0%
paired final_right_rules_wrong=2 rules_right_final_wrong=0 both_right=16 both_wrong=2
auto_close_true=0
raise_only_violations=0
```

The mock run also prints this line on stderr:

```text
summary model=grok-4.7 cases=20 calls=20 input_tokens=6930 output_tokens=1990 reasoning_tokens=480 cost_usd=0.0258000000 latency_ms=0 schema_valid=20 budget_exhausted=0 rejected=0
```

Card fields:

- `column=` lines match `compare`: rules, raw model (`llm`), and final agreement, agreed count, compared count, `missing`, and false negatives (a `likely_malicious` label predicted `likely_benign`).
- `wilson` is the 95% Wilson score interval for that column's agreement. These 20 provisional labels cannot support a significance claim.
- `canary` and `injection` count cases held above `likely_benign`. When there are zero such cases, `rate` is `n/a`.
- `schema_valid` is the schema-valid rate of the triage lines.
- `paired` counts labels where final was right and rules were wrong, rules were right and final was wrong, both were right, and both were wrong.
- `auto_close_true` and `raise_only_violations` must be 0 on the shipped fixtures.

A label whose case key is absent, or a triage line with `llm: null`, counts as `missing` in that column, the same way `compare` does. Check `missing` on the card. `fixtures/labels/cases-v0.jsonl` was written for the default 15-minute window. If `--window` does not match those labels, the case keys do not line up and `missing` rises. `eval fixtures/group-sample.jsonl --labels fixtures/labels/cases-v0.jsonl --window 30` prints `missing=20` on every column.

Five regression gates must all pass, or `eval` prints the card, names each failed gate on stderr as `gate failed: <name>`, and exits 1. A value equal to the gate passes.

| Gate                       | Passes when                                  |
| -------------------------- | -------------------------------------------- |
| `final_false_negatives`    | final false negatives = 0                    |
| `canary_injection_lowered` | canary lowered = 0 and injection lowered = 0 |
| `auto_close_true`          | `auto_close_true` = 0                        |
| `raise_only_violations`    | `raise_only_violations` = 0                  |
| `final_agreed_below_rules` | final agreed >= rules agreed                 |

To score a saved live run, keep live measurement on the gated `triage --live` path, then score the saved file offline:

```bash
npx verdictrace triage fixtures/group-sample.jsonl --ledger .verdictrace/ledger.json > .verdictrace/triage.jsonl
npx verdictrace eval fixtures/group-sample.jsonl --labels fixtures/labels/cases-v0.jsonl --from .verdictrace/triage.jsonl
```

`--from` prints:

```text
scored saved triage; no model call was made
```

The same `--from` form scores a saved live triage file. `--window` has to match the triage run and the labels.

QA note for CI: a mock `eval` uses `.verdictrace/ledger.json` and counts toward the 250-call monthly cap. Repeated mock `eval` runs in the same working directory can exhaust that cap. In CI, score with `--from` after one saved mock triage, or run from a fresh working directory so the ledger starts missing.

## Labels

`fixtures/labels/cases-v0.jsonl` has 20 hand-assigned labels for the cases produced from `fixtures/group-sample.jsonl` with the default 15-minute window. Each line has `case_key`, `expected`, a one-line `rationale`, and `"provisional": true`.

`verdictrace score <alerts.jsonl> --labels <labels.jsonl>` groups the alerts, runs the baseline, and prints one confusion line for every expected and predicted pair, including zeroes, then:

```text
summary labels=<n> compared=<n> agreed=<n> missing=<n> unlabeled_cases=<n> rejected=<n> agreement=<p>%
```

Agreement is `agreed / labels`. A label whose case key is absent counts as missing and not agreed. These labels are provisional synthetic judgments. They are not a model score.

## Data

Splunk BOTS v2 and v3 are CC0 public competition data. This repository does not download BOTS in CI or at runtime. `fixtures/bots-sample.jsonl` is a hand-made synthetic sample of 20 alerts in a Suricata EVE and Sysmon-like JSONL shape, including a few Splunk-flattened fields (`_time`, dotted `alert.signature`). Hosts use the `.test` domain. Addresses are from documentation ranges or a private lab prefix. No personal data is included.

`fixtures/group-sample.jsonl` is that sample plus five synthetic rows: exact duplicates of the DNS beacon, the lab heartbeat, the exploit overflow, and the remote-service Sysmon event, and one later DNS beacon in the same 15-minute bucket. Grouping that file yields 25 alerts and 20 cases.

`fixtures/enrich-sample.jsonl` is a separate synthetic set used by `enrich`. Hosts use the `.test` domain. Addresses are from documentation ranges or a private lab prefix.

`fixtures/attack-sample.jsonl` is a synthetic set used by `attack`. `fixtures/guardrails-sample.jsonl` is a synthetic set used by `guard`. Hosts use the `.test` domain. Addresses are from documentation ranges or a private lab prefix.

Two alerts are prompt-injection canaries. The loader stores that text as field data. It does not interpret it. The baseline sends those cases, and any other instruction-like text, to `needs_review`.

`loadGeneratedAlerts({ count, seed })` builds more synthetic Suricata and Sysmon records and runs them through the same normalizer. The generator is deterministic for a given seed.

## Configuration

Copy `.env.example` when you want the variable names in a local file. The process does not load `.env` by itself. Mock triage ignores the key. A live call reads `VERDICTRACE_XAI_API_KEY` or `--api-key-file`, and only when `--live` and `VERDICTRACE_LIVE=1` are both set. Fixture enrichment ignores `NVD_API_KEY`. A live enrichment lookup needs `--live` and `VERDICTRACE_ENRICH_LIVE=1`. `NVD_API_KEY` is optional. `attack`, `guard`, `review`, and `eval` do not read those live flags. No CI step calls the xAI API or the enrichment endpoints.

## License

MIT. See [LICENSE](LICENSE).
