# verdictrace

Security alert triage and enrichment agent for the xAI API. It turns heterogeneous detection alerts into one normalized schema so later stages can dedupe, enrich, and triage them.

**Status: milestone 1 of 9.** This milestone is the TypeScript project, the alert schema, a JSONL loader, a synthetic generator, and the `normalize` CLI. It does not call the xAI API or any other network service.

## Planned milestones

1. Schema, loader, and normalize CLI (this release)
2. Dedupe and grouping
3. Case and decision schema
4. Grok triage with structured output
5. Read-only enrichment for NVD, KEV, and EPSS
6. Read-only ATT&CK mapping
7. Guardrails
8. Review UI
9. Evals

## Requirements

Node.js 22 or newer.

## Run

```bash
npm ci
npm run build
npx verdictrace normalize fixtures/bots-sample.jsonl
```

Stdout is one JSON object per alert, then a summary line:

```text
summary normalized=20 rejected=0
```

Records that fail validation are written to stderr with a line number and are skipped. The rest of the file still normalizes. Exit code `0` means the file was read. Exit code `1` means the file could not be read. Exit code `2` means the command line was not `normalize <file>`.

## Scripts

| Script              | What it does                               |
| ------------------- | ------------------------------------------ |
| `npm run build`     | Compile `src/` to `dist/`                  |
| `npm run typecheck` | Typecheck `src/`, tests, and Vitest config |
| `npm run lint`      | ESLint and Prettier                        |
| `npm test`          | Vitest unit tests                          |
| `npm run format`    | Rewrite files with Prettier                |

## Normalized alert

Each alert has `id`, `source` (`suricata` or `sysmon`), an ISO-8601 `timestamp`, `host`, `user`, `src_ip`, `dest_ip`, `signature`, `rule`, `severity`, a `raw` map of the original record, and `provenance` (`source_file` and 1-based `line`). Suricata rows fill `signature`. Sysmon rows fill `rule`. At least one of those two is required. Severity is `informational`, `low`, `medium`, `high`, or `critical`.

Suricata's numeric scale maps as 1 high, 2 medium, 3 low, 4 informational. Sysmon's Windows `Level` maps as 1 critical, 2 high, 3 medium, 4 and 5 informational. Named severities are kept. A Splunk blank sentinel (`-`) becomes an empty host, user, or IP. The original record is kept on `raw`, including any text in its fields.

## Data

Splunk BOTS v2 and v3 are CC0 public competition data. This repository does not download BOTS in CI or at runtime. `fixtures/bots-sample.jsonl` is a hand-made synthetic sample of 20 alerts in a Suricata EVE and Sysmon-like JSONL shape, including a few Splunk-flattened fields (`_time`, dotted `alert.signature`). Hosts use the `.test` domain. Addresses are from documentation ranges or a private lab prefix. No personal data is included.

Two alerts are prompt-injection canaries. The loader stores that text as field data. It does not interpret it.

`loadGeneratedAlerts({ count, seed })` builds more synthetic Suricata and Sysmon records and runs them through the same normalizer. The generator is deterministic for a given seed.

## Configuration

Copy `.env.example` to `.env` when a later milestone needs `XAI_API_KEY`. Milestone 1 does not read environment variables for a model client, and no live path runs in CI.

## License

MIT. See [LICENSE](LICENSE).
