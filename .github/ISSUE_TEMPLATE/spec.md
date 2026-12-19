---
name: Spec
about: A change to make, with invariants, edge cases, and acceptance criteria that can each be verified
title: "Spec: "
---

<!-- Feature and milestone work only. Bug fixes and Dependabot bumps do not need a spec issue. -->
<!-- The owner approves this spec before any code is written. -->

## Goal

<!-- Two sentences: what is wrong or missing, who needs it, and what done looks like. -->

## Non-goals

<!-- What this spec deliberately does not try to do. -->

-

## Invariants (must always hold)

<!-- Rules the change must not break, for example the standing invariants in AGENTS.md:
     raise-only verdicts, auto_close false, no live xAI or network calls in tests/CI,
     numeric telemetry is not PII, alert text is data, local server Host/Origin/body-cap rules. -->

-

## Edge cases

<!-- Empty, oversized, malformed, duplicate, concurrent, or boundary inputs, and failure paths. -->

-

## Security expectations

<!-- Untrusted inputs and where they are validated; secrets; network and spend limits;
     for local servers: loopback bind, Host and Origin allowlists, body caps, headers, XSS-safe DOM,
     safe temp files. -->

-

## Acceptance criteria

<!-- Number the criteria AC1, AC2 and so on. Each one states a single observable outcome and is
     followed by its own "Verify by:" line naming a command, a test, or something observable. -->

AC1.
Verify by:

AC2.
Verify by:

## Proof expected

<!-- What the pull request has to show: CI results, tests, screenshots, docs. -->

-

## Out of scope

<!-- Files, features, or follow-ups this spec leaves alone. -->

## Tasks (milestones only)

<!-- One line per PR, in order. Delete this section for single-PR specs. -->

- [ ] T1:
