# ARTEX Python migration — engineering contract

The migration is performed on branch migration/go-to-python. The upstream Go
implementation is retained as a behavioral oracle until parity gates are met.
The goal is a native Python backend; the final application must not require a Go
runtime or call a Go binary for core behavior.

## Non-negotiable invariants

1. Preserve PostgreSQL schema, JSON/API payloads, SSE event shapes, configuration
   semantics and frontend compatibility unless a documented migration decision says
   otherwise.
2. Preserve scope authorization, dial-time address pinning, redirect checks, approval
   gates, egress limits, sandbox isolation, secret encryption and audit attribution.
3. Preserve finding-to-asset and finding-to-traffic evidence links.
4. Preserve planner/worker separation: planner emits intents; workers execute one
   intent and report observations; goal completion requires proof.
5. Do not replace a security boundary with a Python boolean check or prompt instruction.
6. Keep the original AGPL-3.0 license and notices. Record upstream source attribution.
7. No feature is complete until its behavior is exercised by automated tests.

## Migration order

### A. Contract extraction and parity harness

- Freeze a source revision and inventory every Go package, test and public endpoint.
- Extract API routes, SQL schema/migrations, JSON fixtures, tool schemas, provider wire
  fixtures and configuration behavior.
- Build deterministic fixtures so Go and Python can be compared without live targets.
- Track source package, Python module, tests, security gate, parity status and evidence.

### B. Norma runtime replacement

Port the Go SDK contracts ARTEX imports: provider messages/streaming, tools, permission
pipeline, harness loop, hooks, context compaction, transcript persistence, MCP, plan,
memory, skills, subagents and coordinator. This is a prerequisite for removing Go
from the agent runtime.

### C. Domain and persistence

Port records and validation, dual-graph stores, transactions, schema/migration runner,
secret encryption, archive stores and evidence links. Keep migration IDs immutable and
verify stored SHA-256 values exactly.

### D. Security boundary and execution services

Port intercept/guard, egress governor, DNS pinning at connection time, redirect
revalidation, recording proxy, sandbox process lifecycle, platform-specific isolation,
filesystem grants and task cancellation/deletion barriers. Linux-only controls must
fail closed when unavailable; a non-equivalent fallback is not acceptable.

### E. ARTEX agents and server

Port Goals, Planner, Worker, MainAgent, engine scheduling, task manager, API routes,
JWT/auth, SSE broadcasting, notifications, operator questions, reports, provider pool
and all supported integrations.

### F. Cutover

Run the full parity suite, security suite, recovery/failure tests, load tests and
frontend contract tests. Remove Go source/runtime dependencies only after all gates
pass. Publish limitations and migration evidence with the release.

## Validation policy

- Unit and contract tests run locally with deterministic fakes.
- Integration tests use disposable PostgreSQL and isolated local fixtures.
- Network behavior is tested using loopback-only services and controlled DNS fixtures.
- Sandbox tests must run in the appropriate Linux/container environment; skipped tests
  are reported as skipped, never counted as passes.
- Benchmarks compare Go and Python on the same fixture, concurrency and resource limits.
- A security-critical test failure blocks migration completion.

## Current implementation slice

See PYTHON_MIGRATION_LEDGER.md for exact per-area status. The initial Python package
contains immutable domain records, a conservative local scope-policy primitive and
an execution-budget ledger. These are foundational primitives only; they are not
claimed to reproduce ARTEX's complete scope, egress or agent behavior.
