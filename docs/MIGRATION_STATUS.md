# ARTEX Go-to-Python migration status

**Status: IN PROGRESS — NOT A COMPLETE PORT**

Repository: `ahmedworksh-png/ARTEX`  
Working branch: `migration/go-to-python`  
Source project: `BaaRai/ARTEX`  
Upstream source tree audited: `c145855090a43d817fc22288e8eb15a6238e8199`

## Work committed

1. `cf6a0fe5` — initial Python workspace, typed domain records, a conservative local scope policy, execution budget ledger, tests, and migration documentation.
2. `fafacc2c` — initial Norma contract ports: provider-neutral LLM message/stream types, permission modes and evaluator, tool contracts and registry, JSON input validation, and agent event records.
3. `405498b5` — append-only JSONL transcript persistence with UUID chains, subagent sidechains and resume writer.
4. `31a90a50` — initial async Norma harness and stream accumulator.
5. `5fdfc3f3` — native async Anthropic Messages and OpenAI Chat Completions adapters, provider tests, and nonce-based untrusted-output hardening.
6. `b8cbed91` — transcript-backed resumable session wrapper with tool-result ordering normalization.
7. `718ee326` — configuration loader, PostgreSQL DSN handling, task assessment identity/origin matching and secret redaction, with tests.
8. `13ea7a53` — original PostgreSQL schema and all 49 migrations copied unchanged, plus async pool, advisory-lock startup and checksum-verified migration runner. PostgreSQL 16 schema/migration integration passed; the same run's wheel build failed on duplicate SQL asset inclusion, fixed in `abef6cba`.
9. `ad72d2a2` — first async ExplorationStore methods for task constraints, launch options, intent references, open-intent rollback and facts by subtype.
10. `af43c531` — atomic graph node/anchor/edge writes, root/node access, state/goal updates, intent counters and kind pagination.
11. `dfabbf43` — batch node lookup, edge traversal around selected nodes, and intent-yielded fact queries.
12. `4d5adfef` — 90-second intent claim lease, 15-second heartbeat, atomic claims, paused-intent claims, expiry/reclaim and fenced settlement.
13. `2a3f35dd` — scheduled intent normalization with nanosecond retention, ready-frontier pagination, active/open-goal checks, goal fingerprints and full kind-page collection.
14. `e58b7781` — atomic operator goal waiver/sign-off, abandoned-goal count, goal deletion and node-kind stats.
15. `7cf269dc` — transactional soft-delete for live intents, retaining graph lineage and removing side-question sessions.
16. `e23697af` — exclusive-descendant CancelIntent graph deletion with protected/shared-node preservation and exactly-once daily token-meter rollup; PostgreSQL graph-cancellation integration coverage added in the follow-up commit.
17. `2124aa90` — task egress grant resolution and company egress snapshots restricted to operator-approved rules, with real PostgreSQL freeze semantics tests.
18. `9ec32ee9` — live direct-source relation lookup, task ownership lookup, and source-aware node reads with terminal-intent-only inheritance. A PostgreSQL 16 integration test covers direct-source resolution and active-intent filtering.
19. `f57ff18a` — durable ActivityOutbox enqueue/replay, detail preservation, row-lock deduplication, savepoint retry and bounded drop after five attempts.
20. `a3a2e189` — preserve original activity timestamps and source-task provenance during outbox replay.
21. `12e6f459` — typed finding workflow rules: separate triage/report/verification states, severity normalization, name derivation, POE bounds and report staleness.
22. `ef5380a1` — initial async PostgreSQL FindingStore: insert/read, verification state, report evidence version, report-stage batch writes and transactional node-payload mirroring.
23. `e0d1d9d0` — correct the JSONB integration assertion to support asyncpg's decoded and text forms.
24. `ed21f64d` — parameterized Finding list filters, literal wildcard search and stable pagination.
25. `5ee2683b` — live finding groups by task with severity counts and independent paged totals.
26. `9ced6a9d` — live dashboard Finding statistics in one repeatable-read, read-only PostgreSQL snapshot.
27. `5a4856f5` — embed the upstream ATT&CK, CWE and OWASP WSTG datasets with validation, exact-ID lookup, ranked search and original attribution/license files.
28. `d4f15268` — initial CommonMark-aware unsupported-absolute-claim scanner and tests (CI exposed 10 qualification/decoding gaps).
29. `f4d17792` — align the negation/advice/denial rules with the Go grammar and add single-pass CommonMark reference decoding.
30. `77594ff4` — task Markdown report renderer with triage-aware summaries, severity/verification counts, evidence quality, freshness, coverage gaps and untested-surface residuals.
31. `88545047` — standalone and collection Markdown finding exports, CWE resolution, quality metadata and traffic references.
32. `2cee8f3f` — ZIP evidence export with JSON binding manifests, request/response HTTP and raw-body files, CRC checks and private exclusive output.
33. `009ce0f0` — immutable content-addressed body store with SHA-256/length checks, staging, fsync, atomic publication, verified copy and retention cleanup.
34. `277784b2` / `006e335a` — Go-compatible AES-256-GCM secrets, key loading, ciphertext validation and conditional plaintext backfill under PostgreSQL advisory lock.
35. `9bc2b9e7` / `21867472` — locked finding-traffic reads, encrypted-header opening, staged metadata/body copy and integrated ZIP export.
36. `d85211bc` — Go-compatible snapshot normalization and SHA-256 identity calculation with Go-generated golden values.
37. `1f77813e` / `a36cb7e7` — bounded offline ZIP verifier and `artex-verify-evidence` CLI for path, manifest, identity, HTTP/raw-body, CRC, limits and optional trusted-pin checks.
38. `27feaa1c` / `2af76c00` — advisory-lock snapshot lifecycle collection: mark unreferenced snapshots, remove them after grace, then remove old unreferenced body blobs.
39. `45db309c` / `37d03f22` — task-owned capture preparation with body hash/length verification, Go snapshot identity and rewrite provenance; `bind_refs` rechecks task ownership and evidence version after preparation.
40. `2ab99726` / `41a3ef06` — binding detail reads, verified body streaming after releasing the DB lock, and portable snapshot installation through a metadata-restore callback.
41. `b11e3a13` / `75a10b0f` — strict Fetch-style CORS Origin/ACAO validation and raw-header parsing for CORS proof.
42. `7a812a27` / `cd66ebac` — better-proof/control evidence selection, duplicate-report evidence merge, and atomic task-owned traffic binding with goal revalidation and graph POC synchronization.
43. `92fb5d1b` / `3768ffea` — public package exports for CORS and better-proof services.
44. `664732c6` / `9922af36` / `e2ae2cff` — atomic graph-backed FindingRecorder: task and intent checks, asset anchors, yields edge, finding row, best-effort notification savepoint and optional traffic bindings.
45. `ef471a43` / `7a74dd6e` — task-scoped counterevidence append under evidence/task/finding locks, with ownership checks and duplicate suppression.
46. `500b8e77` / `f8790782` / `840eb773` — finding proof verification against linked asset hosts and capture existence, plus version-fenced proves linking and goal completion.
47. `f8e53b9e` / `c4ab5d73` — correct secret backfill identity for the tools table (key, not id) with regression coverage.
48. `5c066590` / `44b15fb3` / `4eb3fa27` — transactional finding triage: single/bulk/task-scoped status updates, task/finding/evidence locks, graph payload mirroring, goal proof revalidation and savepoint-isolated status notifications.
49. `c2a199a3` / `9cb00dae` — deterministic RSI lesson extraction and withdrawal: company/category scope, positive/negative/caution lessons, finding/retest evidence, dedupe keys, retained withdrawal history and transactional sync on triage changes.
50. `4ee18c56` / `08d14e99` / `f5ef0715` — task lesson selection, company/category ranking, evidence rendering with Unicode rune limits, and `shadow`/`inject` usage logging via `Database.lesson_store()`.
51. `92bd4170` / `a42cf5bd` / `81957693` — PostgreSQL integration and regression coverage for lesson scope, triage rollback, renderer boundaries, and stale proof fences.
52. `46e7c7d8` / `77048554` — evidence-version-fenced POE report writes, report claim checks, automatic opt-in clean-room reservation, immutable evidence-version/POE/quote snapshots, and transactional notification/lesson effects.
53. `8cfa288a` / `3b2ded92` / `f2c32274` — clean-room agent session runner, strict tool allowlist, conversation-bound retest tools, browser marker observation, replay-based server judgement, and mandatory source-task scope adapter.
54. `8a6b87a0` / `e8a86322` / `76e5bcf3` / `9026c644` — read-only SQLite `ReplayCapturedStore` port with owner/time/method/origin/path matching, default-port normalization, decoded paths, and bounded keyset pagination; runner integration tests cover session replay attribution.
55. `GoalGate` and task-local fact provenance — capability/root goal protection, negative-result detection, human/tool-result provenance, OOB/target-response exclusion, quote-to-activity checks and strict evidence-line limits (`python/artex/domain/goal_gate.py`, `provenance.py`, `exploration_extended.py`).
56. `GoalProofService` and `prove_goal` ToolRegistry adapter — local goal/evidence resolution, waiver refusal, observed-confidence/provenance requirements, finding proof traffic and evidence-version fencing, plus atomic proves-edge/goal-state writes (`python/artex/agents/goal_proof.py`, `goal_tools.py`).
57. Structured `GoalsDecomposer` — goal/constraint tools, one strict retry for missing structured goals, streaming and complete-provider modes, persisted-task binding via `for_task()`/`decompose_task()`, and optional scope registration only when a runtime guard is injected (`python/artex/agents/goals.py`, `harness.py`). This is the decomposition slice, not the full ARTEX Planner/Goals runtime.
58. Coverage-only `TaskScopeStore` — root/subdomain/exact-host, IP/CIDR, company, ICP, keyword and Android package normalization; declared-scope expansion and duplicate handling; agent rows remain unapproved and do not grant egress. `add_task_scope` is exposed only with an explicit guard (`python/artex/persistence/task_scope.py`, `test_persistence_task_scope.py`).

## Local validation

The migration workspace was tested with Python 3.13.18:

- GitHub Actions run `51969316679` for commit `6a29f2ba2be6` completed successfully: **909 tests passed**, Python bytecode compilation, PostgreSQL 16.16 integration, and wheel packaging with `schema.sql`, all 49 SQL migrations and embedded knowledge assets.
- Run `51969155957` for commit `44f70dd7f39a` passed 907 tests with the same compile/package/PostgreSQL checks.
- Run `51968596512` for commit `74848801a105` passed 903 tests, including coverage-only task-scope storage.
- Earlier successful baseline `51967940689` for commit `967e24f...` covered goal decomposition and non-streaming provider execution.
- Ruff and mypy remain configured but have not been run as part of CI.
## Important limitations

This is a migration foundation, not an operational ARTEX replacement. The following remain unported:

- Complete Norma runtime: initial Anthropic Messages and OpenAI Chat Completions providers, core streaming/tool/permission harness and transcript persistence have Python ports. OpenAI Responses, Bedrock, compaction, lifecycle hooks, MCP, memory, skills, subagents, background tasks and coordinator remain unported.
- Full ARTEX Planner, Worker, Goals orchestration and MainAgent implementations. Initial `GoalsDecomposer`, `GoalProofService` and `prove_goal` ToolRegistry APIs now exist, but scheduling, worker claiming/execution, task-wide goal orchestration and MainAgent lifecycle parity remain unported.
- Most domain-level PostgreSQL repository/store parity and Go DB methods remain. Initial `ExplorationStore` operations include atomic graph creation, anchor validation, edge lineage, guarded goal edits, node state updates and paged reads. `FindingStore` now includes create/detail, verification, version-fenced report writes, stage transitions, status triage, goal revalidation, task-scoped bulk status changes, list/search/groups/dashboard, retest persistence, and deterministic RSI lesson extraction/selection/usage. Evidence-lock-aware finding deletion, asset/company filters/tree, archived aggregates and remaining DB methods are still incomplete.
- HTTP API, authentication, SSE and frontend contract compatibility.
- Live MITM capture/recording proxy, request/response rewrite execution and archive runtime. A read-only SQLite `ReplayCapturedStore` is now ported for attribution against an existing Go traffic index; it does not replace capture or the proxy.
- Built-in sandbox, Landlock, egress enforcement, dial-time DNS pinning and redirect revalidation. The clean-room runner deliberately requires an injected source-task scope adapter and will refuse to start without one; the adapter and actual OS sandbox still need to be ported.
- Notification delivery/worker dispatch, several integrations, the HTTP API/authentication/SSE layer, deployment and end-to-end parity remain unported. Report writes can reserve a clean-room conversation transactionally, and the Python runner can execute it when called by an integrating application; automatic server dispatch is not yet connected. Reporting now has task Markdown, coverage gaps/residuals, single/bulk finding Markdown, ZIP exports and traffic attachment files; CSV export, safe filenames, claims scanning and canonical CWE validation are also present. Evidence has content-addressed storage, encrypted-header reads, binding lifecycle, goal revalidation, better-proof merge, snapshot installation and an offline ZIP verifier. The live capture engine, MITM proxy, rewrite execution, automatic server dispatch and full API/server wiring remain unported. Read-only replay attribution against an existing SQLite traffic index is implemented, but no Python traffic producer exists yet. Configuration and secret initialization still need complete application lifecycle integration.

The Go application remains intact and is still required by the existing product. No claim of feature parity, production readiness, or independent Python runtime is made.

## Next engineering gates

1. Finish the Norma runtime and provider wire adapters.
2. Extract API and persistence contracts and port the database layer.
3. Port security enforcement and traffic/evidence infrastructure without weakening boundaries.
4. Port ARTEX agent orchestration and server behavior.
5. Run Go/Python contract parity, security, recovery, and end-to-end tests.
6. Remove Go only after all gates pass.

A component is complete only after its behavior and security invariants are verified by tests.
