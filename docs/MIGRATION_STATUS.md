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
7. `718ee326` — configuration loader, PostgreSQL DSN handling, task assessment identity/origin matching and secret redaction, with tests.\n8. `13ea7a53` — original PostgreSQL schema and all 49 migrations copied unchanged, plus async pool, advisory-lock startup and checksum-verified migration runner. PostgreSQL 16 schema/migration integration passed; the same run's wheel build failed on duplicate SQL asset inclusion, fixed in `abef6cba`.\n9. `ad72d2a2` — first async ExplorationStore methods for task constraints, launch options, intent references, open-intent rollback and facts by subtype.\n10. `af43c531` — atomic graph node/anchor/edge writes, root/node access, state/goal updates, intent counters and kind pagination.\n11. `dfabbf43` — batch node lookup, edge traversal around selected nodes, and intent-yielded fact queries.\n12. `4d5adfef` — 90-second intent claim lease, 15-second heartbeat, atomic claims, paused-intent claims, expiry/reclaim and fenced settlement.\n13. `2a3f35dd` — scheduled intent normalization with nanosecond retention, ready-frontier pagination, active/open-goal checks, goal fingerprints and full kind-page collection.\n14. `e58b7781` — atomic operator goal waiver/sign-off, abandoned-goal count, goal deletion and node-kind stats.\n15. `7cf269dc` — transactional soft-delete for live intents, retaining graph lineage and removing side-question sessions.\n16. `e23697af` — exclusive-descendant CancelIntent graph deletion with protected/shared-node preservation and exactly-once daily token-meter rollup; PostgreSQL graph-cancellation integration coverage added in the follow-up commit.\n17. `2124aa90` — task egress grant resolution and company egress snapshots restricted to operator-approved rules, with real PostgreSQL freeze semantics tests.\n18. `9ec32ee9` — live direct-source relation lookup, task ownership lookup, and source-aware node reads with terminal-intent-only inheritance. A PostgreSQL 16 integration test covers direct-source resolution and active-intent filtering.\n19. `TBD` — durable ActivityOutbox enqueue/replay, detail preservation, row-lock deduplication, savepoint retry and bounded drop after five attempts.

## Local validation

The migration workspace was tested with Python 3.13.5:

- GitHub Actions run `51930008954` passed 109 tests, Python compilation, PostgreSQL 16 schema plus 49 migrations/restart, and wheel packaging. CI for scheduled-frontier and operator-goal work is pending.
- Python bytecode compilation passed.\n- GitHub Actions run `51927728351` for commit `ec114923` completed successfully on Ubuntu.
- Ruff and mypy were not installed in the execution environment, so lint and strict type checking have not been run.

## Important limitations

This is a migration foundation, not an operational ARTEX replacement. The following remain unported:

- Complete Norma runtime: initial Anthropic Messages and OpenAI Chat Completions providers, core streaming/tool/permission harness and transcript persistence have Python ports. OpenAI Responses, Bedrock, compaction, lifecycle hooks, MCP, memory, skills, subagents, background tasks and coordinator remain unported.
- ARTEX Planner, Worker, Goals and MainAgent implementations.
- Most domain-level PostgreSQL repository/store parity and Go DB methods. Initial `ExplorationStore` operations now also include atomic graph creation, anchor validation, edge lineage, guarded goal edits, node state updates and paged reads.
- HTTP API, authentication, SSE and frontend contract compatibility.
- Recording MITM proxy, traffic replay/archive and evidence chain.
- Sandbox, Landlock, egress enforcement, dial-time DNS pinning and redirect revalidation.
- Notifications, reports, integrations, deployment and end-to-end parity. Configuration functions are not yet wired through the API/server or deployment lifecycle.

The Go application remains intact and is still required by the existing product. No claim of feature parity, production readiness, or independent Python runtime is made.

## Next engineering gates

1. Finish the Norma runtime and provider wire adapters.
2. Extract API and persistence contracts and port the database layer.
3. Port security enforcement and traffic/evidence infrastructure without weakening boundaries.
4. Port ARTEX agent orchestration and server behavior.
5. Run Go/Python contract parity, security, recovery, and end-to-end tests.
6. Remove Go only after all gates pass.

A component is complete only after its behavior and security invariants are verified by tests.
