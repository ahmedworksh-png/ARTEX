# ARTEX Go to Python migration ledger

Working branch: migration/go-to-python  
Source repository: BaaRai/ARTEX  
Fork: ahmedworksh-png/ARTEX  
Source revision: c145855090a43d817fc22288e8eb15a6238e8199 (main tree at audit time)  
License: preserve the repository's AGPL-3.0 license and required notices.

## Ground-truth inventory

The audited Git tree contains 2,890 entries (2,671 files and 219 directories):

- 1,889 Go files: 660 non-test implementation files and 1,229 _test.go files.
- 20,488,175 bytes of Go source and test content.
- 47 existing Python files. They are utilities, skill scripts, browser scripts and the
  JEPA service; they do not constitute a Python port of the application backend.
- The frontend is primarily TypeScript/TSX (Next.js/React). It remains the frontend;
  this migration targets the Go backend and Go-owned services.

### Go package inventory

Counts include implementation and test files. Test counts are shown separately.

| Package | Go files | Tests | Primary Python destination |
|---|---:|---:|---|
| server | 543 | 376 | artex/api, artex/application, artex/realtime |
| agent | 399 | 258 | artex/agents, artex/planning, artex/execution |
| db | 286 | 176 | artex/persistence, artex/migrations |
| traffic | 171 | 104 | artex/traffic |
| sandbox | 108 | 88 | artex/sandbox |
| intercept | 94 | 60 | artex/authorization, artex/intercept |
| notify | 46 | 27 | artex/notifications |
| cmd | 33 | 16 | artex/cli, artex/services |
| jepa | 21 | 10 | artex/jepa (evaluate whether model service remains separate) |
| wire | 16 | 11 | artex/wire |
| report | 12 | 9 | artex/reporting |
| sourceintel | 12 | 6 | artex/sourceintel |
| chatbridge | 11 | 5 | artex/chatbridge |
| landlock | 11 | 5 | artex/sandbox/linux |
| llmrec | 11 | 7 | artex/llm/recording |
| config | 10 | 8 | artex/config |
| egress | 10 | 6 | artex/egress |
| evidence | 10 | 5 | artex/evidence |
| android | 9 | 3 | artex/android |
| guard | 9 | 8 | artex/authorization/hooks |
| mcphttp | 9 | 7 | artex/mcp |
| enrich | 8 | 7 | artex/enrichment |
| sidequestion | 8 | 4 | artex/operator_interaction |
| llmpool | 7 | 5 | artex/llm/pool |
| archivestore | 5 | 4 | artex/archive |
| llmpolicy | 5 | 2 | artex/llm/policy |
| ghidra | 3 | 2 | artex/integrations/ghidra |
| oob | 3 | 1 | artex/oob |
| telemetry | 3 | 1 | artex/telemetry |
| knowledge | 2 | 1 | artex/knowledge |
| hardening | 1 | 1 | artex/hardening |
| deploy | 1 | 0 | deployment assets; do not translate blindly |

## Critical transitive Go dependency: Norma

ARTEX imports github.com/Autumn-27/norma, replaced in its go.mod with
github.com/BaaRai/Norma v0.4.15. Norma is not a small helper: its audited tree has
238 Go files across llm, tool, harness, agentcore, permission, compaction, memory,
skill, mcp, subagent, coordinator, hook, plan, and transcript.

A native Python port must replace every ARTEX-used Norma contract. Leaving a Go
Norma sidecar or shelling out to Go would violate the requested independent Python
runtime. Norma's tests and wire contracts must be translated into Python contract
and parity tests, not merely copied as filenames.

## Architecture facts confirmed from docs/ARCHITECTURE.md and source

1. Two persistent linked graphs: asset graph and exploration graph; evidence anchors
   connect findings to assets and archived traffic.
2. Task lifecycle: create task and scope, create exploration graph, event-driven
   planner, intent frontier, concurrent workers, facts/findings/evidence write-back,
   then explicit goal proof.
3. Planner is the sole intent generator. Workers claim one intent, execute it, write
   observations back, and stop; they do not autonomously generate new directions.
4. The server exposes a large HTTP API and SSE/event broadcaster; the frontend is
   a separate Next.js application.
5. Security boundaries include untrusted tool-output framing, argv grammar, approval
   gate, target gate, DNS pinning at dial time, redirect revalidation, egress governor,
   secret encryption, audit history and task deletion barriers.
6. ARTEX uses PostgreSQL plus numbered SQL migrations; migration ordering and
   immutable published migrations must be preserved.

## Current Python implementation status

| Area | Status | Evidence |
|---|---|---|
| Python package/build metadata | Foundation added | pyproject.toml |
| Typed domain records | Foundation added; schema parity incomplete | python/artex/domain/models.py |
| Conservative scope policy | Initial primitive only; NOT full network authorization parity | python/artex/domain/scope.py, tests |
| Execution budget ledger | Initial primitive only; integration parity incomplete | python/artex/runtime/budget.py, tests |
| Transcript persistence | JSONL store with UUID parent chains, sidechains, resume writer; also wrapped in PersistentAgentSession for conversation restoration and usage totals. Only in-process append locking is claimed. | python/artex/transcripts/store.py, python/artex/agents/persistent.py, tests |
| LLM model contracts | Message/content/usage/tool schema/stream event data types ported; initial async provider adapters are documented below | python/artex/llm/models.py, tests |
| Permission evaluator | Initial four-stage evaluator with deny priority and async-compatible approval callback | python/artex/authorization/permission.py, tests |
| Tool contracts and schema gate | Initial registry, fail-closed defaults and supported JSON-schema subset | python/artex/tools, tests |
| Stream accumulator | Normalized text/thinking/tool-use/usage events reassembled into assistant messages | python/artex/llm/accumulator.py, tests |
| Finding domain workflow | Initial pure Python rules keep triage, report stage and verification state separate; normalize severity; derive bounded names; validate POE; and detect report staleness against evidence versions. | python/artex/domain/findings.py, tests |
| PostgreSQL FindingStore | Initial async repository for create/detail reads, verification state, evidence-version-stamped reports, batch report-state changes and transactional payload mirroring. Triage and delete operations are withheld until their goal/notification/evidence-lock side effects can be preserved. | python/artex/persistence/findings.py, PostgreSQL 16 integration |
| Findings list/search | Parameterized filtering and stable pagination for severity, status, report stage, verification, class, task, literal substring query and sort. Asset/company scopes are intentionally not accepted until their resolvers are ported. | python/artex/persistence/findings.py, SQL builder and PostgreSQL integration tests |
| Finding groups and live dashboard stats | Task-group aggregate pages with per-severity counts, unassigned/deleted-task bucket, plus live count cards, classes and task dropdowns. Dashboard stats use one repeatable-read read-only snapshot. Archived task aggregates and company attribution remain excluded. | python/artex/persistence/findings.py, PostgreSQL 16 integration |
| Embedded knowledge pack | Original upstream ATT&CK, CWE and WSTG JSON datasets copied byte-for-byte; Python loader validates source metadata, non-empty entries and unique IDs; case-insensitive exact-ID lookup, multi-token ranked search, limit clamping and canonical CWE membership. Attribution and all three source licenses are included in the package. | python/artex/knowledge, test_knowledge_pack.py and wheel asset assertions |
| Report rendering and quality | Task-level Markdown report, severity/verification summaries, triage exclusion, evidence quality, stale-report notices, bounded coverage gaps, incomplete-scan status and untested-surface residuals. CommonMark-aware ATX/Setext reindentation and unsupported-absolute-claim scanning are also present. | python/artex/reporting/task.py, quality.py, markdown.py, claims.py, test_reporting_task.py |
| Finding Markdown/ZIP exports | Single and combined Markdown findings, severity/verification summaries, CWE canonicalization, bound traffic references, per-finding report files, JSON manifests, request/response `.http` and `.bin` bodies, CRC verification, exclusive 0600 output. CSV formula safety and bounded Unicode filenames remain. | python/artex/reporting/finding_markdown.py, archive.py, exports.py, tests |
| Async agent harness | Initial provider-driven loop, tool execution, permission gate, concurrency-safe batching, time/output limits and nonce-framed untrusted outputs with prompt-side trust instructions; hooks/compaction remain unported. Persistent wrapper reorders adjacent tool-result/extra-message runs before sending them to providers. | python/artex/agents/harness.py, python/artex/agents/persistent.py, tests |
| Anthropic Messages provider | Initial async adapter: request serialization, SSE normalization, complete responses, usage/cache accounting, retry handling | python/artex/llm/providers.py, tests |
| OpenAI Chat Completions provider | Initial async adapter: request serialization, SSE normalization, complete responses, tool-call pairing, Gemini thought signatures and usage | python/artex/llm/providers.py, tests |
| Configuration subsystem | Initial Python port of JSON config loading, config-path precedence, key directory, skill directory, PostgreSQL DSN precedence/encoding, task assessment User-Agents/origin matching and DSN secret redaction. Config is a foundation, not full server wiring. | python/artex/config, 20 tests |
| Norma Python replacement | Partial: provider-neutral messages/stream events, tool registry/schema gate, four-stage permission pipeline, transcript persistence, stream accumulator, initial async loop, Anthropic Messages and OpenAI Chat Completions adapters. Still missing compaction, lifecycle hooks, MCP, memory, skills, subagents, background tasks, coordinator, OpenAI Responses and Bedrock-specific support. | python/artex/llm, tools, authorization, agents, transcripts; 75 local tests |
| Evidence body storage | Content-addressed SHA-256 blobs, exact length/hash verification, staging/fsync/atomic publication, verified cross-store copies and conservative orphan cleanup. Garbage collection requires a caller-supplied consistent DB reference snapshot under the evidence lock. | python/artex/evidence/store.py, test_evidence_store.py |
| Secret-at-rest handling | Go-compatible AES-256-GCM `enc:v1:` envelopes, AAD-bound table/column keys, owner-only key file, all-ciphertext validation and conditional legacy plaintext backfill under PostgreSQL advisory lock. | python/artex/config/secrets.py, persistence/secrets.py, tests |
| Finding traffic lifecycle and exports | Task/archive/version locks; task-owned capture preparation; binding insert/edit/remove/reorder; locked metadata reads; verified body streaming after lock release; snapshot install callback; snapshot/body GC; task ZIP export; automatic goal revalidation; duplicate-report better-proof merge and graph POC sync. Live MITM capture/replay still missing. | python/artex/persistence/traffic_evidence.py, traffic_locks.py, traffic_prepare.py, goal_revalidation.py, better_proof.py, evidence/store.py and tests |
| Snapshot identity and offline verification | Go-compatible snapshot normalization/hash with Go golden fixtures; bounded ZIP verifier validates paths, duplicate entries/manifest keys, binding manifests, snapshot identity, raw/rendered bodies and CRC. Optional independent SHA-256 pin is separate from internal consistency. CLI command `artex-verify-evidence` added. | python/artex/evidence/snapshot.py, verify.py, verify_cli.py, test_evidence_verify.py |
| Atomic graph-backed FindingRecorder | Validates task/exploration and intent ownership, checks asset anchors, creates finding graph node + anchors + yields edge + findings row, best-effort notification savepoint, and optional traffic bindings in one transaction. Exposed through ExplorationStore. | python/artex/persistence/recording.py, test_persistence_recording.py |
| Transactional Finding triage | Single/bulk/task-scoped triage with task/finding/evidence locks, finding + graph status mirror, goal revalidation for false-positive/duplicate/ignored, savepoint-isolated notification snapshots, and atomic RSI lesson sync. Repeated status is a no-op; lesson extraction failure rolls back the transition. | python/artex/persistence/triage.py, findings.py, test_persistence_triage.py |
| Deterministic RSI lesson extraction | Positive/negative/caution derivation from finding dispositions and completed retests, approved company/category scoping, SHA-256 dedupe, evidence provenance, withdrawal history and retirement on last-support removal. Sync is run once per changed task within triage transaction. | python/artex/persistence/lessons.py, test_persistence_lessons.py, PostgreSQL triage integration |
| Task RSI lesson selection and usage | Company/category-aware selection, ranking (company scope, category, kind, support), JSON evidence manifest, Unicode-safe bounded prompt rendering, and idempotent `shadow`/`inject` usage logging for rendered IDs only. | python/artex/persistence/lesson_store.py, test_persistence_lesson_store.py |
| Finding retest and report verification | Conversation-bound retest lifecycle (create/start/result/finish/recovery/history), negative-control enforcement, POE quote evaluator with bounded gzip/deflate/Brotli decoding, and evidence-version-fenced report writes with up to three re-assessments. Report writes can reserve an opt-in clean-room run for high/critical findings. | python/artex/persistence/finding_retests.py, report_verification.py, python/artex/domain/verification.py; PostgreSQL integration tests |
| Clean-room retest agent runtime | Strict clean-room tool allowlist, fixed conversation-bound retest tools, browser scripting tool removal, same-host console/dialog marker observation, session registry/runner, fail-closed metadata handling, and mandatory source-task egress/sandbox adapter. A caller still dispatches the reserved conversation; HTTP server/background dispatch is not ported. | python/artex/agents/clean_room.py, retest_runner.py, test_agent_clean_room.py, test_agent_retest_runner.py |
| SQLite replay attribution | Read-only lookup against the existing Go SQLite traffic index. Enforces retest owner, start time, complete exchange, case-insensitive method, scheme/host/effective-port/path identity and 5,000-row keyset pagination. Integrated with the clean-room runner through `ReplayCapturedStore.probe`. | python/artex/traffic/replay.py, test_traffic_replay.py, runner replay integration |
| Task-scoped counterevidence | Appends non-duplicate counterevidence only for the owning task under evidence/task/finding locks. | python/artex/persistence/counterevidence.py, test_persistence_counterevidence.py |
| Finding proof verification and goal fence | Verifies bound proof traffic against linked asset hosts and capture existence, honors explicit proof vs supporting fallback, and uses an evidence-version fence before proves edge/goal met writes. Integration test covers a stale version after a new binding. | python/artex/persistence/finding_proof.py, test_finding_proof.py |
| CORS proof validation | Fetch-style serialized browser Origin checks, strict raw HTTP header parsing, duplicate header rejection, exact ACAO matching and wildcard/credentials rejection; only CORS-class findings invoke the validator. | python/artex/domain/cors.py, test_domain_cors.py |
| Better-proof evidence selection | Port of proof/control qualification from bound traffic only: response requirement, callback receipt rejection, host binding, repeated-request rejection, explicit proof/verification roles, CORS checks, 8K evidence merge cap and transactional findings/graph POC update. | python/artex/persistence/better_proof.py, test_better_proof.py, test_persistence_better_proof.py |
| Capability-aware goal gate | Domain checks for capability/root goals and negative outcomes; refuses false-positive/duplicate/ignored or low/informational findings as capability proof. | python/artex/domain/goal_gate.py, test_domain_goal_gate.py |
| Task-local fact provenance | Checks recorded human/tool activity in the same exploration, excludes target responses and OOB/DNSLog callbacks, and requires every evidence line to be quoted from one authoritative tool-result activity. | python/artex/domain/provenance.py, exploration_extended.py, test_persistence_goal_provenance.py |
| Goal proof service and tool | ToolRegistry `prove_goal` validates local goal/fact/finding nodes, waiver/provenance/confidence, capability proof and finding traffic/version fences, then atomically writes proves edge + met state. Returns all-goals-settled; does not complete the task runtime. | python/artex/agents/goal_proof.py, goal_tools.py, test_agent_goal_proof.py, test_goal_proof_tool.py |
| Structured GoalsDecomposer | Structured `set_goals`/`set_constraints` tools, one strict retry, no old-goal false positives, streaming and non-streaming provider modes, task-bound `for_task()`/`decompose_task()`, and optional guarded AssetStore scope registration. | python/artex/agents/goals.py, harness.py, test_agent_goals_decomposer.py, test_agent_harness.py |
| Coverage-only TaskScopeStore | Normalizes public-suffix domains, subdomains, exact hosts, IP/CIDR, companies, ICP, keywords and Android package IDs; computes expansion/dedupes; agent entries remain unapproved and do not create egress grants. `add_task_scope` requires an injected sandbox/ADB guard. | python/artex/persistence/task_scope.py, test_persistence_task_scope.py, PostgreSQL 16 integration |
| ARTEX Planner / Worker / Goals / MainAgent | Partial foundation only | Goal decomposition and `prove_goal` APIs exist; full Planner, Worker, Goals orchestration and MainAgent runtime remain unported. |
| PostgreSQL schema, migration runner and exploration store | Original `schema.sql` plus all 49 numbered SQL migration files included byte-for-byte. Async Python pool, pinned advisory-lock startup, deadlock retry, per-migration transactions and SHA-256 history checks. PostgreSQL 16 integration test applies all 49 and tests repeated startup. Exploration-scoped operations now include task constraints, launch settings, reference pagination, intent rollback, facts by subtype, root/node reads, atomic node+anchor+edge writes, state updates, open-goal waiver/sign-off, goal deletion, node stats, kind pagination, batched node reads, edge adjacency, yielded facts, scheduled-intent normalization, priority/FIFO ready-frontier paging, active/runnable state checks, lease-based intent claims and stale-worker fencing. Soft deletion of active Intents now preserves lineage and cleans side sessions; hard CancelIntent now computes exclusively-owned descendants, preserves shared/protected nodes, rolls token usage into daily ledger rows and removes findings safely. Most ARTEX Go DB methods remain unported. The first Findings domain/repository slice now includes create/detail, proof-quality updates, report-stage transitions, version-staleness checks, lean task metadata and global list/search pagination. Finding behavior now also includes transactional triage/goal revalidation, notification snapshots, deterministic RSI lesson extraction/withdrawal, task-scoped lesson retrieval/rendering/usage, finding retest persistence, POE quote verification, evidence-version-fenced report writes and opt-in clean-room reservations. Evidence-lock-aware finding deletion, asset/company filters/tree and archived aggregates remain unported. Traffic evidence now has task-owned capture preparation, binding add/update/remove/reorder, version and archive locks, goal revalidation, better-proof/control merging, verified body streaming, snapshot install/export and retention cleanup. A read-only SQLite replay-attribution adapter is ported, but the live capture/MITM/rewrite runtime remains unported. The task Markdown renderer, heading rewriting, claim scanner, coverage residual output, CSV/Markdown exports, ZIP archive construction and traffic attachment writing now have Python slices with tests. Full Go/Python output parity and end-to-end application integration remain to be proven. | `python/artex/persistence`, PostgreSQL 16 CI integration and repository tests |
| HTTP API / SSE | Not started | Server package inventory complete, routes not mapped |
| Traffic MITM / replay / archive | Not started | Must preserve evidence semantics and TLS behavior |
| Sandbox / egress / Landlock | Not started | Security-critical; no unsafe substitute acceptable |
| Notifications / MCP / provider pool | Not started | Integration mapping pending |
| Frontend compatibility | Not started | Existing Next.js contract must remain stable |
| End-to-end parity | Not started | No parity claim is made |

## Latest validation

GitHub Actions run `51969316679` (commit `6a29f2ba2be6`) passed 909 tests, Python bytecode compilation, PostgreSQL 16.16 integration and wheel packaging with `schema.sql`, all 49 SQL migrations and embedded knowledge assets. Run `51969155957` (`44f70dd7f39a`) passed 907 tests, and run `51968596512` (`74848801a105`) passed 903 tests with the same compile/package/PostgreSQL checks. These are Python migration tests, not the upstream ARTEX suite and not full parity. Ruff and mypy are configured but have not been run.

## Required migration gates

A component is complete only when all of the following are true:

- Its Go public behavior and data contracts have been documented.
- Python implementation exists and has strict typing.
- Positive, negative, boundary and failure-mode tests have been ported.
- Wire, persistence and configuration compatibility tests pass where applicable.
- Security behavior is equal or demonstrably stricter without functional breakage.
- The component runs without a Go binary or Go library.
- Its row in this ledger is updated with test evidence and commit SHA.

No Go package may be marked migrated because a similarly named Python module exists.
