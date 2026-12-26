# ARTEX Python module mapping

This matrix is the initial ownership map, not a claim that every package is ported.

| Go source area | Python destination | Required compatibility surface | Risk |
|---|---|---|---|
| cmd/artex, config | artex/cli, artex/config | flags, env precedence, redaction, signals, graceful shutdown | High |
| server | artex/api, artex/application, artex/realtime | HTTP routes, auth/JWT, JSON payloads, SSE, lifecycle | Critical |
| agent | artex/agents, artex/planning, artex/execution | prompts, tools, state machine, budgets | Critical |
| db, db/migrations | artex/persistence, SQL migrations | PostgreSQL schema, SQL semantics, transactions, migration hashes | Critical |
| traffic | artex/traffic | MITM capture, replay, rewrite rules, archive/index, TLS and evidence references | Critical |
| intercept, guard | artex/authorization, artex/intercept | argv grammar, target gate, approvals, pins, audit attribution | Critical |
| sandbox, landlock, egress, egress-guard | artex/sandbox, artex/egress | process isolation, syscall restrictions, filesystem grants, network allowlists | Critical |
| evidence, archivestore | artex/evidence, artex/archive | immutable evidence, content hashes, retention, restore | Critical |
| llmpool, llmrec, llmpolicy | artex/llm | provider protocol, streaming events, retries, key rotation, wire recording, usage | High |
| mcphttp | artex/mcp | MCP HTTP/SSE protocol, auth, lifecycle | High |
| notify, chatbridge, sidequestion | artex/notifications, artex/chatbridge, artex/operator | payloads, redaction, SSRF protections, operator suspension/resume | High |
| report | artex/reporting | Markdown/CSV/JSON schema and escaping | Medium |
| sourceintel, enrich, knowledge | artex/intelligence, artex/enrichment, artex/knowledge | normalization and provenance | High |
| wire | artex/wire | stable JSON/protobuf formats and compatibility | High |
| android | artex/android | ADB ingestion and broker protocols | High |
| jepa | artex/jepa or separate Python service | model/feature/wire contract; evaluate existing jepa_service | Medium |
| ghidra, oob | artex/integrations | external tool protocols and evidence boundaries | Medium |
| telemetry, hardening | artex/telemetry, artex/hardening | OTLP, health checks and startup security invariants | High |
| web | Remains Next.js/TypeScript | API and SSE contract compatibility | High, not a Go-to-Python translation |
| skills, scripts, deployment | Retain or adapt selectively | documented interfaces and runtime behavior | Medium |

## Norma replacement map

| Norma Go package | ARTEX Python destination | Required behavior |
|---|---|---|
| llm | artex/llm/protocols | Anthropic/OpenAI compatible requests, responses and streaming |
| tool | artex/tools | schemas, registry, execution contracts, fail-closed defaults |
| permission | artex/authorization/policy | four-stage permission evaluation and modes |
| harness | artex/agents/runtime | streaming loop, tool scheduling, cancellation, event lifecycle |
| agentcore | artex/agents/session | resumable stateful session API |
| compaction | artex/agents/context | token-aware context management and compaction boundaries |
| hook | artex/agents/hooks | lifecycle hooks and blocking/rewrite semantics |
| subagent, coordinator | artex/agents/delegation | isolated child agents, depth guard, bounded fan-out |
| mcp | artex/mcp | stdio and in-process MCP transports |
| plan | artex/agents/plan_mode | read-only plan phase and approval transition |
| memory | artex/memory | persistent memory format, relevance and staleness |
| skill | artex/skills | SKILL.md discovery and dynamic tool unlock |
| transcript | artex/agents/transcripts | append-only JSONL, parent links, sidechains and resume |
