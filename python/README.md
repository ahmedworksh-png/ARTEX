# ARTEX Python migration workspace

This is the native Python implementation workspace for the Go-to-Python migration.
The original Go application remains intact as a behavioral reference until each
component reaches its parity gate.

## Implemented foundations

- Typed immutable domain records.
- A conservative, default-deny scope policy primitive.
- Concurrent execution-budget ledger.\n- Runtime config file loading, config/skills/key directory precedence and PostgreSQL DSN resolution.\n- Task-scoped assessment User-Agent identities with exact HTTP(S) origin matching.\n- PostgreSQL DSN / URL secret redaction with fail-closed handling for malformed credentials.
- Provider-neutral LLM messages, content blocks, usage and normalized stream events.
- Initial async Anthropic Messages and OpenAI Chat Completions adapters.
- Ordered tool registry, fail-closed tool defaults and JSON input-schema validation.
- Four-stage permission evaluator with explicit deny priority.
- Async streaming/tool-use harness with bounded concurrency and time limits.
- Nonce-framed untrusted tool outputs and prompt-side trust instructions.
- Append-only JSONL transcripts, UUID parent chains, sidechains and session resume.
- Transcript-backed PersistentAgentSession wrapper with assistant-turn token accounting.
- Contract and integration tests for these foundations.

## Not yet a complete ARTEX port

The ARTEX-specific Planner, Worker, Goals and MainAgent, PostgreSQL graph stores,
HTTP API/SSE, traffic recording proxy, sandbox, DNS pinning, redirect enforcement,
egress controls, evidence/archive chain, notification integrations, full Norma
runtime features, and end-to-end compatibility tests remain incomplete.

Do not deploy this workspace as a replacement for ARTEX. The Go implementation is
still required. The migration ledger in docs/PYTHON_MIGRATION_LEDGER.md is the
authoritative status and must remain accurate.

## Development

    python -m pip install -e '.[test,dev]'
    PYTHONPATH=python python -m pytest

Python package source lives under python/artex; tests live under python/tests.
