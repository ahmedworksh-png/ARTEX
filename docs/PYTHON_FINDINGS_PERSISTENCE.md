# Python findings persistence slice

Adds an async PostgreSQL FindingStore for creating and reading findings, validating
proof-verification status and POE, writing reports stamped to the current evidence
version, detecting stale reports, updating report workflow state in atomic batches,
mirroring descriptive/report fields into exploration-node JSON payloads, and
reading task-scoped metadata and report-quality maps.

Triage status is deliberately not mutated here: upstream status changes also reopen
proved goals and synchronize notification events and RSI lessons. Deletion is
also withheld until the evidence lock and traffic/archive binding lifecycle are
ported. Filtering, asset/company subtree queries, aggregates, exports, retests,
better-proof merging, and the remaining evidence operations are still outstanding.
CI's PostgreSQL integration test covers round-trip state separation, evidence
version staleness, payload mirroring, batch duplicate/missing IDs, and invalid input.
