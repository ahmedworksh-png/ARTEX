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


## List/query slice

The repository now supports global list filtering and stable pagination for
severity, human triage status, report workflow state, verification status,
vulnerability class, task ID, and literal substring search across name, class,
summary, evidence and report. Search input escapes SQL LIKE wildcard characters,
all values remain parameterized, and the sort expression is selected from a
fixed allowlist. Pagination returns an exact count and avoids issuing the page
query when the requested page is beyond the result set.

The special `__unassigned__` task filter includes findings without a task and
findings whose task was deleted. Asset subtree and company filters remain out of
this API until the asset-tree/company-scope resolvers are ported; silently ignoring
those filters would be incorrect. Tests cover escaped wildcard input, query
composition, severity ordering, page boundaries and PostgreSQL-backed filtering.


## List/query slice

The repository supports parameterized filters for severity, human triage state,
report workflow state, verification state, vulnerability class, task ID and literal
substring search across name, class, summary, evidence and report. LIKE wildcard
characters and backslashes are escaped; the sort expression is selected from a
fixed allowlist. Paged reads return an exact count, stable tie-breaking by ID and
avoid querying pages beyond the result set. The special `__unassigned__` filter
includes rows with no task and rows whose task was deleted.

Asset subtree and company filters are intentionally not accepted by this API yet:
those require the separate asset-tree and company-scope resolvers. They must not
be silently ignored or approximated. PostgreSQL integration coverage checks
literal wildcard search, combined filters, severity ordering and page boundaries.
