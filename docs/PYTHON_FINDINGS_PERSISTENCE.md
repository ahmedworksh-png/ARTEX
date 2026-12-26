# Python findings persistence slice

The Python branch now has an async PostgreSQL `FindingStore` for the first
standalone finding repository vertical slice.

Implemented operations:

- Create a finding with Go-compatible zero-ID-to-NULL behavior, title derivation,
  severity normalization and JSONB asset anchors.
- Fetch a full finding detail record, including task description, report body,
  evidence versions and bound-traffic count.
- Validate and persist proof verification state and POE without changing triage
  or report workflow state.
- Write a report against the current evidence version and detect it becoming stale.
- Atomically patch report stage and descriptive fields while mirroring those fields
  into the linked exploration-node JSON payload.
- Atomically batch report-stage transitions, returning per-ID found/changed results.
- Read lean per-task finding metadata and report-quality metadata in task-scoped maps.
- Filter, search and paginate live findings by severity, human triage state, report
  workflow state, verification state, vulnerability class, task, and literal search
  text. Query parameters are bound and wildcard characters are escaped.
- Group live findings by task with task state, per-severity counts, independent group
  and finding totals, and pagination. Unassigned and deleted-task findings share
  one group.

Triage status mutation is intentionally not exposed here. In upstream ARTEX, changing
it also reopens proved goals and synchronizes notification events and RSI lessons.
Finding deletion is also withheld until the evidence lock and traffic/archive
binding lifecycle are ported. Asset subtree/company filters, archived-task aggregates,
exports, better-proof merging, retests, notifications and evidence-lock operations
remain outstanding.

The group API explicitly covers live findings only; it does not yet merge archived
task snapshots. CI includes PostgreSQL integration tests for round trips, evidence
version staleness, payload mirroring, batch transitions, literal wildcard search,
combined filters, pagination and task-group aggregation.


## Dashboard statistics

`FindingStore.stats()` provides repeatable-read counts for live finding rows:
total, pending, submitted, accepted, severity buckets, distinct vulnerability
classes, and task filter options with counts. It accepts the same portable filters
as the list and grouping APIs.

The upstream API also merges archived task aggregates and applies company-aware
asset attribution. Those are not represented here until the archive and
asset/company repositories are ported; this method is explicitly live-row-only.
