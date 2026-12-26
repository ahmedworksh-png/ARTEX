# Python finding-domain slice

This slice ports pure finding-domain rules from upstream `db/findings.go` and
`db/finding_verification.go` into `python/artex/domain/findings.py`.

## Contracts included

- The nine human triage states are independent of the five report workflow states.
- Severity normalization trims and lowercases values, maps `moderate` to
  `medium`, and preserves unknown legacy labels rather than silently relabeling them.
- Severity ranking is critical > high > medium > low > unknown.
- Finding titles prefer an explicit name, then the first non-empty summary line,
  then the vulnerability class. Derived titles are whitespace-normalized and
  bounded to 120 Unicode code points.
- Verification states are validated independently. POE is bounded to 0..4.
- A report is stale only when a non-empty report's evidence version differs from
  the current evidence version.

## Deliberate boundary

This is a pure domain slice, not the Go database package port. It does not yet
implement finding CRUD, SQL filters, asset/company scoping, notification events,
goal reopening, evidence locks, report storage, traffic bindings, or transactional
mirroring to exploration-node payloads. Those operations must be ported with
PostgreSQL integration and concurrency tests before claiming repository parity.

## Verification

The added tests cover state separation, severity aliases/ranking, title precedence
and truncation (including Arabic Unicode), POE bounds, verification validation,
and report staleness. The branch CI result is the authoritative test outcome.
