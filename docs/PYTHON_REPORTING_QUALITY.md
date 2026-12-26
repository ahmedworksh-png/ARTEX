# Python report-quality slice

This package ports a bounded, evidence-aware subset of ARTEX's report quality
helpers:

- Distinguishes a missing standalone finding row from an unavailable lookup.
- Carries POE, verification state/note, confidence rationale, counterevidence,
  bound traffic count, record identity and evidence/report versions.
- Renders quality bullets and attestations without presenting missing data as a
  successful verification.
- Detects stale report bodies and emits the same warning used by both report
  surfaces.
- Removes only redundant legacy report titles, and bounds titles used in
  Markdown headings.
- Caps inline detailed reports by UTF-8 bytes, sanitizes invalid surrogate text,
  and closes an open fenced code block before the truncation notice.
- Chooses an evidence fence longer than all backtick runs in the evidence body.

This is not yet the full Go report package. It intentionally does not claim to
port the task Markdown renderer, Markdown AST heading reindentation, unsupported
absolute-claim checks, coverage residual renderer, findings Markdown/CSV exports,
safe ZIP naming, traffic evidence attachments, or archived aggregates. Those
features need their own parity tests, especially where Markdown input is
untrusted.


## Finding exports

`reporting.exports` ports the CSV surface and safe per-finding filename builder.
Spreadsheet formula prefixes are neutralized, filenames are normalized and
bounded in UTF-8 bytes, and the finding ID suffix is preserved. CWE resolution is
injected; without the migrated knowledge pack the CWE column remains empty.
