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
- Detects unsupported absolute claims in CommonMark prose (100% secure/safe,
  unhackable, fully compliant, zero-day) while excluding quoted text, code, HTML,
  blockquotes and autolinks; it recognizes negation, advice/goal wording and
  public advisory references before rejecting.
- Chooses an evidence fence longer than all backtick runs in the evidence body.

This is not yet the full Go report package. The task-level Markdown
renderer, coverage gaps and untested-surface residuals, single/combined finding
Markdown exports, traffic attachment references, and ZIP evidence writer now
have Python implementations with tests. Remaining work includes exact
cross-language output parity, archived aggregates, upstream API wiring, and
the capture-time/binding mutation lifecycle that supplies traffic evidence.


## Finding exports

`reporting.exports` ports the CSV surface and safe per-finding filename builder.
Spreadsheet formula prefixes are neutralized, filenames are normalized and
bounded in UTF-8 bytes, and the finding ID suffix is preserved. CWE resolution is
injected; without the migrated knowledge pack the CWE column remains empty.


## Unsupported absolute-claim checks

The Python report layer now parses CommonMark prose before checking a small set of
absolute assertions: 100% secure/safe, unhackable, fully compliant, and zero-day.
It excludes block quotes, fenced/indented code, raw HTML, inline code and
autolinks; recognizes negation and advice/conditional language; strips quotations
and URLs; and requires a CVE/GHSA/ZDI/CERT/CC VU identifier for a zero-day claim.
This check does not verify the underlying security assertion; it only blocks these
unsupported absolute claims. The parser is an explicit runtime dependency.


## Markdown heading reindentation

`reindent_markdown_headings(body, min_depth)` parses CommonMark blocks before
rewriting source offsets. It shifts ATX headings and converts Setext headings
into ATX form, while preserving nested quote/list prefixes, trailing ATX text,
line-ending style, relative heading depth and the H6 cap. Code blocks, indented
code, HTML blocks and literal hash text are left unchanged.


## Task reports and coverage residuals

`reporting.task.task_report_markdown` renders task goal, timestamp, asset counts,
triage-aware finding summary, severity counts, verification status, detailed
finding quality and stale-report warnings. It then appends coverage ledger gaps
and the residual frontier for cells that were blocked or left untested. Gaps
and cells are bounded in the report; truncation is explicit rather than being
presented as complete coverage.

## Finding Markdown and evidence ZIP

`reporting.finding_markdown` renders one finding or a stable severity-ordered
collection. Bound traffic metadata is linked without copying Authorization or
Cookie header values into Markdown prose. `reporting.archive` builds per-finding
Markdown and raw/rendered request/response evidence files. ZIP members are CRC
checked before the archive is returned; file output uses exclusive creation and
owner-only permissions.

The evidence reader and writer behavior is documented in
[Python evidence storage and verification](PYTHON_EVIDENCE.md).
