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

This is not yet the full Go report package. It intentionally does not claim to
port the task Markdown renderer, coverage
residual renderer, findings Markdown bulk export,
safe ZIP naming, traffic evidence attachments, or archived aggregates. Those
features need their own parity tests, especially where Markdown input is
untrusted.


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
