# Python finding export slice

This slice ports the standalone findings CSV and safe per-finding Markdown
filename helpers.

- Findings sort by Critical > High > Medium > Low > other, then newest timestamp.
- The CSV includes the ARTEX findings columns and a UTF-8 BOM.
- Text cells beginning with `=`, `+`, `-`, `@`, tab or carriage return are
  prefixed with an apostrophe to prevent spreadsheet formula execution.
- Per-finding filenames are NFC-normalized, omit combining/format controls,
  replace path separators and unsupported characters, preserve the numeric ID
  suffix, and remain within the source byte budget.
- Traffic binding identifiers are serialized in input order.

The CWE column takes an injected canonical resolver. The Go knowledge pack
contains the authoritative MITRE list, which has not yet been ported; absent a
resolver the column stays blank rather than guessing a CWE from arbitrary text.
The Markdown/ZIP export path, traffic attachment writing and report-body
reindentation remain unported.


The report exporter accepts an optional resolver override for tests or alternate
deployments; the default path calls `artex.knowledge.canonical_cwe`.
