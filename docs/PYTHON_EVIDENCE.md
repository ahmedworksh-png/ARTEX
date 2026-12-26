# Python evidence storage, export and verification

This document covers the current Python evidence slice. It is not a claim that
ARTEX's MITM proxy, traffic replay or complete evidence lifecycle has migrated.

## Content-addressed body storage

`artex.evidence.EvidenceBlobStore` stores request/response bodies by SHA-256:

`blobs/<first-two-hex>/<sha256>.bin`

Writes are staged, length/hash checked, flushed and fsynced before atomic
publication. Existing blobs are verified before reuse. Reads re-check both
length and digest before returning a stream. `copy_snapshots` creates verified
portable copies for exports.

Garbage collection is deliberately not autonomous. Its caller must supply a
transactionally consistent set of referenced hashes under the same evidence
lock as writers. The grace cutoff protects recent/in-flight writes.

## Secret headers

`artex.config.secrets` implements the Go-compatible `enc:v1:` AES-256-GCM
envelope. Associated data binds each value to `table.column` (or a specific
settings key). Legacy clear values are passed through during migration; a
prefixed ciphertext that cannot authenticate fails closed.

`Database.init_secrets(key_dir)` obtains the schema advisory lock, checks every
existing ciphertext, then backfills plaintext columns using conditional updates
that compare the old value. If ciphertext exists and its key is missing, it
refuses to generate a replacement key. `ARTEX_SECRET_KEY` takes precedence over
`secret.key`; the local directory/file are restricted to owner-only access.

The current database list covers LLM profile secrets, MCP environment JSON,
task credentials, notification/chat bridge configs, non-system tool exec JSON,
traffic request/response headers, rewrite/tamper config, proxy pool addresses,
and selected secret settings. This is an explicit list and must be extended
when upstream adds a secret-bearing column.

## Binding reads and ZIP export

`FindingTrafficStore.get(id)` reads a finding's evidence versions and ordered
traffic bindings while holding the same PostgreSQL transaction advisory lock
used by the evidence lifecycle. Request and response headers are decrypted
before use. Missing/wrong keys cause a closed failure; ciphertext is never
returned as if it were a header.

`stage_findings_export` freezes finding metadata and copies all referenced body
blobs while that lock is held. `export_findings_zip` then builds the ZIP from
the staged immutable copy. Markdown contains metadata and relative links, not
Authorization/Cookie header values; the dedicated `.http` and `.bin` files
carry the traffic evidence.

The ZIP layout for each binding is:

- `<finding filename>.md`
- `evidence/<finding_id>/<binding_id>/manifest.json`
- `request.http` and `response.http`
- `request.bin` and `response.bin`

The writer validates the resulting archive by reading entries and checking
CRC. File-based output is exclusive-create and owner-only (0600).

## Snapshot identity

`traffic_snapshot_id` mirrors the ordered Go JSON struct encoding before
SHA-256: it cleans NUL/invalid UTF-8 text, clears the generated ID and creation
time, and excludes rewrite provenance. Golden hashes are tested against a
small Go program using `encoding/json` and `sha256.Sum256`.

## Offline verifier

Install the package and invoke:

```sh
python -m pip install -e .
artex-verify-evidence findings.zip
artex-verify-evidence findings.zip --expected-sha256 <trusted-sha256>
```

The verifier checks classic ZIP structure, path safety, duplicate members and
manifest keys, bounded entry/manifest/expanded sizes, binding completeness,
snapshot identity, request/response body hashes and lengths, rendered HTTP
headers/body, and ZIP CRCs. It refuses ZIP64 and multi-disk archives. Optional
SHA-256 pins are normalized before comparison.

**Interpretation matters:** `outcome=pass` with `pin=absent` means the archive
is internally consistent, not that it is authentic or was not replaced. For an
authenticity claim, provide a SHA-256 obtained independently through a trusted
channel. `no-bound-traffic` means the ZIP contains no verifiable traffic
bindings; it is not evidence that the target was clean.

Exit codes:

| Code | Meaning |
|---:|---|
| 0 | Evidence bindings are internally consistent |
| 1 | Archive or evidence consistency failed |
| 2 | Input/archive was refused (invalid, unreadable or outside limits) |
| 3 | No bound traffic was found |

The JSON result is safe for automation and does not include header/body content.

## Remaining evidence work

This slice does not yet port capture-time snapshot insertion, request/response
rewrite processing, binding add/update/remove and evidence-version mutations,
reference-aware deletion/GC transactions, the MITM proxy, traffic replay, or
the full upstream export/verification command lifecycle. Do not run garbage
collection unless the caller coordinates DB reference enumeration and the
evidence lock correctly.
