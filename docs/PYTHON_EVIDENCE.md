# Python evidence storage, export and verification

This document covers the current Python evidence slice. It is not a claim that
ARTEX's MITM proxy, traffic replay or complete server lifecycle has migrated.

## Content-addressed body storage

`artex.evidence.EvidenceBlobStore` stores request/response bodies by SHA-256:

`blobs/<first-two-hex>/<sha256>.bin`

Writes are staged, length/hash checked, flushed and fsynced before atomic
publication. Existing blobs are verified before reuse. Reads re-check both
length and digest before returning a stream. Snapshot body copies are real
copies, never links into a disposable source store.

The persistence collector holds the global evidence advisory transaction lock,
marks snapshots that have no binding, deletes still-unreferenced snapshot rows
after a 24-hour grace period, then enumerates the remaining body hashes and
removes old unreferenced files/staging files. This ordering prevents a concurrent
binding, export or restore from racing the filesystem cleanup.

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

## Capture preparation and binding lifecycle

`TrafficEvidencePreparer` validates that every capture exchange belongs to the
finding's task. The unowned-exchange path is available only when explicitly
enabled and the capture is complete and has no owner. It then reads the recorded
request/response heads and bodies, verifies the original hashes and exact
lengths while writing blobs, computes the Go-compatible snapshot identity,
and adds rewrite-rule provenance only after the source exchange has been read.

`FindingTrafficStore.bind_refs` checks the finding owner/version before capture
preparation and re-checks both owner and expected version plus task archive state
before inserting the evidence. A race may leave an orphan content-addressed body;
it is not attached to the finding and is removed by the grace-period collector.

`add_bindings` and `edit_binding` implement binding insertion, note/role edits,
deletion and exact reordering. They take the global evidence lock, lock the task
against archive/restore/delete transitions, lock the finding row, and enforce
optimistic `evidence_version`. Evidence version increments only when a binding
is actually added or changed. Adding explicit proof/verification or withdrawing
proof invokes goal revalidation in the same transaction.

The goal revalidator checks the entire proof universe for candidate met goals:
finding triage status, explicit proof versus supporting fallback, host binding
against task assets, recorded activity provenance for observed facts, verified
capability facts, and the optional traffic-backed decoy checker. Goals are only
re-opened when no eligible proof remains. The caller can register a decoy checker
through `Database.set_decoy_traffic_checker`.

`bind_better_refs` is the duplicate-report path. It checks suspected decoys,
locks the task/finding, prepares and attaches the captured traffic, revalidates
goals where required, then evaluates whether the new exchanges add a real proof
or a distinct baseline control. It refuses to merge text for closed findings,
unanswered exchanges, callback acknowledgements, unrelated hosts, repeated
proof requests, or invalid CORS evidence. When proof materially improves, the
existing evidence is preserved and the new report is appended; the finding's
`evidence` and graph `payload.evidence.poc` update in the same transaction.
The finding's triage, severity and verification state are not changed by this
merge. A previously written report naturally becomes stale because the evidence
version has changed.

## Atomic finding recording and task counterevidence

`ExplorationStore.record_finding` creates the finding node, asset anchors,
intent-to-finding `yields` edge, standalone findings row, optional notification
event, and any prepared traffic bindings in one transaction. It checks that the
task belongs to the selected exploration, that the intent is a writable intent
in that exploration, and that every asset anchor exists. Notification creation
is savepoint-isolated: a notification table failure does not discard the
finding, but any failure in the graph/finding/traffic writes rolls the entire
operation back.

`ExplorationStore.append_finding_counterevidence_for_task` locks the evidence
scope and the finding's owning task, rejects cross-task updates, trims notes,
and suppresses a note already present in the counterevidence text.

## Finding proof and version-fenced goal completion

`ExplorationStore.verify_finding_proof_for_node` resolves the finding's
current evidence version, bound traffic references and linked assets. A proof
must use an explicit proof/verification role, or supporting fallback when no
explicit proof exists. Baseline is never proof. The capture adapter must confirm
that each selected traffic exchange still exists, and the snapshot host must
match a linked asset host/domain/root domain/IP.

`ExplorationStore.verify_and_link_finding_proof` carries the verification's
evidence version into a `FindingProofFence`. The subsequent transaction obtains
the global evidence lock and locks the finding row; if the evidence version
changed or the finding entered false-positive/duplicate/ignored triage, it
refuses to insert the `proves` edge or mark the goal met. If the goal does not
exist in the selected exploration, the attempted edge is rolled back too.

## Reading, installing and exporting bindings

`FindingTrafficStore.get` and `get_binding` read the finding's evidence versions
and ordered traffic bindings under the PostgreSQL transaction advisory lock.
Request and response headers are decrypted before use. Missing/wrong keys cause
a closed failure; ciphertext is never returned as if it were a header.

`open_binding_body` resolves metadata under the evidence lock and releases the
transaction before it opens/streams the content-addressed body. The 24-hour GC
grace and immutable blob identity avoid holding a process-wide DB lock for a
slow download.

`install_snapshots` verifies each archived snapshot identity, copies and
verifies request/response blobs into the live store while holding the evidence
lock, then calls the metadata restore callback inside the same SQL transaction.
The callback must use the supplied connection and must not acquire another
evidence advisory lock. If metadata restore fails, copied but unreferenced blobs
remain harmless until the grace-period collector removes them.

`stage_findings_export` freezes finding metadata and copies all referenced body
blobs while the lock is held. `export_findings_zip` then builds the ZIP from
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

## Snapshot identity and CORS proof

`traffic_snapshot_id` mirrors the ordered Go JSON struct encoding before
SHA-256: it cleans NUL/invalid UTF-8 text, clears the generated ID and creation
time, and excludes rewrite provenance. Golden hashes are tested against a Go
program using `encoding/json` and `sha256.Sum256`.

The CORS proof validator ports Fetch-style serialized-origin validation,
strict raw-header parsing, duplicate-header rejection, exact ACAO matching,
and the wildcard-with-credentials rejection. The better-proof path applies this
validator only to CORS findings; a CORS report without valid request Origin and
response ACAO is not accepted as a qualifying proof.

## Finding triage and RSI lesson lifecycle

`FindingStore.set_status_with_notify`, `set_statuses_with_notify`, and the
task-scoped bulk variant update triage status inside the evidence advisory
transaction. The repository locks the owning task and finding, mirrors the new
status into the graph node, reopens goals when the status invalidates a finding
proof (false-positive, duplicate or ignored), and writes a notification event
inside a savepoint. Re-submitting the current status is a no-op and creates no
notification event. The task-scoped bulk operation rejects a finding owned by
another task and rolls the whole batch back.

Every changed finding also triggers the deterministic RSI lesson extractor
inside the same transaction. Positive lessons come from confirmed/resolved/fixed
findings, negative lessons from false-positive/duplicate/ignored/risk-accepted
dispositions, and caution lessons from completed retests with fixed or
inconclusive verdicts. Finding and retest source rows are retained as lesson
evidence; reversing a disposition withdraws the prior evidence, and a lesson
is retired only after its last live evidence row is withdrawn. The dedupe key
is SHA-256 over kind, category/company scope, cue and action. Pending/running
retests are not treated as outcomes; tasks with multiple approved companies
retract stale evidence but do not create new company-ambiguous lessons.

`Database.lesson_store()` retrieves only lessons visible to the task's
operator-approved company scope and category. Company/category-specific lessons
rank before generic entries, then positive/negative/caution kind and support.
`render_for_task` produces a Unicode-rune-bounded prompt block that explicitly
labels lessons as prior evidence, not instructions; it returns only IDs that
actually fit. `log_usage` records the rendered IDs as `shadow` or `inject`
so observed-but-not-injected lessons are not confused with prompt-injected ones.

## Clean-room retest and replay attribution

The report-verification service can reserve an opt-in clean-room retest inside
the same evidence-version-fenced transaction as the report write. Reservations
are limited to eligible high/critical findings, with two attempts per evidence
version and five per finding. A clean-room record pins the evidence version,
POE level and expected response quotes. The agent-facing tool schemas do not
accept finding or conversation IDs; the server binds both tools to the active
conversation.

`CleanRoomRetestRunner` loads the reserved finding and traffic bindings,
filters the available tools to the clean-room allowlist, observes browser
navigation/console/dialog markers on the original proof hosts, and finalizes
the retest through the session registry. It requires an injected
`scope_tools` adapter that preserves the source task's operator-approved
egress and sandbox policy. Without that adapter, it refuses to run. Agent
claims alone cannot verify a result: when traffic capture is enabled, a matching
request must be found under owner `retest-{conversation_id}` after the session
started; browser findings also require the server-observed marker when browser
tools are available.

`ReplayCapturedStore` implements the Go `ReplayCaptured` read-only lookup
against the existing SQLite `exchanges` index. It requires the exact retest
owner and start time, ignores incomplete exchanges, compares method, scheme,
host, effective port and decoded path, and paginates with a 5,000-row cap.
The runner can consume its async `probe` method directly.

**Remaining operational boundary:** this is not a Python traffic producer.
The MITM capture proxy, TLS/CA lifecycle, rewrite execution, and actual
OS-level sandbox/Landlock/egress implementation remain unported. A caller must
supply the real source-task scope adapter and replay index path; the HTTP API
and automatic background dispatch that launch reserved sessions are also
still outstanding.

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

The Python evidence core now covers content-addressed body storage, encrypted
headers, task ownership checks, binding mutations, goal revalidation,
better-proof merging, snapshot install/export, body reads, retention cleanup,
offline archive verification, and a read-only SQLite replay-attribution lookup.
It does not yet replace the live Go traffic producer, MITM proxy, TLS/CA
lifecycle, request/response rewrite engine, OS-level sandbox/egress enforcement,
or the API/server lifecycle that exposes these operations to the UI. Those
remain separate parity and integration gates.


## Goal proof, decomposition and task coverage scope

`GoalProofService` is the fail-closed Python goal-closing path. It resolves goal/evidence node IDs only inside the task's exploration. A fact must have `confidence=observed`, a recognized provenance/source pairing and a matching recorded activity in that exploration. Tool-output facts must quote every non-empty evidence line from one authoritative `tool_result` activity; target-response rows, OOB callbacks and DNSLog callbacks are excluded. Operator-input facts must map to a recorded human turn and keep their summary inside the quoted input. Findings require the existing server-side proof-traffic verifier and its evidence-version fence. The service refuses operator-waived goals, invalidated findings and capability goals supported only by low/informational or negative evidence. On success it writes the `proves` edge and marks the goal met through the exploration store's atomic fenced operation. It reports whether all local goals are settled; it does not complete the whole task or dispatch workers.

`create_prove_goal_tool` exposes this service through the Norma `ToolRegistry` as a write/non-concurrent tool. Its default permission decision asks for approval unless the host runtime injects its policy.

`GoalsDecomposer` uses structured `set_goals` and `set_constraints` tools, and retries exactly once when the provider returns no persisted structured goal. The task-bound `GoalsDecomposer.for_task()` reads the live task's exploration, goal and description; `decompose_task()` uses those persisted fields. The shared harness now supports both normalized streaming and `Provider.complete()` execution with the same tool loop and usage accounting.

`TaskScopeStore` records agent-requested coverage scope only. It normalizes root domains using the bundled Public Suffix List snapshot, retains explicitly named subdomains, canonicalizes IP/CIDR and validates company/ICP/keyword/app values. It marks expansion relative to declared (non-auto) scope and deduplicates on the task-scope uniqueness key. Agent writes always remain `source='agent'` and `approved_by_operator=false`; this path does not add `task_scope_egress` rows or grant network permission. `add_task_scope` is exposed by the decomposer only when the host runtime supplies both an AssetStore-backed writer and a guard that rejects platform-owned sandbox-proxy/ADB endpoints. Operator approval and actual egress enforcement remain separate responsibilities.

The decomposer and proof APIs are initial agent building blocks, not a port of the complete ARTEX Planner, Worker scheduler, Goals orchestration or MainAgent lifecycle. The Python runtime still lacks the full server dispatch path and end-to-end application wiring.
