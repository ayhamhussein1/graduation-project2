# Implemented architecture

This describes the implementation verified through stage 11 on 2026-09-29 and
supersedes the stage-1 design. Stage-12 documentation acceptance is tracked in
[PROGRESS.md](../PROGRESS.md), with gates in
[IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md). Deployment and evidence
boundaries are explicit in [LIMITATIONS.md](LIMITATIONS.md).

## Components and execution boundary

| Source | Responsibility |
| --- | --- |
| `toolkit/__init__.py`, `config.py`, `extensions.py` | Flask factory, private configuration, request/security headers, CSRF, database and migrations |
| `toolkit/auth.py` | Password verification, lockout, persistent session-version validation and logout revocation |
| `toolkit/models.py`, `migrations/` | Accounts, assessment scope, durable jobs, results, evidence and reports |
| `toolkit/contracts.py`, `scope.py` | Fixed profile limits, result contracts, normalization and exact authorization |
| `toolkit/views.py`, `templates/`, `static/` | Escaped local UI, admission forms, history/results and status polling |
| `toolkit/tasks.py`, `jobs.py` | Celery registration and worker-ready recovery; atomic admission/claim, ownership, cancellation and finalization |
| `toolkit/runner.py`, `outputs.py` | Bounded subprocess capture, redaction, owned-process cleanup and fixed structured-artifact collection |
| `toolkit/adapters/` | Trusted versioned tool commands and parsers; no browser-supplied command arguments |
| `toolkit/lab_runner.py`, `sqlmap_lab.py`, `hydra_lab.py` | Isolated ephemeral fixtures, bounded tool invocation and evidence envelopes |
| `toolkit/results.py` | Conservative evidence validation, grouping and source-preserving deduplication |
| `toolkit/reports.py`, `pdf_report.py` | Same-assessment selection, immutable snapshots, HTML/PDF and guarded downloads |
| `toolkit/diagnostics.py` | Package versions and executable availability without invoking external executables or scanning |
| `scripts/local_runtime.py` | Explicit user-owned Redis/worker/web start, status and guarded stop; no OS service installation |
| `tests/`, `scripts/stage*_live.py`, `docs/evidence/` | Synthetic tests, separate actual lab harnesses and labelled recorded evidence |

```mermaid
flowchart LR
    Browser[Local authenticated browser] --> Flask[Flask and Waitress]
    Flask --> DB[(Private SQLite)]
    Flask --> Redis[Loopback Redis queue]
    Redis --> Worker[One Celery worker]
    Worker --> DB
    Worker --> Runner[Bounded owned-process runner]
    Runner --> NS[New user and network namespace]
    NS --> Tool[Fixed engine and ephemeral lab service]
    Tool --> Evidence[Bounded redacted evidence]
    Evidence --> Worker
    DB --> Reports[Versioned report snapshot]
    Reports --> Files[Private saved HTML or PDF]
    Files --> Flask
```

SQLite is authoritative for scan state, evidence and history. Redis carries job
identifiers; the worker reconstructs a fixed command from current authorization
and saved scope. Publishing, running, parsing and reporting are distinct steps.
HTTP admission does not run a scanner; reports do not rescan targets. Enabled
adapters perform separate bounded version/help probes during app initialization.

The deployed layout keeps the shared Linux `.venv`, private `instance` and
runtime manifests outside versioned source releases. Source synchronization does
not overwrite account/database/report data. See [INSTALL_KALI.md](INSTALL_KALI.md)
and [RUNTIME.md](RUNTIME.md). Ordinary tests use synthetic fixtures and temporary
databases; actual tool acceptance uses separate, explicit lab harnesses.

## Scope and trust boundaries

The allowlist starts empty. Explicit CLI activation verifies prerequisites before
approving the six exact scenarios in [LAB.md](LAB.md). Saving a browser target
grants no authorization. Exact matching includes kind, canonical address, ports
and path; web addresses retain their scheme. Normalization rejects hostnames,
ranges, embedded credentials, fragments and unsupported request shapes. Adapters
impose a narrower fixed laboratory scope even if the operator adds a broader
allowlist entry manually.

Authorization runs when saving, admitting and executing. Before launch, current
target/profile values must match both the saved snapshots and current allowlist.
SQLMap binds one GET `id` parameter to two fixed endpoints; Hydra generates its
single-account candidate set internally. No raw command, arbitrary file,
credential upload or custom request API exists.

Each real invocation creates a Linux user/network namespace using trusted
`unshare`. The adapter records its outer kernel network-namespace identity. The
helper requires a different namespace, verifies the owning parent UID, brings up
loopback and requires only `lo` with no outside routes before any listener/scan.
All targets are namespace-local `127.0.0.1`; identical host ports are not approved.
System executable/script/configuration ownership and writability are checked.
Subprocesses use argument lists, `shell=False` and bounded runtime/output.

## Database relationships

This diagram reflects [models.py](../toolkit/models.py), using actual table names
and selected operational columns. UTC timestamps are ISO-8601 strings with an
explicit offset, not SQL datetime columns.

```mermaid
erDiagram
    accounts ||--o{ assessments : creates
    assessments ||--o{ targets : contains
    assessments ||--o{ scans : contains
    targets ||--o{ scans : receives
    scans ||--o| scan_results : produces
    scan_results ||--o{ findings : records
    assessments ||--o{ reports : contains
    reports ||--o{ report_scans : selects
    scans ||--o{ report_scans : contributes
    accounts {
        int id PK
        string username UK
        text password_hash
        int session_version
        int failed_logins
        string locked_until
    }
    assessments {
        int id PK
        int created_by_id FK
        string name
        text scope_description
        string created_at
    }
    targets {
        int id PK
        int assessment_id FK
        string kind
        string address
        json ports
        string path
    }
    scans {
        int id PK
        int assessment_id FK
        int target_id FK
        string tool_name
        string tool_version
        string profile_name
        json target_snapshot
        json profile_snapshot
        string status
        int active_slot UK
        string task_id UK
        string idempotency_key UK
        string run_token
        int worker_pid
        float worker_started_at
        int child_pid
        float child_started_at
        string process_state
        string heartbeat_at
        string cancel_requested_at
        text redacted_log
    }
    scan_results {
        int id PK
        int scan_id FK,UK
        string conclusion
        string parser_version
        json structured_output
        int process_exit_code
        boolean partial
        text conclusion_basis
    }
    findings {
        int id PK
        int result_id FK
        string title
        string location
        string category
        string severity
        text severity_basis
        string confidence
        json evidence
        string source_id
        json source_identifiers
        string verification_status
    }
    reports {
        int id PK
        int assessment_id FK
        string format
        int snapshot_version
        json snapshot
        string file_key
        string content_sha256
        string created_at
    }
    report_scans {
        int report_id PK,FK
        int scan_id PK,FK
        int assessment_id FK
    }
```

`assessments.created_by_id` is a real non-null foreign key to `accounts.id`.
Single-account operation is enforced by setup/authentication workflow, not a
database singleton constraint. No tenant/role authorization model is implemented.

SQLite foreign keys are enabled on each application connection. A composite FK
keeps a scan's target in its assessment. Both composite FKs in `report_scans`
keep its report and scan in the same assessment; the `(report_id, scan_id)` PK
prevents duplicate membership. The diagram shows database cardinality: report
creation additionally requires 1–20 terminal scans. No deletion route removes
history or report sources.

A scan has at most one `scan_results` row. Its structured output distinguishes
`findings` from `observations`; both are also stored in the relational `findings`
table. Counting that table alone as vulnerabilities would be wrong. Tool/version/
target context and source identities remain in scan/structured records. Partial
evidence cannot be `not_detected` under the DB constraint or parser contract.

## Durable execution, cancellation and recovery

Admission commits a queued row with a unique request key, task ID and active
slot before publication. A unique DB index permits one queued/running scan across
the installation. Duplicate delivery must win an atomic claim with matching task
identity to launch. A repeated request key returns the original matching request.
Publication failure records failure only while the worker has not claimed it.

Job states are `queued`, `running`, `completed`, `failed`, `cancelled`, `timed_out`
and `interrupted`. Terminal rows have no active slot. Process ownership is
separate: a missing PID after a crash cannot prove that launch never happened.

| `process_state` | Durable meaning |
| --- | --- |
| `not_started` | No launch intent committed; queued cancellation/preflight failure may end here. |
| `launch_pending` | Intent committed before process creation; a crash may leave an unrecorded child. |
| `registered` | Child PID and creation time persisted by the runner callback. |
| `cleaned` | Cleanup confirmed and persisted before parsing/finalization. |

The worker stores its PID/creation time and heartbeat, and conditions writes on
a run token. Linux runner launch creates an owned session/process group and cleans
descendants even after normal parent exit. Recovery checks process creation time
before termination. Access-denied inspection is unknown, never proof of exit.

Queued cancellation can prevent launch atomically. Running cancellation first
records intent; the UI stays running/pending cleanup until termination is
confirmed. Timeout/output-limit termination keeps partial redacted evidence. The
log cursor identifies persisted updates, not percentage progress. Retrying a
terminal job creates a new record.

Recovery runs for the matching app's worker-ready signal, relevant task redelivery
or explicit `recover-jobs`. It preserves a living identified worker and skips
recently queued work (stale threshold: two minutes). A stale job becomes
`interrupted` with partial inconclusive evidence only when launch did not occur
or owned cleanup is confirmed. Unknown launch gaps, unverifiable identities or
unconfirmed cleanup retain the running state/active slot and recorded reason.
There is no guarantee of automatic recovery from every crash; manual diagnosis
may be required. Clearing ownership/slot records is not supported recovery.
[RUNTIME.md](RUNTIME.md) describes the separate manager's guarded shutdown.

## Implemented HTTP routes

Data routes require login; mutations require POST and CSRF. Login also requires
CSRF. IDs and form/filter fields are validated.

| Method and path | Purpose |
| --- | --- |
| `GET, POST /login`; `POST /logout` | Authentication and persistent session revocation |
| `GET /` | Dashboard/recent assessments and truthful empty state |
| `GET, POST /assessments` | List/create assessment |
| `GET /assessments/<id>` | Targets and inline fixed-profile New Scan form |
| `POST /assessments/<id>/targets` | Store an already-approved exact target |
| `POST /assessments/<id>/scans` | Admit asynchronous execution |
| `GET /history` | Filtered paginated history |
| `GET /assessments/<id>/results` | Evidence groups for the displayed scan page |
| `GET /scans/<id>` | Execution details/result evidence |
| `GET /scans/<id>/events?after=<cursor>` | Protected bounded status/log polling |
| `POST /scans/<id>/cancel` | Persist cancellation request |
| `GET /environment` | Read-only dependency/tool availability |
| `GET, POST /assessments/<id>/reports` | Select scans and generate HTML/PDF |
| `GET /reports/<id>` | Stored snapshot preview/metadata |
| `GET /reports/<id>/download` | Protected saved-artifact download |

There is no separate `/scans/new` screen or `/scans` history route. Setup,
migrations, lab activation and recovery use explicit operator CLI operations.

The factory rejects root web execution, non-loopback clients, untrusted Hosts,
mismatched supplied Origins (including `null`) and cross-site mutations. Cookies
are HttpOnly/SameSite=Strict; the supported runtime is IPv4 loopback HTTP.
Login/logout rotates a DB session version, revoking old signed cookies. Jinja
escapes tool/user text, assets are local, and CSP, `nosniff`, `no-store` and
`Referrer-Policy: same-origin` protect responses. IPv6 browser operation is not
supported in the current runtime.

## Evidence and immutable reports

Execution status is independent of `detected`, `not_detected`, `inconclusive` and
`not_tested`. Successful process exit is insufficient: structured output, version,
completion checks and provenance must agree. Missing/malformed/partial evidence
cannot establish a clean target. Nmap services are observations; Hydra exhaustion
concerns only its candidates. Unknown severity/CVE/CVSS remain unknown. See
[RESULT_MODEL.md](RESULT_MODEL.md) for classification and source contracts.

Aggregation preserves distinct ports/locations and source scan IDs, versions,
timestamps and evidence. Identical repeated sources do not multiply; different
actual scans retain separate sources. Unavailable evidence is explicit. UI
aggregation covers its 50-scan page, not an unbounded whole-assessment summary.

Report creation freezes a version-2 snapshot of assessment scope, selected scan
metadata, states, conclusions, findings/observations, provenance, logs, partial/
unavailable reasons and grouped review. `report_scans` preserves membership;
legacy version-1 HTML snapshots remain readable. File generation and membership
have rollback/file cleanup on reported failure. Saved files use opaque keys and
SHA-256. Downloads check private directory, regular-file/ownership properties,
format and hash; request fields never become arbitrary filesystem paths.

Reports serve stored bytes rather than regenerating against new records. Preview
renders the saved snapshot, including for PDF reports. Immutability is an
application/storage-integrity property, not a signed or tamper-proof audit ledger.
HTML retains Unicode; PDF uses bundled fonts and explicit codepoint markers for
unsupported/bidirectional text, with no silent evidence truncation. See
[REPORTS.md](REPORTS.md) and [LIMITATIONS.md](LIMITATIONS.md).

Evidence distinguishes synthetic tests, archived-source replay, fresh namespace
scans and actual browser behavior. Four-tool/direct comparisons, fault/cleanup
cases and clean Python-environment checks are linked from
[STAGE11_VERIFICATION.md](STAGE11_VERIFICATION.md). They do not establish arbitrary
target, version or operating-system compatibility.
