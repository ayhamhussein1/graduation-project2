# Scope, limits and unverified behavior

This is a local, single-user laboratory toolkit. These boundaries reflect the
implementation and evidence through stage 11, not general penetration-testing
coverage. Stage-12 handoff acceptance is in [PROGRESS.md](../PROGRESS.md).
See [LAB.md](LAB.md) for isolation and
[STAGE11_VERIFICATION.md](STAGE11_VERIFICATION.md) for actual evaluation.

## Six fixed laboratory scenarios

Fresh setup enables no tools and approves no targets. Explicit CLI activation
can approve the following built-in scenarios. Every scan creates an ephemeral
Linux user/network namespace; `127.0.0.1` is inside it, not the guest/Windows host
or another VM. Scenarios reuse ports in separate namespaces, not six permanent
services.

| Scenario / profile | Exact namespace target | Exercise |
| --- | --- | --- |
| Nmap / `nmap-connect` | `127.0.0.1`, TCP `18080,18081` | Dedicated HTTP listener and reserved closed port; unprivileged connect/service observations |
| Nikto / `nikto-web` | `http://127.0.0.1:18080/` | Headers and HTTP OPTIONS plugins, plus XML reporting; not the default full plugin set |
| SQL vulnerable / `sqlmap-get` | `http://127.0.0.1:18080/sql/vulnerable` | Fixed GET `?id=1`, Boolean detection over two synthetic public SQLite rows |
| SQL fixed / `sqlmap-get` | `http://127.0.0.1:18080/sql/fixed` | Same parameter using parameter binding |
| SSH accepted / `hydra-ssh` | `127.0.0.1`, TCP `18022` | One synthetic username, three fresh candidates; second accepted by fixture |
| SSH exhausted / `hydra-ssh` | `127.0.0.1`, TCP `18023` | Same list shape; accepted fixture value absent from the three candidates |

Allowlist approval is necessary but insufficient: adapters require these exact
targets. A private address, saved target or manual allowlist edit cannot authorize
arbitrary execution. Public/LAN services, host-network services, hostnames/ranges,
custom ports, arbitrary flags and uploaded files are unsupported.

SQLMap uses `--answers=exploit=N`, Boolean technique, level/risk 1, one thread and
the known SQLite DBMS. No data extraction, database enumeration, authenticated
session input, upload, shell, crawl, redirect following or custom cookie/body
feature is provided. SQLite is read-only; the fixture audits exact GET/path/`id`
requests and response evidence. Hydra tests only password authentication; the
in-memory Paramiko server denies session, command, shell, SFTP and forwarding
channels. No OS account or actual host SSH credentials are tested.

## Verified environment and versions

Actual execution used the existing authorized Kali installation, Python 3.11.9
and Redis 7.0.15. Trusted system tools and ordinary-user namespace creation are
prerequisites. Missing prerequisites fail closed; no automatic OS installation or
isolation relaxation occurs. Windows unit tests do not prove live Linux scanner
containment.

| Component | Verified version | Boundary |
| --- | --- | --- |
| Nmap | `7.94SVN` | Observed/stored/XML version consistency is checked; other versions have no live compatibility evidence. |
| Nikto | `2.5.0` | Exact version required. Stale XML header metadata is replaced as completion evidence by independently verified console summary and matching XML hash. |
| SQLMap | `1.8.7#stable` | Exact version; trusted system Python/script. |
| Hydra | `9.5` | Exact version; actual JSON generator identifies `v9.5`. |
| System Paramiko | `3.4.0` | Exact trusted system package through `/usr/bin/python3`, separate from the app venv. |

Updating scanners/packages is not automatically compatible. Alternate installed
scanner versions and a fresh Kali OS installation remain **NOT_RUN**. Stage 11
created a second clean Python virtual environment on the same OS using
`requirements.lock`; it did not replace production or prove installation on a
new/unprepared OS. Paths/prerequisites are in [INSTALL_KALI.md](INSTALL_KALI.md).

## Enforced bounds

These are source limits, not performance estimates or browser-editable options.
An inner deadline can end execution sooner; confirmed cleanup may add bounded
waiting after a deadline.

| Boundary | Limit |
| --- | --- |
| Active work | One queued/running scan per database, unique active slot; Celery concurrency 1 |
| Nmap | Profile 120 seconds; engine host timeout 30 seconds |
| Nikto | Profile 180 seconds; helper 120 seconds; engine maximum 60 seconds, request timeout 3 seconds |
| SQLMap | Profile 180 seconds; helper 120 seconds; engine 90 seconds, request timeout 3 seconds, zero retries |
| Hydra | Profile 60 seconds; inner helper 55 seconds |
| Runner capture / collected structured artifact | At most 1,048,576 bytes each |
| Profile ports | Nmap policy maximum 8, actual fixed target exactly 2; other profiles 1 |
| SQL fixture audit | At most 150 requests, one thread |
| SSH candidates / audit | Exactly 3 generated candidates, one connection at a time; profile attempt bound and fixture authentication hard cap 6 |
| HTTP request/form body | 16,384 bytes |
| History / report-selection page | 25 scans per page |
| Results page | 50 scans; groups/filter counts describe that displayed scan page |
| Pure aggregation API | At most 100 explicitly supplied scans; each structured record at most 1,048,576 bytes |
| History/results text query | At most 160 characters; control characters rejected |
| Report selection | 1–20 terminal scans from one assessment; failed/cancelled/partial records retain limitations |
| Report snapshot / artifact | At most 4 MiB snapshot and 8 MiB HTML/PDF file |
| PDF length | At most 200 pages; excess fails explicitly, without silent evidence truncation |

The 1 MiB bound applies to individual captures/artifacts, not total directory or
database size. History, reports and private tool artifacts consume disk over time.
There is no automatic retention/deletion policy or whole-history export. Results
are not an unbounded whole-assessment aggregate.

Sources: [contracts](../toolkit/contracts.py),
[lab helper](../toolkit/lab_runner.py), [SQL fixture](../toolkit/sqlmap_lab.py),
[SSH fixture](../toolkit/hydra_lab.py), [views](../toolkit/views.py),
[aggregation](../toolkit/results.py), [reports](../toolkit/reports.py) and
[PDF renderer](../toolkit/pdf_report.py).

## Interpretation, storage and recovery

`completed` is execution state, not a security verdict. Nmap open ports are
observations; service labels depend on actual probes. Nikto's selected checks may
identify potential configuration issues requiring review. SQLMap detection applies
to its selected parameter; non-detection does not prove absence of all SQL
injection. Hydra success confirms a fixture candidate authenticated; exhaustion
concerns only three candidates, not general password strength. Connection failure
establishes neither.

`detected`, `not_detected`, `inconclusive` and `not_tested` are separate conclusions.
Failed, cancelled, timed-out, interrupted, invalid or partial evidence cannot
establish a clean target. Missing evidence stays unavailable. Severity/confidence
state their basis; CVEs/CVSS are not fabricated. Known fixtures and direct-command
agreement are integration evidence, not measured false-positive/false-negative
rates or broad scanner accuracy claims.

Hydra candidates, host key and raw results remain in memory/memfd. Its deleted
private working directory prevents relative restore-file creation; only a verified
redacted envelope is retained. Candidates regenerate each scan. Other tools can
retain bounded private structured evidence in their scan directory. Generic and
adapter-specific redaction cover supported formats/known secrets, not future
arbitrary output formats. Files/database/configuration rely on private permissions
and guarded routes, not encrypted storage or a signed audit ledger.

Cancellation records intent before it can report termination. PID plus creation
time prevents treating a reused PID as owned. Inaccessible identity, an unknown
launch gap or unconfirmed tree cleanup retains the active slot and blocks another
scan. Conservative recovery can require manual investigation; there is no promise
every crash automatically clears itself. Do not remove metadata or alter SQL
state to manufacture completion. [ARCHITECTURE.md](ARCHITECTURE.md) and
[RUNTIME.md](RUNTIME.md) explain the ownership boundaries.

There is one local account and one current authenticated login. New login/logout
rotates a persistent session version, revoking older cookies; tabs with the same
current cookie work together. Multi-user roles, remote tenancy and public
deployment are unsupported. Runtime binds IPv4 loopback HTTP with
HttpOnly/SameSite=Strict cookies, rather than a deployed HTTPS/Secure-cookie setup.
IPv6 browser operation is unsupported; an observed trusted-host/form failure was
recorded instead of weakening guards. The approved existing SSH tunnel is an
operator access arrangement, not a public-listener feature. No automatic boot
services are installed.

## Report text and unexecuted branches

HTML/snapshots retain original Unicode. PDF embeds Vera fonts with English
typography; unsupported glyphs, bidirectional/control characters and certain
punctuation become visible `[U+XXXX]` markers. Arabic is not shaped/rendered as
Arabic in PDF. These markers preserve codepoint identity, not full Unicode
visual fidelity. Long text wraps and layout limits fail visibly. Saved SHA-256
checks detect artifact changes, not whether security claims are correct.

Two optional actual-browser branches remain **NOT_RUN**: Edge emitted only one
POST on double-click, and back/forward loaded a fresh document instead of a
BFCache-restored page (`pageshow.persisted=false`). Actual two-tab duplicate
admission rejection, offline/reconnect, navigation and cross-tab logout passed.
Server duplicate-request tests and eight synthetic DOM lifecycle cases provide
separate evidence; neither is labelled as those missing browser passes. The
unavailable Linux Node wrapper was skipped; its eight DOM cases ran on Windows.
See [STAGE10_VERIFICATION.md](STAGE10_VERIFICATION.md).

Stage-11 timings separately measure app factory, in-memory HTML/PDF rendering and
tool-reported elapsed values. They do not measure HTTP/worker startup readiness
or full scan-to-download latency. Each boundary excludes operations as recorded.
Whole-second zero tool readings do not mean instantaneous execution. No speedup,
benchmark average or performance ranking is claimed. See
[STAGE11_VERIFICATION.md](STAGE11_VERIFICATION.md).
