# Decisions

- 2026-09-28: The Arabic execution specification governs implementation; the
  original academic Word/PowerPoint files are references and stay unmodified.
  Flask is selected; FR5 means unified reports; no AI requirement or guaranteed
  runtime/detection accuracy is inferred from the references.
- Windows development is allowed for portable components. Kali/Linux remains
  the execution target; do not replace Celery/Redis to hide missing integration.
  Celery's official documentation states Windows is unsupported:
  https://docs.celeryq.dev/en/stable/getting-started/introduction.html
- Scope starts empty. Recording a target is separate from operator approval.
  Approval requires an exact service tuple in local lab configuration. Initial
  implementation accepts literal IPs, rejecting hostnames until safe DNS pinning
  exists; this reduces the DNS-rebinding surface without trusting private IPs.
- SQLAlchemy SQLite is the durable source of truth. Redis is transient transport.
  Reports link many scans in one assessment and eventually store immutable snapshots.
- Local HTTP on loopback uses HttpOnly/SameSite cookies, CSRF and explicit
  Host/Origin checks. HTTPS cookie mode will be configurable. Flask guidance:
  https://flask.palletsprojects.com/en/stable/web-security/
- Stage 3 uses an atomic SQLite claim, an idempotency key and a unique active slot
  to protect repeated delivery and simultaneous submissions. Terminal state
  releases the slot only after confirmed cleanup. An uncertain process identity
  or cleanup failure keeps admission blocked with an explicit recovery reason.
- Celery carries only scan/task identifiers with JSON serialization. The worker
  rereads immutable snapshots and current approval before launching a fixed
  adapter command. Production adapters remain empty until stage 4 is eligible.
  The harmless self-test exists only in temporary development test harnesses.
- Windows child-process tests do not establish containment against deliberately
  detached processes. Linux group handling and actual Redis delivery remain
  separate acceptance requirements. Celery wiring follows the factory pattern:
  https://flask.palletsprojects.com/en/stable/patterns/celery/

- Existing Kali Python3.11.9 is supported after all157 tests and locked dependency
  installation passed on it. Minimum Python and Ruff target are3.11; no guest OS
  or Python upgrade is required. Existing virtualenv bootstraps the native venv
  because this guest lacks ensurepip.
- Windows is the only source authority. Verified new Kali release snapshots are
  activated atomically; old releases and backups are preserved. Runtime .venv and
  eventual app instance live outside releases. Test evidence alone returns to
  Windows. SSH pins the independently supplied guest-console fingerprint.
- The live stage-3 harness owns a separate loopback Redis process/port/data and
  real nonroot prefork workers. Faults affect only those identified processes;
  shared recovery uses the production Celery factory callback. It never scans.

- Durable process_state closes the ambiguous launch/identity crash interval:
  not_started precedes launch_pending (committed before runner), registered saves
  PID/create-time, cleaned proves termination before parsing. Unknown launch is
  never treated as stopped; retain the active slot for explicit investigation.
  Migration0004 backfills running rows with no identity as launch_pending.

- Stage4 uses a built-in ephemeral user/network namespace laboratory instead of
  changing VMnetworking or using hostloopback services. Each fixedunshare command
  checks distinct namespace/onlylo/no externalroutes before creating HTTP18080
  and reserving closed18081. The adapter cannot accept other IP/port tuples.
- Nmap XML is collected separately from progress, bounded/redacted and hashed.
  XMLentities/externalDTDs, unexpectedscope and incompleteexecution are rejected.
  Port/service inventory remains informational/not_tested for vulnerabilities.
  Raw servicefingerprints have variabletimestamps; comparisons retain both XMLs
  and compare all stableinventoryattributes, without claiming byte equality.
