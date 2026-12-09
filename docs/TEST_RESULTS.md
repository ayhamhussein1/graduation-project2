# Actual verification evidence

The dated entries below preserve the actual sequence, including failed attempts
and environment limitations. Later acceptance entries supersede earlier stage
status, without turning earlier NOT_RUN checks into passes. The current stage
table is in [PROGRESS.md](../PROGRESS.md): stages 0–12 have passed within the
fixed laboratory scope. Hydra and PDF were accepted in stages 7 and 9 respectively, and the
actual Edge browser journey was accepted in stage 10.

## Stage 0 — 2026-09-28

| Check actually executed | Result | Scope |
| --- | --- | --- |
| `rg --files` and `Get-ChildItem -Force` | PASSED | Checkout contained only `.git`; no previous code, AGENTS or artifacts |
| `git status --porcelain=v1`; `git log -1 --oneline` | PASSED inventory | Clean unborn master; no existing commits |
| Ancestor AGENTS path checks | PASSED | None found |
| Full UTF-8 reading of execution spec in two untruncated ranges | PASSED | Entire 35,456-byte source read; copied unchanged into project |
| `Get-Command` for Python/tools/Redis/Docker/WSL | PASSED inventory | See docs/LAB.md; missing programs are not tool tests |
| Bundled `python --version`; `python -m venv .venv` | PASSED | Python 3.12.14; isolated local environment |
| `wsl --status`, `wsl --list --verbose` | PASSED inventory | Initial sandbox access denied; approved read-only retry confirms no distributions |
| `git switch -c codex/toolkit-implementation` | PASSED | Sandbox Git metadata write denied; approved local retry succeeded |
| Initial virtualenv `pip install ...` | FAILED (environment), resolved | Network sandbox denied sockets; scoped approved retry succeeded |
| Approved `.venv/Scripts/python.exe -m pip install Flask Flask-SQLAlchemy Flask-Migrate Flask-WTF 'celery[redis]' reportlab pytest ruff psutil waitress` | PASSED | Packages installed only in workspace .venv |
| `python -m pip freeze`; `python -m pip check`; dependency import smoke | PASSED | Actual resolved versions in requirements.lock; no broken requirements |
| SHA256 comparison of source specification and repository copy | PASSED | Both 3538811C4672D3C5F85A4E15180E0F9E4AB9484FB04F4378BC13D86AF3EEFFC0 |
| Real security-tool/Redis/Celery tests | NOT_RUN | No installed Linux distribution, broker or scan tools; no lab exists |
| Word/PPTX reference review and preservation hashes | PASSED | All Word text, 22 slides and notes read; Word figures and key slide diagrams visually inspected; see REFERENCE_REVIEW.md |
| Full Word page rendering | NOT_RUN | Attempt failed: LibreOffice unavailable; original figures reviewed separately |
| `git diff --cached --check` | FAILED initially, resolved for authored files | Trimmed authored trailing blank lines; source specification intentionally preserved byte-for-byte (original trailing blank lines) |
| Local preparation commit | Initial attempt FAILED | No Git author configured; use command-scoped Codex identity, no user/global configuration change |

## Stage 1 — 2026-09-28

- `.venv/Scripts/python.exe -m pytest -q`: 26 passed; no skipped cases, no tool
  execution. Covers illegal state resurrection, incomplete output, unsupported
  command paths, option-like/ambiguous targets, ranges/port limits, exact allowlist
  membership and HTTP scheme/path/port mismatches.
- `.venv/Scripts/python.exe -m ruff check .`: PASSED after correcting one long line.
  `.venv/Scripts/python.exe -m ruff format toolkit tests` applied only to new code.
- Architecture/ERD reviewed against all entities, screens and multi-scan reporting.
- Parser/live tests: NOT_RUN, adapters do not exist yet. Fixtures explicitly say
  SYNTHETIC TEST ONLY and are not loaded into any application database.
- The original specification's trailing blank lines are intentionally preserved;
  stage review uses `git -c core.whitespace=-blank-at-eof diff --cached --check`.

## Stage 2 — 2026-09-28 — PASSED

- Added Flask factory, protected loopback request guards, local setup/account,
  session/CSRF and login throttling, truthful empty UI, assessment/approved-target
  forms, read-only diagnosis and Alembic migrations.
- Initial combined pytest run: **15 failed, 64 passed**. Root causes were ISO
  timestamp strings incorrectly treated as datetime in templates, an error page
  using URL generation after Host validation had rejected the request, and a
  brittle empty-state text expectation. Fixed implementation issues; aligned that
  text assertion with the existing truthful UI copy without removing its DB checks.
- Initial DB metadata check caught six empty-string server default differences;
  corrected explicit SQL defaults in models/migrations, keeping the check intact.
- `python -m pytest -q tests/test_database.py --tb=short`: **17 passed**. Covers
  fresh upgrade, populated 0001→head preservation, schema/default drift, reopening,
  same-assessment FKs, duplicate membership/results, state/conclusion constraints
  and linked evidence protection.
- `python -m pytest -q tests/test_web.py -k untrusted_host --tb=short`: **2 passed,
  51 deselected** (focused regression, not a claim about deselected tests).
- `python -m scripts.smoke_http`: first run timed out while templates were still
  being assembled; final rerun **PASSED**, with a real Waitress subprocess serving
  loopback `/login`, CSRF input and security headers using a temporary empty DB.
  Child server stopped by the test. No lab target or scan was created.
- `python -m toolkit doctor`: **PASSED**; Python packages identified, system tools
  reported unavailable. No scanner executable invoked; versions remain unverified.
- `python -m flask --app toolkit:create_app routes`: **PASSED** route registration.
- Real Kali deployment, scan tools and broker: **NOT_RUN**, environment absent.
  Full browser visual review: **NOT_RUN** at this stage; Jinja parsing and HTTP
  responses are checked, but they are not equivalent to browser/layout validation.
- Final `.venv/Scripts/python.exe -m pytest -q --tb=short`: **100 passed in 49.60s**,
  no skipped cases. Includes contracts, scope, 17 database cases and 57 web/CLI cases.
- Final `python -m ruff check .`: **PASSED**; `python -m pip check`: **PASSED**.
- Independent code review found no stage-2 blocking defects. All generated test
  data remained in temporary databases and did not seed the user's local instance.

## Stage 3 — local components tested; real integration gate pending

- Added migration 0003, atomic task claiming, admission/idempotency, Celery JSON
  wiring, scope revalidation, polling/cancel pages, interruption recovery and the
  bounded redacted subprocess runner. Production adapters remain empty.
- `python -m pytest -q tests/test_database.py tests/test_contracts.py tests/test_scope.py
  --tb=short`: **54 passed in 2.89s**. Database cases now total 28; new cases cover
  preserving related historical data on upgrade, transactional rollback after an
  injected migration failure, active-slot/idempotency constraints, and downgrade
  safeguards. No previous data was removed to make a migration pass.
- Runner development initially exposed delayed final-line publication and CRLF
  secret-matching issues. Fixed periodic snapshots and normalized line endings.
  Added conservative cleanup status; AccessDenied is never evidence of death.
- Independent review found early active-slot release after uncertain cleanup and
  a pool-child redelivery recovery gap. Fixed both and added regression tests.
  Confirmed child cleanup is persisted before parsing; uncertain process identities
  remain blocked. Linux-specific group behavior is not inferred from Windows tests.
- `python -m pytest -q tests/test_jobs.py tests/test_runner.py --tb=short`:
  **43 passed in 17.68s**, no skipped cases. Runs actual harmless Python children
  for gradual logs, cancellation, timeout, grandchildren, bounded floods, failures,
  missing executable, output redaction across writes, and callback errors. Uses
  temporary test DBs and mocked publication; **not a real Redis/Celery test**.
- `python -m scripts.smoke_http`: **PASSED** after migration 0003. Actual Waitress
  subprocess served loopback login from an empty temporary DB and then stopped.
- `node --check toolkit/static/scan.js`: **PASSED** syntax check only.
- `python -m scripts.broker_smoke --confirm-local-broker`: **NOT_RUN**. Its explicit
  preflight rejected Windows before attempting Redis or starting a worker. This
  non-successful environment result is not a passed integration test.
- Actual Redis transport, Linux prefork worker startup/restart/outage, Linux
  process-group cleanup and browser E2E: **NOT_RUN**. Resume procedure and limitations
  are in STAGE3_VERIFICATION.md. No scanner was invoked and no live target exists.
- Final `.venv/Scripts/python.exe -m pytest -q --tb=short`: **154 passed in 62.23s**,
  no skipped cases (26 contracts/scope + 28 DB + 57 web + 22 jobs + 21 runner).
- Final `python -m ruff check .`, `python -m pip check` and JavaScript syntax check:
  **PASSED**. An additional formatter check found style-only differences in five
  authored files; `ruff format` corrected them and the repeat format check passed.
- The complete stage-3 gate is **BLOCKED**, not PASSED. Its uncommitted working-tree
  changes are a preserved checkpoint; no dependent stage 4–12 work was started.

## Kali connection preparation — 2026-09-28

- Read PROGRESS, implementation plan, stage-3 verification and actual Git status:
  uncommitted stage-3 work preserved.
- Backup ZIP plus per-file SHA-256 verification: **PASSED**, 209 files, 329198 bytes;
  path recorded in KALI_CONNECTION.md. Original VM settings backed up separately.
- `VBoxManage showvminfo kali --machinereadable` and `guestproperty enumerate kali`:
  **PASSED** inventory. Correct VM running; NAT, guest IP and logged-in user found.
- TCP port-2222 listener inspection and temporary loopback bind: **PASSED**, free.
- `controlvm <kali-UUID> natpf1 ...` plus settings reread: **PASSED**. Exact loopback
  rule present; CPU/RAM/state-change time unchanged; VM stayed running.
- Forwarded SSH banner probe/keyscan: **NOT READY**; remote closes connection.
  Guest service readiness/authentication cannot yet be verified from Windows.
- Dedicated client key generation and restricted Windows ACLs: **PASSED**. No
  private key or password was exposed. Server identity trust is still pending.
- File transfer, Linux venv/dependencies, Redis/Celery and all real stage-3 tests:
  **NOT_RUN**, awaiting guest SSH setup and server fingerprint verification.

## Kali stage-3 verification in progress — 2026-09-28

- Trusted project-key SSH: PASSED. User-provided host fingerprint exactly matched;
  strict host verification remains enabled. Actual account mks/UID1000/hostname
  mohamad verified before source transfer.
- One-way transfer: 69 source files, including current uncommitted/new files,
  verified by archive, manifest and individual SHA256 before current activation.
  No Windows venv, Git directory, secrets, runtime data or keys were transferred.
- Native Python3.11.9: default venv creation FAILED (missing ensurepip); resolved
  using already-installed virtualenv20.26.2. requirements.lock install PASSED;
  pip check PASSED. Redis7.0.15 and Celery5.6.3 are the observed runtime versions.
- Windows initial focused pytest attempt encountered old sandbox-owned cache/temp
  ACLs (22 setup errors). No app behavior was exercised by that attempt. Using a
  fresh ignored workspace basetemp and disabling the cache provider resolved it.
- Windows full regression: `python -m pytest -q --tb=short -p no:cacheprovider
  --basetemp=artifacts/pytest-windows-stage3-20260928-0150`: **155 passed,2 skipped
  in59.13s**. The skips are POSIX-only cases, explicitly NOT_RUN on Windows.
- Kali full regression: `python -m pytest -q --tb=short`: **157 passed in27.94s**,
  no skips. This includes reparented POSIX descendants with disconnected stdout
  and SIGTERM/SIGKILL cleanup, plus production worker_ready application filtering.
- Kali `python -m ruff check .`: PASSED. `python -m scripts.smoke_http`: PASSED,
  actual loopback Waitress login/CSRF with a temporary empty DB, then cleanup.
- Operational harness attempt1 FAILED during setup: resolving redis-server's
  symlink changed argv[0] to Debian's redis-check-rdb multicall entry. Corrected
  the harness to preserve the installed redis-server path; no OS service changed.
- Attempt2 passed6 of7 cases; during-broker-outage case FAILED with connection
  closed during readiness after the worker completed its task and Redis returned.
  All24 owned process identities were confirmed stopped. This is not a full pass;
  diagnostics/fix and rerun remain required. Evidence retained under ignored
  artifacts/kali-evidence/run1 and run2.

## Stage 3 initial seven-case run — PASSED; acceptance reopened by review

The third operational run passed all seven cases on Kali as mks/UID1000. The
previous failure came from a stale readiness control connection after Redis
restart; retry is limited to readiness ping's existing20-second deadline, with
no retries added to task admission and no acceptance checks removed. The passing
run recorded one transient readiness retry for the fourth worker.

| Actual case | Result | Seconds |
| --- | --- | --- |
| Async completion and idempotent/duplicate delivery | PASSED |3.354|
| Actual parent/child/grandchild cancellation | PASSED |1.551|
| Timeout with descendant cleanup | PASSED |4.254|
| Prefork child killed, redelivery recovers interruption | PASSED |1.577|
| Full worker killed/restarted, production startup recovery | PASSED |3.518|
| Broker unavailable before publish, late delivery cannot resurrect | PASSED |5.670|
| Broker outage during execution, reconnection/restart, no duplicate | PASSED |11.563|

`python -m scripts.stage3_live --output-dir artifacts/stage3-live-third`:PASSED.
Cleanup verified25 owned PID/create-time identities with no survivors. Original
JSON hash:`92e8e1dd42aff2c0f828155109718c9d5fd61051fe263052c3ff283cdaa19c1d`.
Windows evidence:`artifacts/kali-evidence/run3/stage3-live-third/evidence.json`.
The full regression and smoke results immediately above apply unchanged; only
harness readiness diagnostics/retries and the tested Python minimum changed
subsequently. Final Windows Ruff, focused formatter check and pip check passed.
No network target was contacted and none of these tests is a security scan.
Browser E2E and scanner integrations remain NOT_RUN until their later stages.

## Stage 3 final acceptance after crash-gap repair — PASSED

Review found the7-case gate insufficient for worker death between Popen and
identity persistence. Recovery treated child_pid=None as safe and could release
the active slot with a child alive. Fixed BEFORE any stage3 commit/stage4 work:
process_state is durable before launch; registration and confirmed cleanup are
separate states. Unknown launch and unexpected runner failure retain admission.
Migration0004 preserves existing data and conservatively backfills running rows.

- Windows focused jobs:29 passed in23.22s; focused database:35 passed in5.95s.
- Kali full `python -m pytest -q --tb=short`:**170 passed,0 skips,in39.61s**.
- Actual harness `python -m scripts.stage3_live --output-dir
  artifacts/stage3-live-final`:**8/8 passed**. Same previous seven scenarios reran;
  eighth launch_identity_gap killed an actual prefork child before on_start
  persisted ownership. The launched child remained alive, recovery retained
  running/launch_pending/active_slot1, and new admission raised BusyError.
- This retained state is expected fail-closed behavior, not a successfully
  cancelled scan. Harness cleanup subsequently stopped the independently known
  test child. No fake database finalization was used. All27 owned identities
  were confirmed stopped with no survivors.
- Kali Ruff and real Waitress smoke passed again after migration0004.
- Committed evidence source:docs/evidence/stage3-kali-20260928-final.json. SHA256
  `b35e253154786ba7d2bce042e83a982ca5da21e59257b339521aa6bd641215f8`.
- Source release tested:20260928T015509500131Z-f557a526. Older test evidence is
  retained as historical evidence, with failures and repair described above.
- Independent follow-up review found no confirmed remaining blocker. Scanners
  and browser E2E remain NOT_RUN; no synthetic data enters the user's instance.

Final Windows regression after repair:168 passed,2 POSIX-only skips,in101.96s;
`python -m pytest -q --tb=short -p no:cacheprovider
--basetemp=artifacts/pytest-windows-stage3-final-20260928`. Those2 cases passed
on Kali. Final Windows Ruff and pip check also passed.

## Stage4 — Nmap and isolated lab — PASSED — 2026-09-28

- Existing Kali Nmap version/help inspected:7.94SVN; unshare util-linux2.40.2.
  Nonroot user/network namespaces are available. No VM or OS configuration change.
- Actual preflight created onlylo with no external/default routes and verified
  the dedicated Toolkit-Lab HTTP service18080 and reserved closed18081. Initial
  check attempted reading parent/proc1 network namespaces and failed permission
  inside userns before anylistener; corrected by capturing kernel outer netns in
  the trusted parent beforefixedunshare, then verifying difference androutes.
- Unit coverage includes fixedcommand/scope/missingtool; complete/empty/truncated/
  corrupted/entity/foreignscope/hostdown/XMLversion conditions; outputfile bounds,
  symlink/hardlink protection; UI CSRF/scope/idempotency/history/escaping/partial.
  Host-down and missingtool cases are controlled tests, not claims of an actual
  unreachable target or removedsystemNmap. Only the createdlab was really scanned.
- Initial Kali combinedsuite:281passed,1failure. The diagnostic-page copy had
  changed; restored truthful 'No scans performed by this diagnostic page.' The
  existing read-only assertion remained. Regression and finalsuite passed.
- First actualNmap run5/5passed, but review caughtHTTPreset traceback logging and
  tcpwrapped due to2-second fixturetimeout. Raised fixturetimeout to10seconds
  and added safeerror handling. Never fabricated detectedHTTPproduct/version.
- The next directcomparison failed because rawservicefp contains scan/HTTPDate
  timestamps. Both XMLs retained. Corrected comparison to exact toolversion,
  protocol/ports/states and serviceattributes, excluding only servicefp. This
  corrects a test artifact, not a weakened required inventory comparison.
- `python -m scripts.stage4_live --confirm-created-lab --output-dir
  artifacts/stage4-live-verified`:5/5PASSED with cleanupPASSED. Actual route/CSRF
  submission uses realCelery/Redis/Nmap; directscan uses identical helper/flags;
  history survives a new factory instance; a live observed NmapPID is cancelled.
- Final actual inventory:TCP18080open/serviceunknown(methodtable,conf3),
  TCP18081closed. DedicatedHTTP independently verified by labpreflight. No
  vulnerability finding or serviceversion is claimed. Completed conclusion is
  not_tested for vulnerability assessment; port inventory is informational.
- JSON:docs/evidence/stage4-kali-20260928.json;SHA256
  `8eda10f6ce4ac43bcb31288085f5f6420a616aaf22bbca534980469b7f77affc`.
  Both actual redacted XML copies are in docs/evidence/stage4-*-nmap.xml.
- Final Kali `python -m pytest -q --tb=short`:289passed/0skips49.15seconds.
- Final Windows suite with fresh ignoredbasetemp and no cacheprovider:
  285passed,4POSIX-only skips,in134.54seconds. All4 ran onKali.
- Final Ruff and pip check passed onWindows/Kali; node --check scan.js passed.
  Fullbrowser E2E remains NOT_RUN (plannedstage10/11). NoNikto/SQLMap/Hydra,
  no reports, and no user's productioninstance was populated by verification.

## Stage5 - PASSED - 2026-09-28

- Installed Nikto 2.5.0 help, XML templates, configuration and relevant Perl
  execution/exporter source inspected. JSON export was not selected. Fixed
  headers/httpoptions/report_xml plugins avoid the default broad plugin set.
- First isolated pilot failed before scanning because -port cannot accompany a
  full URI. The redundant option was removed; the explicit URL retains 18080.
- Second actual pilot completed inside the project-created namespace as UID1000:
  275 requests, 0 errors, 3 reported items, 1 host, Nikto exit1 (findings). The
  helper verified normal completion and cleanup. Two missing-header indicators
  and one allowed-method observation were reported; no exploitability claimed.
- Actual installed XML contains stale header counters/time (hoststest0 and1970),
  while statistics checks/itemstested6954 is a database count, not275 requests.
  These findings are being handled explicitly with original XML and separate
  verified execution metadata, not repaired or invented tool output.
- Initial Windows configuration test setup could not access historical pytest
  Temp/cache directories (WinError5). No test body ran in that invocation.
  Re-running with new ignored artifacts paths passed all5 configuration tests.
  Related UI/configuration regression:29 passed in32.40seconds.
- Final Linux suite: 414 passed, no skips, 61.90 seconds. All link/permission and
  actual POSIX process-tree cases executed. Ruff and pip check passed.
- Windows suite collected before the final 17 envelope tests were added:
  393 passed, 4 POSIX-only skips, 169.55 seconds. Final parser/report/configuration
  rerun: 93 passed, 35.74 seconds, including those 17 new cases. This is two
  invocations, not a claimed single 414-case Windows run. Ruff/pip check passed.
- First complete live gate: 9/9 passed with confirmed cleanup. Repeated after
  adding preservation of original Nikto JSON envelopes to the evidence harness:
  9/9 passed again, cleanup passed. No application behavior changed for that rerun.
- Actual cases: isolated preflight; Nmap via authenticated CSRF route and Celery;
  exact direct Nmap comparison; history after factory restart; Nikto via the same
  UI/worker path; exact direct Nikto comparison; actual closed-lab connection
  failure; multi-scan HTML snapshot/download; report/history after restart.
- Both actual Nikto runs: 275 requests, 0 errors, 3 items, 1 host, tool exit1.
  Two potential Low/unverified missing-header findings and one informational
  allowed-method observation. Real closed-service run was failed/inconclusive,
  with no invented clean result. Nmap found18080open/unknown and18081closed.
- The HTML report has2scans/3observations/2findings; saved links/counts match DB.
  All untrusted source strings are escaped; snapshot immutability, protected
  download, integrity/hash/path/link checks and rollback failures are unit tested.
- Original XML bytes match each archived envelope's embedded XML and SHA256.
  Final evidence docs/evidence/stage5-kali-20260928.json SHA256:
  `893421625d8793349629d908026a888796f91537c2589f4f7bcb1ed23f0bed60`.
  Actual HTML SHA256:
  `1c6eb8a593c668a91856b047a9d059bb9b38024163ec7d5d53c72304262fe470`.
- Final live source release:20260928T023956392361Z-4887fe13; full-suite source:
  20260928T023647623319Z-967dd994. Only original envelope retention was added to
  the harness between them. Independent security review found no confirmed blocker.
- Full browser E2E remains NOT_RUN (stages10/11); PDF, SQLMap and Hydra remain
  NOT_RUN. No production account/data was seeded and all test services were stopped.

## Stage6 - PASSED - 2026-09-28

- SQLMap 1.8.7#stable, its actual advanced help, installed Python script and
  option parser were inspected. No installation, update or network scan occurred
  during version/help inspection. The scoped GET lab requires no authentication.
- Added exact adapter-target matching at admission, execution and UI selection,
  so identical web host/port does not authorize another profile's path. Windows
  admission/job regression:36 passed in14.39s; separate SQLMap UI tests:10 passed.
- Actual SQL lab preflight passed: six GET probes verified the deliberately
  vulnerable true/false behavior and the fixed parameter-binding behavior inside
  the isolated network namespace. Only public synthetic rows exist in memory.
- First actual SQLMap pilots were FAILED, not clean results. The tool's WAF
  heuristic added unapproved query parameters; the strict request audit stopped
  both runs and confirmed cleanup. The fixed command is being corrected with
  the inspected --skip-waf/--skip-heuristics options, without broadening scope.
- Pilot2 after --skip-waf/--skip-heuristics completed: vulnerable detected with18
  audited requests, fixed not_detected with14. It is NOT_ACCEPTED as the final
  detection-only gate: batch defaults accepted the tool's follow-up action and
  performed SQLite fingerprinting. No data dump, database enumeration or system
  command was requested or executed. Added explicit --answers=exploit=N and
  helper/parser guards rejecting acceptance or active fingerprinting.
- Pilot3 on release20260928T123944321946Z-50fb4d5b passed: vulnerable completed,
  detected1finding/15audited requests; fixed completed,not_detected0findings/
  14audited requests. Both actual envelopes parsed nonpartial without errors;
  normal_end/detection_only/tool_exit0 and cleanup were confirmed. Independent
  local replay verified the original envelope/console/HAR hashes and server
  response audit. Counts are measured per run, not assumed constants.
- Final regression: Kali533passed/no skips/42.90s; Windows529passed/4 POSIX skips/
  108.43s. Those4 cases actually ran on Kali. Ruff and pip check passed on both.
- Final operational gate10/10PASSED with cleanupPASSED: isolation preflight,
  vulnerable and fixed through authenticated CSRF routes and actual Redis/Celery,
  identical direct comparisons for both, actual closed-service failure, actual
  SQLMap cancellation, actual SQLMap timeout, multi-scan HTML, and reopening
  history/report plus persisted cancelled/timed_out states.
- Application and direct runs each measured15vulnerable and14fixed requests;
  conclusions are detected and not_detected respectively. The negative wording
  explicitly limits the conclusion to Boolean GET id testing, not general safety.
- Cancellation observed actual SQLMap PID60085 before authenticated CSRF cancel;
  timeout observed actual SQLMap PID60157. Both identities and descendants were
  confirmed stopped, DB process_state cleaned, active_slot null, partial true,
  conclusion inconclusive. Timeout used a controlled harness-only --delay=2 and
  1-second command deadline; production profile remains180seconds. These are real
  tool fault tests under controlled timing, not claims of natural lab slowness.
- Original stored envelopes/console/HAR hashes and server response audits were
  rechecked after copying evidence to Windows. Evidence JSON SHA256:
  `ce4c49007c8787a47a6bdea09daa6d497a1f92d9bdaff252adb38a450d772435`.
  Actual SQLMap HTML report SHA256:
  `1cf5c05a0a8b545adb5d2c9685eadef1525f71dd0aca965ec68b4884898626d7`.
- Full-suite release123944321946Z-50fb4d5b and live release124249557025Z-48301404
  have identical production code bytes. Later changes only add controlled fault
  testing/evidence/documentation. Independent review found no confirmed blocker.
- Browser E2E, Hydra and PDF remain NOT_RUN for their later acceptance stages.
  Test instances/services were cleaned; the user's production data was not seeded.

## Stage7 - PASSED - 2026-09-28

- Installed Hydra9.5 help/module and system Paramiko3.4.0 were inspected. No new
  OS service, account or package was installed. Fixed SSH namespace fixtures use
  only18022/18023, one generated account and3fresh candidates; all channels denied.
- Actual preflight verified isolation, in-memory host identity, wrong/right
  authentication and channel refusal. Pilot1 had correct actual outcomes but an
  invalid console hash after an additional banner redaction: NOT_ACCEPTED.
  Pilot2 passed after redaction became idempotent before hashing; only exact
  SSH scope metadata was corrected, without broadening authorization.
- Windows fullsuite647passed/5Linux skips/101.05s; Kali652passed/0skips/44.17s.
  All5Linux cases ran on Kali. Ruff and pip check passed both. The initial focused
  Windows invocation had8setup errors from an inaccessible old temp/cache folder;
  rerunning in a new project-local temp directory resolved this environment issue.
- Actual operational gate10/10PASSED: isolation preflight, success and exhaustion
  through authenticated routes/actual Celery, identical direct comparisons,
  actual connection failure, actual Hydra cancellation, two-scan HTML snapshot,
  reopening report/history, ephemeral credential redaction. CleanupPASSED with25
  owned identities checked. Both paths measured2attempts/1accepted and3attempts/
  0accepted. No finding or safety guarantee is inferred from list exhaustion.
- Actual HydraPID74010 observed before authenticated cancellation. Saved state
  cancelled/inconclusive/partial, process_statecleaned, active_slotnull. Fault
  harness adds2second authentication delay only; production profile unchanged.
- Anonymous memory descriptors hold candidates and rawJSON; unlinked working
  directory prevents restore output. Actual run directories retained only the
  redacted envelope. Helper checks all fresh secret values absent before writing;
  original embedded source hashes and JSON redaction reverified on Windows.
- Fullsuite/live runtime20260928T132119725654Z-e37e6750. Evidence archived in
  docs/evidence/stage7-kali-20260928.json, stage7-actual-report.html and four
  redacted actual envelopes. Independent review found no confirmed blocker.
- BrowserE2E and PDF remainNOT_RUN for later stages; all testservices cleaned.

## Stage8 - PASSED - 2026-09-28

- Added exact, read-only common evidence grouping and traceability. Distinct
  ports/locations/kinds/classification are preserved, with every versioned source.
  Missing or invalid evidence and partial/failed/inconclusive scans stay explicit.
- Independent core51tests passed. UI30tests passed in20.72s, including auth,
  XSS escaping, assessment isolation, bounded filters and51scans paged50+1.
  Earlier common/collector/web regression147passed,2POSIX skips on Windows.
- Actual archived-source replay initially FAILED: JSON string redaction changed
  SQLMap console CR/CRLF characters and invalidated the digest. Original files
  were not modified. Collector now preserves exact text if only line endings
  would change; real redaction never forges a new embedded source digest.
- Two focused regression tests and archived replay7/7passed after the fix.
  Replay uses six actual archived sources from four tools, not new executions:
  4finding groups,5observation groups,9sources. Distinct replay identities retain
  18sources without doubling9groups; synthetic location variations are separate.
- A fresh actual SQLMap/Celery10case gate passed with cleanup after the fix:
  both lab scenarios, direct comparison, real failure/cancel/timeout and stored
  report/history. Runtime20260928T133617375051Z-2400b9ca. Full raw runtime
  artifacts are retained under artifacts/kali-evidence/stage8-sqlmap-regression.
- Final suite:Kali735passed/0skips/50.60s;Windows730passed/5Linux skips/121.07s.
  Those5cases ran on Kali. Ruff passed both. Linux replay7/7passed on final
  runtime20260928T133738147381Z-25bcbf7f. Independent review found no blocker.
- Committed evidence:stage8-actual-source-replay-20260928.json SHA256
  c653e9848d56d2c94612a402688ef8cc5396ccec718f288ed37d81c442e1dd53;
  stage8-sqlmap-regression-20260928.json SHA256
  1c51d940b5cf94f0869677eb8ef6ffe359175fa540be9e9b053379c8c6519661.
- Browser and PDF remainNOT_RUN for later gates. No production database seeded.

## Stage9 - PASSED - 2026-09-28

- Kali794passed/0skips/66.99s;Windows787passed/7Linux skips/148.02s. All7
  skipped platform cases ran on Kali. Ruff passed both. Focused renderer20tests
  and reports62tests passed; safe PDF limit failures return actionable400.
- Offline acceptance7/7passed on Windows and Kali: actual archived six-scan
  replay, source membership/hash preservation, long partial/missing synthetic
  states, empty synthetic evidence, protected downloads, immutable snapshots
  after restart, and unchanged original source archives. No scanner was run.
- Root-generated PDFs:actual replay18pages,synthetic long12pages,empty2pages.
  Poppler rendered all32; six contact sheets and3representative full pages were
  inspected. No clipping, overlap or broken pagination observed. PyPDF/pdfplumber
  verified no active annotations/actions/embeddedfiles, no outside-page text.
  All39canaries including long unbroken text and literalXSS survived extraction.
- Exact PDFs,HTML and separate visual/text QA are in docs/evidence/stage9-*.
  Harness JSON correctly leaves its independent visual gate NOT_RUN; the separate
  stage9-pdf-qa-20260928.json supplies actual root inspection evidence.
- First agent harness attempt failed before generation because its temporary
  broker URL lacked required loopback form; corrected without any broker use.
  Agent-owned ignored artifacts denied cross-user access; root regenerated in
  its own new directory and preserved both old runs. No old files were altered.
- Runtime20260928T135303939804Z-6ac8f39d. BrowserE2E remainsNOT_RUN until stage10.

## Stage10 - BLOCKED browser gate - 2026-09-28

- Fullsuite:Kali861passed/1skip/85.07s;Windows855passed/7skips/197.35s.
  Seven Windows Linux cases ran on Kali. Kali's one Node-dependent DOM wrapper
  was NOT_RUN there; it ran8synthetic cases on Windows. Ruff passed both;
  Kali pipcheck passed. These results do not replace browser acceptance.
- Newhistory47cases validate literal wildcard handling, combined filters before
  pagination, preserved links, invalid/duplicate filters, escaping and numeric
  bounds. One preliminary fixture expectation failed because its own version
  label contained an underscore; fixture corrected and final suite passed.
- Security20cases plus database35cases passed. Copied logout cookie replay
  initially returned200: confirmed failure. Persistent version check now rejects
  it, including after a new login; shared same-cookie tabs continue working.
  Migration0005 preserves legacy account/assessment data and rejects old cookies.
  Preliminary downgrade test exposed an active-job guard needed before0005DDL;
  corrected and rerun. No unresolved code-test failures remain.
- Cancellation DOM replay reproduced disabled-button restoration. Fresh-state
  gating and page-generation checks now pass8synthetic cases, including failed
  requests/recovery, expiry, terminal and invalid status responses.
- Existing private runtime was backed up with SQLite backup API, confirmed idle,
  upgraded0004->0005 and refreshed using verified PID/create-time ownership.
  Actual loopback HTTP login/navigation/logout-cookie-replay5/5passed; evidence
  docs/evidence/stage10-http-preflight-20260928.json. No scanner or browser used.
- Runtime20260928T140706039257Z-a3efa09c; original sync archive SHA256
  48fdd19ee9588d714f8bd059a09232f6e0b46666ac36ec2a130e2c7582342f98.
  Windows remains authoritative; no Kali source edits.
- BLOCKED: automatic approval review rejected Windows background SSH forwarding
  with "blocked by policy". Manual exact loopback SSH command was requested.
  Browser primary journey/all UI download checks remainNOT_RUN. Stage10 not
  committed or markedpassed; stages11/12 notstarted. SeeSTAGE10_VERIFICATION.md.

## Stage 10 resume - runtime PASSED, browser gate BLOCKED - 2026-09-29

- Full suite: **Kali 899 passed / 1 skipped / 135.26 s**; **Windows 893 passed /
  7 skipped / 248.61 s**. The seven Linux cases ran on Kali. Kali lacks Node, so
  its synthetic JavaScript wrapper was NOT_RUN there; all eight DOM cases ran on
  Windows. Ruff passed on both; Kali pip check passed.
- First Kali invocation: 417 passed, 1 skipped, 482 setup errors because the
  chosen temporary directory's parent did not exist. This was a failed attempt,
  not a pass. After creating the parent, the full suite above passed.
- Actual runtime manager: five grouped checks passed, covering verified idle
  handover, first start, readiness, repeat start without duplicate processes,
  stop/restart and unchanged account/database records. Initial startup correctly
  refused the earlier temporary listeners. Actual HTTP 200 was verified inside
  Kali and from Windows through the user's existing tunnel. All services remain
  ordinary-user and local. See `stage10-runtime-manager-20260929.json`.
- The VM reboot had stopped the manual services; no boot-time service existed.
  SQLite backups and previous process manifests are retained privately. Current
  startup instructions are in [RUNTIME.md](RUNTIME.md).
- Browser attempt: IAB POST /login returned 403 because it supplied Origin:null.
  This is a real failed browser attempt; HTTP tests do not substitute for it.
  No security guard was relaxed. Edge is unavailable to the current control
  provider; explicit use of local Playwright/Edge remains pending. The prepared
  harness passed JavaScript syntax checking only and has not been launched.
- Full browser flow remains **NOT_RUN/BLOCKED**. No real scanner was launched,
  no stage 10 commit was created, and stages 11/12 remain NOT_STARTED.

## Stage 10 - PASSED - actual Edge acceptance - 2026-09-29

Primary real browser journey: 18/18 passed in isolated Edge 154.0.4258.37.
Six completed scenarios from four installed tools produced 4 findings,
5 observations and 9 evidence sources. Running Nmap cancellation persisted
cancelled/inconclusive and partial evidence. Four report creations (single/multi,
HTML/PDF) each downloaded twice with hashes equal to the saved artifact.

Resilience: 6 passed, 2 optional browser branches NOT_RUN, with no failed case.
Actual network loss/recovery, independent second-tab 409, saved state on normal
back/forward/reload and shared-session logout passed. Edge delivered one POST for
double-click and did not use BFCache; these are not claimed as browser coverage.
Server idempotency and synthetic lifecycle tests supply separate contract checks.

Final tests: Windows 897 passed / 7 Linux skips / 262.86 s. Kali 901 passed /
1 Node skip / 3 deselected / 145.75 s plus the two supported-origin cases passed
in 0.98 s, covering all 904 tests in the delivered suite. The removed IPv6-only
exploratory case failed before login in Werkzeug host validation; current serving
binds IPv4 loopback only. No workaround weakened Host or Origin validation.
Ruff passed both. The eight Node DOM cases ran on Windows.

Initial Edge attempt failed403. Actual headers proved no-referrer caused the
browser's Origin:null; changing only the response Referrer-Policy to same-origin
fixed real login and preserved all strict mutation checks. Harness attempts2/3
failed on transformed status text and a document-lifetime race; saved scans had
correctly cancelled. Those evidence files are preserved, not rewritten as passes.

Read-only runtime verification confirms 11 scans cleaned, no recorded child alive,
0 active jobs, 1 preserved account and 4 reports with exact membership/SHA-256.
Visual QA inspected 28 PDF pages and20 screenshots; no clipping/overlap, off-page
text or active PDF actions/annotations observed. See STAGE10_VERIFICATION.md and
its linked actual browser, resilience, runtime and visual evidence. Local commit
follows these checks; stages11/12 have not been credited from earlier evidence.

## Stage 11 - PASSED - integrated evaluation - 2026-09-29

- Clean second Linux venv: lockfile installation12.553s, pipcheckpassed, fullsuite
  903passed/1Node-unavailable skip/126.67s (outer process131.854s), Ruffpassed.
  No production environment/database replacement; all installed package versions
  and command arrays are in stage11-clean-install-20260929.json.
- Fresh isolated real-tool suites: Nmap/Nikto9/9, SQLMap10/10, Hydra10/10, all
  cleanupPASSED. Application/direct comparison, known positive/negative lab
  cases, failure/cancellation/SQLtimeout and persistence/redaction checks passed.
  Original structured sources and reports are in docs/evidence/stage11-live/.
- First stage5harness attempt failed after a second login revoked its old client.
  Its missing-CSRF failure and successful cleanup are preserved. Reauthentication
  fixed the harness, without weakening production sessions; final9/9passed.
- Existing saved six-scan timing helper passed readonly database/snapshot/hash/
  version/limit checks. Factorycall0.934306465s; HTMLrender0.031343559,
  0.003535607,0.001314008s; PDF0.198053261,0.205326280,0.201164798s.
  Measurement boundaries and source invariants are recorded in
  stage11-initialization-report-timings.json. No new scans/reports were inserted.
- Separate12engine-time extractions use original stage11 output, preserving
  sources/hashes/resolution. Nmapapp6.22s/direct6.17s; other whole-second clocks
  reported0-1s. Zero coarse readings are not zero runtime; no speedup is claimed.
- Alternate installed scanner versions, a fresh OS install, pure high-resolution
  clocks inside SQLMap/Nikto/Hydra, and two optional browser branches were NOT_RUN.
  Parser/version limits were reviewed and negative contract cases ran in the full
  suite. These limits do not establish support outside the fixed lab.
- One diagnostic invocation outside the source checkout failed with NoModule;
  the same clean interpreter's doctor command passed from the source directory.
  All mandatory integrated gates have passed; see STAGE11_VERIFICATION.md.

## Stage 12 - accepted local handoff - 2026-09-29

- Actual ordinary-user stop/status, verified Windows-to-Kali source refresh,
  start/status, repeat start/status passed. Repeating start preserved all three
  service PIDs. All Redis/worker/web readiness probes passed; zero active or
  uncertain jobs remained. The existing Windows tunnel was reused.
- HTTP 200 passed first inside Kali, then through Windows at
  http://127.0.0.1:5000/login. Web/Redis listeners were exactly IPv4 loopback on
  5000/6379, UID1000. This is readiness evidence, not a replacement for the
  stage10 full actual Edge journey.
- Doctor passed read-only before/after the handoff, with external-tool versions
  explicitly unverified/no executable invoked. All nine logical table digests,
  private config digest and four report-file digests remained unchanged: one
  account, four assessments, nineteen targets, eleven scans/results. Private
  SQLite backup integrity_check passed; no database/credential file was exported.
- Current README/install/runtime, illustrated UI guide, demo, architecture/ERD,
  limits and third-party ownership/license records were reviewed against code
  and actual evidence. An early link check failed while LIMITATIONS.md was still
  being written; final document checks passed after it existed. Independent
  review corrected the SQLMap executable prerequisite and clarified that an
  interrupted but cleaned job does not block startup.
- Original Word/PPTX/specification hashes still match. All selected source files
  were checked for the actual private login values with no matches. Ruff and
  git diff whitespace checks passed. Stage12 changes are documentation/evidence
  only; no new broad pytest or scanner run is claimed. The stage11 clean suite
  and live acceptance remain the applicable code evidence.
- All mandatory local handoff conditions passed. Remaining NOT_RUN/unsupported
  branches are unchanged and explicit in LIMITATIONS.md: alternate scanner
  versions, new Kali OS, optional Edge duplicate-POST/BFCache delivery, Windows
  real namespace/tool execution, Linux Node wrapper (ran on Windows), and
  original-reference visual review limitations. Arabic shaping/RTL in PDF and
  arbitrary-target scanning are unsupported features, not passed tests.
- Exact records: STAGE12_VERIFICATION.md and docs/evidence/stage12-*.json.
  Local commit/source ZIP and final deployment receipt are created through the
  documented one-way process; no remote publication, push or system service.
- The first staged whitespace check caught a Markdown hard-break trailing space
  in the new user guide and prevented the commit. The archive helper then refused
  the non-clean working tree, creating no archive. The text was reformatted and
  staged checks were repeated before committing or packaging.
