# Laboratory scope and current availability

The built-in ephemeral namespace lab below is explicitly created and
authorized under the user request. Do not scan Windows, the Kali host namespace,
the LAN, public sites or arbitrary private addresses. New instances still start
with empty `allowed_targets`; enabling the built-in lab requires real preflight.

## Original target-VM plan (NOT_CREATED; alternative below is in use)

Use a dedicated Kali VM and dedicated disposable target VM(s) on a host-only or
internal network with no route to the Internet or physical LAN. Configure egress
to the exact approved target IP/port tuples; the web application cannot reliably
contain redirects or secondary connections made by external tools on its own.
Keep the administration UI and Redis on loopback; run the web and worker as an
unprivileged user. Do not grant broad raw-socket privileges: Nmap TCP connect
mode is the planned first profile.

Targets must be explicitly provisioned and recorded with their actual IPs and
ports before approval. Do not substitute illustrative IP addresses in commands.

1. Nmap: bounded TCP ports on a disposable service created for this project.
2. Nikto: dedicated HTTP service with intentionally known observations.
3. SQLMap: a single documented GET endpoint/parameter, vulnerable and repaired
   counterparts, detection only; no database dumping or operating-system access.
4. Hydra: dedicated SSH test account, small lab-generated candidate list,
   low concurrency, bounded attempts, stop on successful verification.

Real tests will be opt-in and separate from ordinary development tests. Harmless
local subprocess fixtures may exercise the runner; they are not security tools
or security evidence. Live scope enforcement requires both application validation
and tested operating-system/network isolation before scans are enabled.

## Initial Windows host inventory (2026-09-28)

- Windows NT 10.0.26200; repository initially empty, no commits or prior changes.
- Git 2.53.0.windows.3; Node v25.9.0 (not a runtime requirement).
- Bundled Python 3.12.14; isolated `.venv` created in the workspace.
- Python was absent from PATH; use the explicit virtual-environment executable.
- Nmap, Nikto, SQLMap, Hydra, redis-server and Docker absent from PATH. No
  installed version is claimed; availability outside PATH has not been inferred.
- WSL executable exists, default version 2, but `wsl --list --verbose` confirms
  **no installed distributions**. Sandboxed enumeration initially failed with
  E_ACCESSDENIED; approved read-only enumeration provided the definitive result.
- At this stage checkpoint (the initial Windows-only inventory), Linux process-tree and real
  Celery/Redis/lab integration were NOT_RUN. Subsequent execution in the existing
  Kali VM verified stages 3 and 4; this historical inventory does not describe
  the current Kali tool availability. See [current progress](../PROGRESS.md).

## Active isolated laboratory — 2026-09-28

The existing Kali VM supports an unprivileged user/network namespace with UID 1000.
Instead of changing VirtualBox adapters or creating another VM, each scan creates
a fresh network namespace using fixed `unshare` arguments. It contains only `lo`,
`127.0.0.0/8` and `::1` local routes, with no default route, veth, bridge or NAT.
The scanner therefore cannot contact the Kali host loopback, Windows, LAN or
Internet. Namespace identity and routes are checked before listening or scanning.
The adapter reads the real outer namespace from `/proc/self/ns/net` before
`unshare`; the inner helper verifies a different namespace. The inner user
namespace cannot read the outer parent namespace directly, so no privileged
procfs access is attempted.

For Nmap/Nikto, the exact project-created network scope is `127.0.0.1`, TCP `18080` and `18081`
**inside the new namespace only**. TCP 18080 serves a fixed `Toolkit-Lab/1.0`
HTTP response from the project helper. TCP 18081 is reserved by a non-listening
socket and confirmed to refuse TCP connections. These are not services on the
host's `127.0.0.1`. Both are destroyed when the job ends; whole-group cancellation
also stops the helper and scanner. Adapters remain disabled until an explicit
activation passes preflight.
Target input cannot select other addresses or ports for these adapters.

Actual preflight PASSED on 2026-09-28: UID 1000, namespace `net:[4026532441]`, outer
`net:[4026531840]`, only `lo`, no default routes, HTTP body/header verified, closed
comparison port verified, helper cleanup confirmed. Ephemeral namespace IDs
will differ for each job. Nmap 7.94SVN was identified from installed version/help.

## Enable the fixed profiles

After local account setup, run these commands only inside the supported native
Kali environment. Choose the profiles you intend to enable:

```text
python -m toolkit enable-lab
python -m toolkit enable-lab --web
python -m toolkit enable-lab --sql
python -m toolkit enable-lab --ssh
```

On a new instance, the first enables the fixed `nmap-connect` profile and stores
`builtin_lab=nmap-loopback-v1` plus the exact network approval. The optional
`--web` invocation enables both Nmap and Nikto, stores
`builtin_lab=nmap-nikto-loopback-v1`, and adds the web approval
`http://127.0.0.1:18080/`, port `18080`, path `/`. It verifies the installed
Nikto 2.5.0 version before saving configuration. The commands run actual
isolation/service preflight and perform no target scan. Restart the web
application and Celery worker after activation. They do not install OS packages,
change VM networking or provision a system Redis service.
Running without `--web` does not remove a previously enabled web profile.
The `--sql` option includes Nmap/Nikto and stores `builtin_lab=web-sql-loopback-v1`
after successful SQL-service preflight. It adds only the two web targets described
below. Invoking a narrower option later does not remove an enabled SQL profile.
The stage-7 `--ssh` option includes these three profiles and, after the dedicated
SSH preflight, stores `builtin_lab=four-tool-loopback-v1` with only the two SSH
targets below. Its complete application/Celery acceptance gate passed on Kali.
Invoking a narrower option does not remove a previously enabled SSH profile.

Each submitted scan recreates and verifies the isolated lab. The web profile
uses only the fixed `headers`, `httpoptions` and `report_xml` plugins; it has no
browser-supplied plugin, flags, command or destination. Nikto may issue several
requests, including its baseline probes, to this dedicated service. The fixture
returns its known body at `/`, returns 404 for other GET/HEAD paths and advertises
`GET, HEAD, OPTIONS`. The approved URL does not refer to an existing host service.
The profile's external network containment comes from the verified namespace.

The fixed Nikto command disables DNS lookup, SSL, interaction and submissions;
it bounds HTTP requests to a 3-second timeout and Nikto execution to 60 seconds.
The helper and outer runner add independent runtime/output bounds and process
cleanup. These are upper limits, not measured performance claims.

## Fixed SQL comparison laboratory

SQLMap 1.8.7#stable is enabled only by the explicit `--sql` preflight. Each run
creates a separate namespace and a dedicated in-memory, query-only SQLite fixture
containing public synthetic rows. Only these target records are approved:

- `http://127.0.0.1:18080/sql/vulnerable`, port 18080, exact path `/sql/vulnerable`.
- `http://127.0.0.1:18080/sql/fixed`, port 18080, exact path `/sql/fixed`.

The helper supplies GET parameter `id=1`. It verifies true/false behavior for the
intentionally vulnerable query and parameter binding for the corrected query
before scanning. The service rejects other methods, paths, parameters, cookies,
authorization and request bodies, with a 150-request limit. No fixture requires
session credentials. The application's profile matching prevents using a Nikto
profile on a SQL path or a SQLMap profile on the root HTTP target.

The fixed SQLMap command uses Boolean technique B, level 1/risk 1, one thread,
zero retries, a 3-second request timeout and a 90-second tool time limit. WAF and
heuristic probes that would add parameters are disabled. Post-detection
exploitation is explicitly declined with `--answers=exploit=N`; the helper and
parser reject active fingerprinting or other evidence that this bound was not
honored. No dump, filesystem, shell or operating-system operation is enabled.
SQLMap's cached session database is not used as parser input.

Successful results require matching bounded console/HAR evidence, original
source hashes, server request/response audit and verified detection-only
completion. A tool-reported positive is limited to this read-only laboratory;
non-detection applies only to the exact parameter and Boolean technique. Failed,
cancelled or timed-out execution remains partial/inconclusive. The verified
application cancellation/timeout cases use labelled harness-only delay/timeout
faults; the production profile's 180-second limit is unchanged.

## Fixed SSH authentication laboratory — stage 7 PASSED

Hydra 9.5 is restricted to SSH and a single synthetic identity, `toolkit-lab`.
Only these target records are approved, each with its own new namespace:

- `127.0.0.1`, port `18022`: the fixture accepts the second of three generated
  candidates.
- `127.0.0.1`, port `18023`: the fixture uses a generated credential absent from
  the three-candidate list.

These are temporary project services, never the Kali host's SSH server. No OS
account, SSH daemon, authorized-keys file or permanent service is created. The
helper uses the installed system `/usr/bin/python3` and Paramiko 3.4.0 from
`/usr/lib/python3/dist-packages/paramiko`, not the application's virtual
environment. The adapter verifies the trusted Hydra/system-Python/Paramiko
installation; the helper verifies the Paramiko version. Missing or mismatched
dependencies fail preflight, and no dependency is installed automatically.

The SSH server has a newly generated in-memory host key. Preflight verifies that
an incorrect credential fails, the dedicated credential succeeds, the expected
host key matches and a session channel is refused. It runs no Hydra scan.
Every actual scan repeats these service checks before clearing the probe audit.
All session, shell, exec, forwarding, PTY and SFTP channels are denied; successful
authentication grants no interactive or filesystem access.

Each run generates a new list of three random passphrases. There is one task,
one username, a three-second connection wait, a one-second connection interval,
no redo of failed attempts and stop on a successful pair. The outer profile has
a 60-second limit and the helper a 55-second limit. The service has a six-attempt
emergency cap; completed evidence is accepted only for a valid ordered audit of
at most the three generated candidates. These bounds are limits, not measured
performance claims. No browser-supplied username, list, option, port or command
is accepted.

Candidates and raw structured tool output use anonymous Linux `memfd` files,
passed only to the fixed Hydra child. Hydra runs with its working directory
held by a descriptor after that empty directory has been removed. Relative
restore-file creation therefore fails instead of persisting credential material.
The host key, accepted credential and candidate list remain in memory and are
regenerated each time. Raw console bytes are bounded in memory, and only complete
redacted lines leave the helper. The sole saved artifact is the private,
redacted `hydra.json` envelope; it contains sanitized console/JSON source hashes,
candidate indices and acceptance booleans, never credential values or their
hashes. Hashes refer to the redacted evidence, not the secret-bearing raw output.

Normal completion requires agreement between Hydra's actual JSON, console
summary and the independent SSH authentication audit. JSON execution success is
separate from whether a credential was accepted. A generated-list exhaustion
result does not establish password strength for any real account, and a positive
result is confined to this intentionally controlled fixture. Connection errors,
incomplete output or disagreement cannot become a clean security conclusion.

The actual application/Celery gate passed all ten cases. Application and direct
runs agreed: two attempts with one accepted pair, and three attempts with no
accepted pair. The service-failure case remained failed/inconclusive. An actual
Hydra process was cancelled through the CSRF-protected application route; its
result remained cancelled/inconclusive with partial output, confirmed cleanup and
no active slot. All 25 owned process identities were cleaned. Only redacted
`hydra.json` artifacts remained, and HTML/history persistence passed after restart.

The final Kali regression passed 652 tests with no skips in 44.17 seconds. Windows
passed 647 tests with five Linux-only skips in 101.05 seconds; those five cases ran
on Kali. Ruff and dependency checks passed on both systems. The first pilot's
collector/hash discrepancy was rejected and corrected before final verification.
Original evidence for runtime `20260928T132119725654Z-e37e6750` is archived in
[stage7-kali-20260928.json](evidence/stage7-kali-20260928.json), with the
[actual HTML report](evidence/stage7-actual-report.html) and redacted source
envelopes. Stages 8–12 remain uncompleted.

## Verification and reports

Stage 4 actual scan, direct comparison, persistence and cancellation passed;
see [STAGE4_VERIFICATION.md](STAGE4_VERIFICATION.md). Stage 5 is **PASSED**:
all nine actual Nmap/Nikto/report cases and the final 414-test Kali suite passed.
The application and direct Nikto runs each completed with 275 requests, zero
errors, three items and one host. Two absent defensive headers are potential
configuration findings, and allowed methods are informational. No exploitability
or overall target security is established.

The installed Nikto XML exporter has stale aggregate header fields. The toolkit
preserves the original XML in a bounded envelope with its digest and an
independently verified normal-completion summary; it does not rewrite the tool
output. The XML database-size counter is not the HTTP request count. See
[STAGE5_VERIFICATION.md](STAGE5_VERIFICATION.md) for the retained evidence.

An assessment's **Reports** page can snapshot 1–20 terminal scans from that
same assessment in **HTML** or **PDF**. Preview/download preserve findings separately from observations,
execution failures and partial evidence. Synthetic records remain labelled.
Creating a report never runs a scanner. The actual two-tool snapshot contains
three observations and two potential findings; downloaded bytes stayed identical
after application-factory restart.

Stage 6 is **PASSED**: all ten actual SQLMap cases passed, including vulnerable/
corrected comparisons, connection failure, actual application cancellation and
timeout, and persistent HTML reporting. The final full suite passed 533 tests on
Kali; Windows passed 529 with four POSIX-only skips that ran on Kali. The final
two-scenario report preserves one tool-reported SQL finding and one limited
non-detection observation. Original evidence and earlier rejected pilots are in
[STAGE6_VERIFICATION.md](STAGE6_VERIFICATION.md). Hydra's stage-7 acceptance
evidence, including its complete application/Celery gate, is described above.
HTML/PDF reporting passed its stage-9 gate: seven cases on each platform, all
32 retained PDF pages visually reviewed and 39 text canaries verified. See
[REPORTS.md](REPORTS.md) for the artifacts and rendering limits. The browser
journey has its separate stage-10 gate; see [current progress](../PROGRESS.md).
