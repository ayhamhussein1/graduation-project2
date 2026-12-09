# Local runtime, reboot and recovery

This manager starts the existing installation as the ordinary Kali account. It
does not install an OS service, initialize configuration, create/reset accounts,
migrate the database, approve targets or submit scans. Kali must already contain
the installed dependencies, private instance configuration, current migrations
and at least one local account. No default password is provided.

The runtime uses the shared virtual environment and instance outside source
releases:

```text
~/penetration-testing-toolkit/
  .venv/
  instance/             existing config.json and toolkit.sqlite
  releases/<release>/   verified source snapshots
  current -> releases/<release>
  local-runtime/        private process records, archives and service logs
```

After starting the Kali VM, run as an ordinary unprivileged user in its terminal
or the verified SSH connection:

```sh
cd ~/penetration-testing-toolkit/current
~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime start
```

To inspect the recorded source, readiness and active-job count separately:

```sh
~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime status
```

`start` starts user-owned Redis on `127.0.0.1:6379`, one Celery prefork worker
(concurrency 1, queue `toolkit`) and Waitress on `127.0.0.1:5000`. It waits for
bounded Redis/worker/login readiness checks. Repeating it with the same healthy
source and recorded processes reports `already_running: true` without duplicates.
Redis persistence is disabled; scan records remain in the existing SQLite
database. The manager never treats an interrupted job as a clean result.

Open `http://127.0.0.1:5000` inside Kali. This IPv4 loopback URL is the supported
browser address. Through the user's already-open approved Windows SSH forwarding
connection, the same URL reaches Kali; reuse that connection instead of creating
a duplicate. This manager does not establish or change SSH forwarding or expose
either port on a public interface. Processes are manual user processes, so rebooting Kali stops
them. Run `start` again after a reboot; this is not automatic boot startup.

The observed `Connection refused` incident on 2026-09-29 followed a Kali reboot:
SSH transport worked, but the guest no longer had a listener on port 5000 because
its manual Redis/worker/web processes had ended. Starting those guest services
resolved that runtime condition; changing the tunnel or resetting the account
was not the remedy.

Only if the existing tunnel window has closed or forwarding has ended after a
reboot, reopen it from **Windows PowerShell in the authoritative project
directory**. Do not run a second copy while the existing tunnel is working:

```powershell
ssh -F artifacts/ssh/config -N -o ExitOnForwardFailure=yes -L 127.0.0.1:5000:127.0.0.1:5000 toolkit-kali
```

Leave that window running while using the Windows loopback URL. The command uses
the existing pinned host identity and dedicated key; no password belongs in it.
To end the whole local session, stop the idle managed runtime first, then press
**Ctrl+C** in the tunnel window. Closing the tunnel alone does not stop the guest
application processes or delete their records.

If SSH itself is unavailable after reboot, inspect it from the Kali console;
an operator with sufficient privileges may need `sudo systemctl start ssh`.
No boot-time SSH enablement is claimed. The existing strict host-pinned alias is
documented in [KALI_CONNECTION.md](KALI_CONNECTION.md); never disable host-key
checking to fix a connection error. The VM named `kalikali2` is outside this work.

Sign in with the account already created for this instance. Its private Windows
credential note is `artifacts/browser-credentials.json`, ignored by Git and
restricted to the local user. Read locally only; never publish it or rerun setup
to reset an existing account. A new installation uses interactive setup in
[INSTALL_KALI.md](INSTALL_KALI.md), with no default credentials.

To stop an idle managed runtime:

```sh
cd ~/penetration-testing-toolkit/current
~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime stop
```

The manager acquires a database write transaction while checking for queued,
running or uncertain jobs and stopping services, preventing a concurrent scan
admission. It changes no database rows. Finish/cancel active jobs in the
application before stopping. A saved queued/running or uncertain ownership state blocks
a fresh start and requires explicit diagnosis/recovery; it is never silently
cleared. Unknown database state also prevents shutdown.

## Ownership and refusal behavior

Process records contain the Linux boot ID, UID, PID and process creation time.
Only matching identities receive SIGTERM. Graceful shutdown and captured
descendants have bounded waits; unconfirmed cleanup retains records for diagnosis.
No process-name kill, global process-group kill or automatic SIGKILL is used.

`start` archives earlier stale manifests before recording a fresh runtime. A
durable `launch_pending` record marks a crash between launch and identity
persistence; the manager refuses to guess that process's ownership. Service logs
append under `local-runtime/` with owner-only permissions. The directory and
instance files must already have the required private ownership/permissions; the
manager does not change existing files' permissions to bypass a refusal.

An unknown listener on either fixed port causes refusal, including a listener
whose PID cannot be inspected or which binds a non-loopback address. Existing
`browser-runtime/processes.json` records from the earlier temporary helper are not
adopted. Before the first managed start, stop those temporary processes using
their independently verified identities. Never substitute a broad `pkill`.

To change source releases, **stop the idle old runtime before synchronization**,
then transfer verified Windows source and start the new `current` release. A
changed symlink does not reload an existing process. Status/manifest `source`
identifies the running checkout. A live runtime from another source is refused
rather than replaced. If `current` has already advanced, use the recorded
existing source for an idle stop; do not erase the manifest to force a start.
Configuration, accounts, assessments, scan results and reports remain in the
base `instance/`. The complete one-way sequence, dependency updates and explicit
migration command are in [INSTALL_KALI.md](INSTALL_KALI.md).

## Diagnosis and guarded job recovery

Start with status and the owner-private `local-runtime/redis.log`, `worker.log`
and `web.log`. Do not share configuration, account hashes or credentials with
those logs. From the selected source checkout, read-only dependency diagnosis is:

```sh
cd ~/penetration-testing-toolkit/current
~/penetration-testing-toolkit/.venv/bin/python -m toolkit doctor
```

`doctor` reports availability without executing external tools, installing
packages or scanning. A missing module error from another working directory is
not fixed by creating a second installation; run from the actual checkout.
Enabled adapters perform separate bounded version/help checks during app setup.
Exact tool versions and namespace prerequisites are in [INSTALL_KALI.md](INSTALL_KALI.md).

| Refusal / symptom | Required action |
| --- | --- |
| Port 5000 or 6379 has an unknown listener | Inspect its owner; do not adopt, overwrite or terminate it by process name. Stop only independently verified owned processes. |
| Some recorded services survive, or the source differs | Finish/cancel active work, inspect recorded process identities, and stop the old managed runtime safely before starting another. |
| Database migrations are not current | Back up the idle instance and apply the explicit migration command against that instance; do not run setup or create a new database. |
| Private file ownership/permissions are invalid | Investigate the named installation files; do not broaden permissions or replace the instance to bypass the guard. |
| Saved queued/running job remains after a reboot or worker interruption | Review the saved scan, logs and known PID/creation-time ownership before the explicit recovery command below. |
| Unknown launch ownership or unconfirmed termination | Keep the active slot and ownership records intact; manual investigation remains necessary. The manager cannot safely infer an unrecorded child identity. |

After reviewing the affected identities, recover only through the existing
instance. This command can mark stale jobs interrupted and clean identified
owned children; it is a state-changing recovery operation, not a scan:

```sh
cd ~/penetration-testing-toolkit/current
export TOOLKIT_INSTANCE_PATH="$HOME/penetration-testing-toolkit/instance"
~/penetration-testing-toolkit/.venv/bin/python -m toolkit recover-jobs
~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime status
```

The explicit `TOOLKIT_INSTANCE_PATH` is essential for this direct CLI command:
without it a release checkout would select its own `instance` directory instead
of the shared existing one. Runtime-manager commands choose the base instance
themselves. Recovery preserves living workers, skips newly queued records until
their stale threshold, and retains the active slot when ownership or cleanup
cannot be confirmed. A message reporting zero recovered jobs is not proof that
an uncertain job is resolved. Inspect status and the saved reason before trying
to start again. Do not edit SQL status/active-slot fields, delete manifests or
clear run metadata to fabricate completion. See the
[launch-identity limit](STAGE3_VERIFICATION.md) for the recorded failure case.

## Verification status

The new manager's 38 focused Windows unit cases passed; Ruff passed. Process,
listener and service probes in these cases were mocked. Real temporary SQLite
checks verified read-only preflight, migration mismatch rejection, active-job
refusal and the shutdown admission lock without changing stored rows.

Actual Kali validation passed on 2026-09-29: start, all three readiness probes,
repeat start with unchanged process identities, stop with closed listeners, and
restart. The existing account row and database record counts remained unchanged.
The first start correctly refused to adopt the earlier temporary services; they
were then stopped using their separately verified identities after checking for
active jobs. HTTP 200 was verified inside Kali and through the user's existing
Windows SSH tunnel. See [the runtime evidence](evidence/stage10-runtime-manager-20260929.json).
These checks are not a browser acceptance gate or a real scanner result.
