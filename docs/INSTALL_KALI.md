# Kali installation and source updates

Stage-12 local handoff is **PASSED**; see [its verification](STAGE12_VERIFICATION.md).
The existing Kali installation and a second clean Python environment on the same
OS have passed recorded checks. A fresh Kali OS installation and alternate
scanner versions have **NOT_RUN** status; the instructions below do not claim
otherwise. See [STAGE11_VERIFICATION.md](STAGE11_VERIFICATION.md).

## Existing prepared installation

Use an unprivileged ordinary Linux user account (never `root`). The shared base
defaults to `~/penetration-testing-toolkit` (or any path configured via
`TOOLKIT_BASE_DIR`); `current` selects a verified release, `.venv` holds Linux
dependencies and `instance` holds the existing account, configuration, SQLite
database and reports. Neither is inside a source release.

```sh
cd ~/penetration-testing-toolkit/current
~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime start
```

Use **http://127.0.0.1:5000**. The Windows user's existing SSH forwarding session
already reaches that same loopback URL. Do not create a duplicate tunnel. Account
credentials for the prepared instance are in the private ignored Windows
`artifacts/browser-credentials.json` file; view locally only. Do not run setup
again, replace the account, remove the database or paste credentials into chat.

Runtime commands and troubleshooting are in [RUNTIME.md](RUNTIME.md). They start
ordinary user processes, not boot services. If guest SSH itself stopped after a
reboot, an operator with the required rights can run `sudo systemctl start ssh`
at the Kali console. This is a manual start, not an instruction to enable a boot
service or a claim that automatic startup was installed.

## Prerequisites for another source checkout

Use an ordinary Linux user and a private directory whose source and virtual
environment match the layout below. Python **3.11 or newer** is required; actual
verification used Kali Python **3.11.9**. The Python lockfile does not install OS
packages, scanners, `unshare` or the system Paramiko module.

| Required component for all four profiles | Verified installation / version |
| --- | --- |
| Redis executable | `/usr/bin/redis-server`, 7.0.15; no running system Redis service is needed |
| User/network namespaces | `/usr/bin/unshare`; ordinary-user namespace preflight must succeed |
| Nmap | `/usr/bin/nmap`, live-verified 7.94SVN |
| Nikto + Perl | `/usr/bin/nikto`, `/var/lib/nikto/nikto.pl`, `/etc/nikto.conf`, `/usr/bin/perl`; Nikto exactly 2.5.0 |
| SQLMap + system Python | `/usr/bin/sqlmap`, `/usr/share/sqlmap/sqlmap.py`, `/usr/bin/python3`; SQLMap exactly 1.8.7#stable |
| Hydra + system Paramiko | `/usr/bin/hydra`, `/usr/bin/python3`, `/usr/lib/python3/dist-packages/paramiko`; Hydra exactly 9.5, Paramiko exactly 3.4.0 |

Trusted system executables, scripts and configuration must have the ownership
and non-writable properties enforced by the adapters. Do not relocate arbitrary
executables, weaken permissions or change the version checks to force startup.
Nmap enforces agreement between observed/saved/XML versions, but no other
installed Nmap version has live compatibility evidence. Other listed scanner
versions are exact requirements. A newer distribution package is not automatically
compatible. Installing or changing system packages requires a separate operator
decision; no automatic OS installation, upgrade or privilege escalation is provided.

## Fresh application setup in a base checkout

This example assumes a **new** source checkout already placed at
`~/penetration-testing-toolkit`, with `toolkit/`, `scripts/` and `requirements.lock`
directly inside it. It does not overwrite an existing checkout or copy Windows
`.venv`, instance data or credentials. A `current` symlink is unnecessary for this
layout: the runtime manager supports source at the base itself or under
`base/releases/<release>`.

```sh
cd ~/penetration-testing-toolkit
umask 077
python3 -m virtualenv .venv
./.venv/bin/python -m pip install -r requirements.lock
./.venv/bin/python -m pip check
./.venv/bin/python -m toolkit doctor
export TOOLKIT_INSTANCE_PATH="$PWD/instance"
./.venv/bin/python -m toolkit setup
```

The command above uses the already installed virtualenv module, as verified on
this Kali host. On a host with working ensurepip, `python3 -m venv .venv` is an
alternative; it failed on the verified host because ensurepip was absent. Use
one creation method and do not overwrite an existing working `.venv`. If neither
method is available, resolve that prerequisite explicitly rather than running
an unrequested OS installation.

`setup` prompts interactively for a username and a password of 12–256 characters,
without echoing the password. It creates the private session secret, applies
migrations and creates one local account. It refuses to replace an existing
account. The resulting `instance` directory must be owner-private (0700), with
its configuration and database owner-private (0600); the manager checks these
properties. Store the new credentials privately; there is no predefined password.

Fresh setup enables no scanners and approves no targets. To explicitly create,
verify and approve the **six exact built-in namespace targets** for all four
profiles, while the runtime is stopped:

```sh
./.venv/bin/python -m toolkit enable-lab --ssh
./.venv/bin/python -m scripts.local_runtime start
./.venv/bin/python -m scripts.local_runtime status
```

`--ssh` includes Nmap, Nikto and SQLMap. It validates trusted versions, namespace
isolation and the project's ephemeral HTTP/SQL/SSH fixtures; preflight does not
run a target scan. The SSH fixture creates no OS account and denies shell/session,
SFTP and forwarding channels. Scans later create fresh isolated namespaces.
Addresses and ports are listed in [LAB.md](LAB.md); arbitrary hosts, LAN/public
services and user-supplied parameters remain unsupported even if someone edits
the allowlist manually. A saved browser target never grants approval.

For the existing release layout, always use its shared Python and explicit
instance path for operator commands:

```sh
cd ~/penetration-testing-toolkit/current
export TOOLKIT_INSTANCE_PATH="$HOME/penetration-testing-toolkit/instance"
~/penetration-testing-toolkit/.venv/bin/python -m toolkit doctor
```

The runtime manager selects that base instance itself. Direct setup/activation,
migration and recovery commands need the explicit environment variable when run
from a release; otherwise they would select a different `instance` under source.

## Preserve and update the existing installation

Windows is authoritative. Make source changes and run relevant checks there;
Kali source releases are preserved snapshots, not a second editing checkout.
The supported update order is **stop idle runtime, synchronize, then start the
verified new release**. Never synchronize first and assume running processes
have reloaded new files.

1. Finish/cancel active scans and confirm their terminal cleanup.
2. In Kali, from the current source, stop and check the managed runtime:

   ```sh
   cd ~/penetration-testing-toolkit/current
   ~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime stop
   ~/penetration-testing-toolkit/.venv/bin/python -m scripts.local_runtime status
   ```

   With all managed services stopped, back up the existing private instance,
   including database sidecar files if present and saved reports. Keep the backup
   private and outside Git; do not reset or relocate the working instance.

3. In Windows PowerShell, from the authoritative project directory, transfer
   current source bytes through the existing pinned `toolkit-kali` SSH alias:

   ```powershell
   .venv\Scripts\python.exe -m scripts.sync_kali
   ```

4. The transfer creates a new `releases/<id>`, verifies archive/manifest/file
   SHA-256, and only then changes `current`. Old releases remain. It excludes
   `.git`, Windows `.venv`, runtime instances, caches, artifacts and keys. It does
   not synchronize backwards or alter the existing account/database.
5. If this source update changes Python dependencies, install its lockfile in the
   stopped shared environment and run `pip check`. If it adds a migration, apply
   it explicitly from the new source after the private backup:

   ```sh
   cd ~/penetration-testing-toolkit/current
   export TOOLKIT_INSTANCE_PATH="$HOME/penetration-testing-toolkit/instance"
   ~/penetration-testing-toolkit/.venv/bin/python -m flask --app toolkit:create_app db upgrade
   ```

6. Start/status using the absolute runtime commands above. Verify its reported
   source and log in through the existing tunnel. Do not run setup as an update.

The managed source is recorded in `local-runtime/processes.json`; `current`
alone does not establish which release a running process uses. If a transfer
already changed `current` while an old runtime lives, inspect its recorded source
and stop from that existing release when idle; do not delete the manifest to
force adoption. See [RUNTIME.md](RUNTIME.md) for refusal and recovery.
Strict SSH fingerprints, backups and transfer details are in
[KALI_CONNECTION.md](KALI_CONNECTION.md).

## Verification limits

The verified second environment was a clean Python environment on the existing
Kali OS, not a clean OS reinstall. The actual browser used IPv4 loopback Edge;
unsupported IPv6 form origins are not claimed to work. No public deployment,
HTTPS proxy installation, boot-time service enablement or arbitrary-target mode
is part of this delivery. PDF preserves original text in the snapshot/HTML but
uses explicit codepoint markers for unsupported glyphs, including Arabic shaping;
see [REPORTS.md](REPORTS.md).
