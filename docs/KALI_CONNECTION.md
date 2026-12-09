# Kali connection and source synchronization

Connection established 2026-09-28. Windows remains the authoritative source checkout. At this stage checkpoint, stage 3 passed: 170 Kali tests without skips, eight live cases including the launch/identity-persistence crash regression, and cleanup of 27 owned process identities with no survivors. Unknown launch ownership retains the active slot for manual recovery. See [STAGE3_VERIFICATION.md](STAGE3_VERIFICATION.md) for that evidence and [PROGRESS.md](../PROGRESS.md) for current implementation status.

## Preserved environment

- Authorized VM: **kali**, UUID `7133739a-996e-468d-bc09-9f05a0f7e671`. **kalikali2 was not used.** VirtualBox version: `7.1.4r165100`.
- The existing VM remained running. Observed CPU 28 and RAM 8192 MB were unchanged; no CPU, RAM, disk, network-adapter mode, power or restart changes were made.
- Adapter 1 remains NAT. A single loopback SSH forwarding rule was added: `toolkit-ssh,tcp,127.0.0.1,2222,10.0.2.15,22`.
- Authenticated identity: `mks`, UID 1000, hostname `mohamad`, home `/home/mks`. Kali Rolling 2024.3, kernel `6.8.11-amd64`, Python 3.11.9, Redis 7.0.15.
- Noninteractive sudo is unavailable. No OS upgrade or privileged service installation was needed. The system Redis service was initially inactive; the live harness starts its own user-owned loopback Redis.

Verified backups remain in ignored `artifacts/backups`:

- `before-kali-sync-20260928T012745469343Z.zip`: 209 source/Git files, ZIP integrity and every archived SHA-256 checked; companion manifest retained.
- `kali-settings-before-ssh-*.vbox`: original VM settings before SSH forwarding.
- `before-first-transfer-20260928T014146091274Z.zip`: 218 files, including uncommitted/new source and Git metadata, all hashes verified. Archive SHA-256: `efd83fae323f26f8f9f5710279a42c672c6c8820a0b55bdb007418bb924a5a0b`.

## Strict project SSH

The user completed guest SSH setup and supplied a console image of the public Ed25519 host fingerprint. It exactly matched the handshake: `SHA256:AYWqXgEQyG7kqqyP/bedT5Dz44FJtZbAbfcbMmCRFhg`. The verified host key is pinned in ignored `artifacts/ssh/known_hosts`. Windows keyscan could not negotiate the guest's offered KEX; an ordinary `curve25519-sha256` handshake was used for comparison. Host verification was never disabled.

The ignored `artifacts/ssh/config` defines alias `toolkit-kali` with user `mks`, 127.0.0.1:2222, the dedicated project identity, pinned known hosts, `StrictHostKeyChecking=yes`, `BatchMode=yes` and no password fallback. Use that config for both SSH and SCP. The client public fingerprint is `SHA256:3xP5aKgSgnwUhUWPtBpwQG27VOZP62GinQ+NzhmEDxM`; it is distinct from the server fingerprint above. Private-key/directory ACLs are restricted to the current Windows account. Neither private keys nor credentials are committed or transferred.

## One-way release workflow

From the Windows project root, after preserving the current source:

```powershell
.venv\Scripts\python.exe -m scripts.sync_kali
```

`--package-only` builds the local snapshot without SSH. The script reads current bytes from tracked and non-ignored untracked files, including uncommitted changes. It excludes Git metadata, Windows virtual environments, runtime data, artifacts, caches and secret/key files. Archive and manifest are retained under `artifacts/sync`. It sends only that archive using the strict SSH alias.

On Kali the script creates a new release under `/home/mks/penetration-testing-toolkit/releases/<UTC-id>`, verifies the archive, manifest and every file's SHA-256, then atomically switches the `current` symlink. Old releases remain intact. Source immutability is a workflow rule; directories remain owner-writable for ignored test evidence and caches. Never edit source inside a Kali release: fix Windows, synchronize again, retrieve evidence only.

The shared native environment is `/home/mks/penetration-testing-toolkit/.venv`, outside source releases. `python3 -m venv` failed because ensurepip was absent; the already installed virtualenv 20.26.2 created this environment successfully. Locked dependencies, `pip check`, Ruff and real tests subsequently passed on Python 3.11.9. The project supports Python >=3.11; the Windows environment is never copied to Linux.

Use the base environment's executable from the active source directory:

```sh
cd /home/mks/penetration-testing-toolkit/current
/home/mks/penetration-testing-toolkit/.venv/bin/python -m pytest -q --tb=short
/home/mks/penetration-testing-toolkit/.venv/bin/python -m scripts.stage3_live --output-dir artifacts/stage3-live-new
```

Choose a new evidence directory for each run. The harness needs no running system Redis and no sudo. Full reproduction, the eight-case result, manual-recovery limits and preserved JSON are in [STAGE3_VERIFICATION.md](STAGE3_VERIFICATION.md). This stage-3 harness executes harmless programs only; actual isolated Nmap, Nikto, SQLMap and Hydra acceptance is recorded in stages 4–7. See [PROGRESS.md](../PROGRESS.md) for the current gates. NAT connectivity or a private address alone grants no scanning authorization.
