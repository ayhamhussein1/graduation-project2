"""Synthetic local subprocess fixture. No network or security tools are used."""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def reparented_process(mode, identity_file, ignore_term):
    """Leave harmless sleeping descendants after a successful POSIX leader exit.

    Only PID/group metadata reaches a private test file. Both descendant stdout
    handles are closed to the runner, so its pipe EOF cannot stand in for proving
    that the entire process group has stopped.
    """
    if os.name != "posix":
        raise SystemExit("This harmless process-group fixture requires POSIX.")
    if ignore_term:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if mode == "posix-reparent-leaf":
        time.sleep(60)
        return
    following = "posix-reparent-child" if mode == "posix-reparent-root" else "posix-reparent-leaf"
    arguments = [sys.executable, str(Path(__file__).resolve()), following, "--value", identity_file]
    if ignore_term:
        arguments.append("--ignore-term")
    descendant = subprocess.Popen(
        arguments,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
    )
    metadata_path = Path(identity_file)
    if mode == "posix-reparent-child":
        metadata = {
            "child_pid": os.getpid(),
            "grandchild_pid": descendant.pid,
            "group_id": os.getpgrp(),
            "session_id": os.getsid(0),
        }
        temporary = metadata_path.with_suffix(".pending")
        temporary.write_text(json.dumps(metadata), encoding="utf-8")
        temporary.replace(metadata_path)
        time.sleep(60)
        return
    deadline = time.monotonic() + 5
    while not metadata_path.exists():
        if time.monotonic() >= deadline:
            raise SystemExit("Synthetic descendants did not initialize in time.")
        time.sleep(0.01)
    print("synthetic root completed with disconnected descendant stdout", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode")
    parser.add_argument("--value", default="")
    parser.add_argument("--ignore-term", action="store_true")
    args = parser.parse_args()
    if args.mode in {"posix-reparent-root", "posix-reparent-child", "posix-reparent-leaf"}:
        reparented_process(args.mode, args.value, args.ignore_term)
    elif args.mode == "gradual":
        print("synthetic phase one", flush=True)
        time.sleep(0.2)
        print("synthetic phase two", flush=True)
        time.sleep(0.2)
        print("synthetic complete", flush=True)
    elif args.mode == "sleep":
        print("synthetic started", flush=True)
        time.sleep(60)
    elif args.mode == "tree":
        print(f"ROOT_PID {os.getpid()}", flush=True)
        subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "child"])
        time.sleep(60)
    elif args.mode == "child":
        print(f"CHILD_PID {os.getpid()}", flush=True)
        subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "leaf"])
        time.sleep(60)
    elif args.mode == "leaf":
        print(f"GRANDCHILD_PID {os.getpid()}", flush=True)
        time.sleep(60)
    elif args.mode == "flood":
        for _ in range(128):
            sys.stdout.buffer.write(b"x" * 65_536)
            sys.stdout.buffer.flush()
        time.sleep(60)
    elif args.mode == "nonzero":
        print("synthetic partial evidence", flush=True)
        raise SystemExit(7)
    elif args.mode == "secrets":
        print("synthetic public evidence", flush=True)
        sys.stdout.write("TEST_ONLY_SPLIT_")
        sys.stdout.flush()
        time.sleep(0.15)
        print("SECRET_91", flush=True)
        sys.stdout.write("passw")
        sys.stdout.flush()
        time.sleep(0.15)
        print("ord: TEST_ONLY_PASSWORD_92", flush=True)
        print("Cookie: session=TEST_ONLY_COOKIE_93", flush=True)
        print("Authorization: Bearer TEST_ONLY_AUTH_94", flush=True)
        print("token=TEST_ONLY_TOKEN_95", flush=True)
        print("https://user:TEST_ONLY_URL_PASSWORD_96@127.0.0.1/", flush=True)
        sys.stdout.write("TEST_ONLY_PENDING_")
        sys.stdout.flush()
    elif args.mode == "multiline-secret":
        print("TEST_ONLY_MULTILINE_FIRST", flush=True)
        time.sleep(0.15)
        print("TEST_ONLY_MULTILINE_SECOND", flush=True)
    elif args.mode == "pending":
        sys.stdout.write("synthetic pending partial evidence")
        sys.stdout.flush()
        time.sleep(60)
    elif args.mode == "literal":
        print(args.value, flush=True)
    else:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
