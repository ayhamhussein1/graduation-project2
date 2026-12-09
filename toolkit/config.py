"""Private instance configuration. Setup is explicit and never embeds a password."""

import json
import os
import secrets
from pathlib import Path

from toolkit.scope import normalize_target

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def instance_directory(test_config=None):
    configured = (test_config or {}).get("INSTANCE_PATH") or os.environ.get("TOOLKIT_INSTANCE_PATH")
    return Path(configured or PROJECT_ROOT / "instance").expanduser().resolve()


def write_private_json(path, data):
    """Exclusive creation avoids replacing an existing installation."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with os.fdopen(
        os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8"
    ) as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")


def initialize_config(directory):
    path = directory / "config.json"
    if not path.exists():
        write_private_json(path, {"secret_key": secrets.token_hex(32), "allowed_targets": []})
    return path


def load_config(directory):
    path = directory / "config.json"
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as handle:
        config = json.load(handle)
    if not isinstance(config.get("secret_key"), str) or len(config["secret_key"]) < 32:
        raise ValueError("Invalid local configuration; use the setup command.")
    if not isinstance(config.get("allowed_targets", []), list):
        raise ValueError("allowed_targets must be a list of explicitly approved lab services.")
    if config.get("builtin_lab") not in {
        None,
        "nmap-loopback-v1",
        "nmap-nikto-loopback-v1",
        "web-sql-loopback-v1",
        "four-tool-loopback-v1",
    }:
        raise ValueError("Unsupported built-in laboratory configuration.")
    for entry in config.get("allowed_targets", []):
        if not isinstance(entry, dict) or set(entry) != {"kind", "address", "ports"}:
            raise ValueError("Each approved service needs only kind, address and ports.")
        if not all(isinstance(value, str) for value in entry.values()):
            raise ValueError("Approved service fields must be strings.")
        normalize_target(entry["kind"], entry["address"], entry["ports"])
    return config
