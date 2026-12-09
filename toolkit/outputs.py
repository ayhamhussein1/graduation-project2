"""Read a bounded, private structured result separately from the progress log."""

import hashlib
import json
import os
import re
import stat

from toolkit.runner import redact_text


def _redact_json(content, secret_values):
    """Redact values without letting a log-line pattern consume JSON syntax."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate structured output field")
            result[key] = value
        return result

    sensitive = re.compile(
        r"^(?:password|passwd|pwd|secret|authorization|proxy-authorization|cookie|"
        r"set-cookie|(?:access[_-]?|refresh[_-]?)?token|api[_-]?key|session(?:id|_id)?)$",
        re.IGNORECASE,
    )

    def scrub(value, depth=0):
        if depth > 64:
            raise ValueError("Structured output nesting exceeds its limit")
        if isinstance(value, dict):
            return {
                redact_text(key, secret_values): "[REDACTED]"
                if sensitive.fullmatch(key)
                else scrub(item, depth + 1)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [scrub(item, depth + 1) for item in value]
        if isinstance(value, str):
            cleaned = redact_text(value, secret_values)
            normalized = value.replace("\r\n", "\n").replace("\r", "\n")
            # A tool envelope can bind a console string to its original digest.
            # Keep its exact line endings when there was no actual redaction.
            # Real sensitive-content changes remain changes; never rewrite an
            # embedded digest to conceal the resulting integrity mismatch.
            return value if cleaned == normalized else cleaned
        return value

    try:
        value = json.loads(content, object_pairs_hook=unique)
        return json.dumps(scrub(value), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (RecursionError, UnicodeError, TypeError) as exc:
        raise ValueError("Structured JSON output is invalid") from exc


def collect_structured(spec, work_dir):
    path = work_dir / spec.structured_output_name
    if path.is_symlink() or path.resolve().parent != work_dir.resolve():
        raise ValueError("Structured output must be a regular file in the job directory")
    descriptor = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "r+b") as handle:
        metadata = os.fstat(handle.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size > spec.max_output_bytes
        ):
            raise ValueError("Structured output exceeded its file/type bound")
        if os.name == "posix":
            if metadata.st_uid != os.geteuid():
                raise ValueError("Structured output ownership is invalid")
            os.fchmod(handle.fileno(), 0o600)
        content = handle.read(spec.max_output_bytes + 1)
        if len(content) > spec.max_output_bytes:
            raise ValueError("Structured output exceeded its read bound")
        redacted = (
            _redact_json(content, spec.secret_values)
            if path.suffix == ".json"
            else redact_text(content.decode("utf-8"), spec.secret_values).encode("utf-8")
        )
        if len(redacted) > spec.max_output_bytes:
            raise ValueError("Redacted output exceeded its bound")
        # Persist only the explicitly redacted structured copy, using the same
        # verified file descriptor rather than reopening a replaceable path.
        handle.seek(0)
        handle.write(redacted)
        handle.truncate()
    return redacted, {
        "filename": spec.structured_output_name,
        "format": path.suffix.lstrip("."),
        "sha256": hashlib.sha256(redacted).hexdigest(),
        "redacted": True,
        "bytes": len(redacted),
    }
