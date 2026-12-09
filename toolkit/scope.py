"""No network I/O: normalize exact literal-IP services before authorization."""

import ipaddress
import re
from urllib.parse import urlsplit

from toolkit.contracts import TargetSpec


def normalize_target(kind: str, address: str, ports: str) -> TargetSpec:
    if kind not in {"network", "web", "ssh"}:
        raise ValueError("Choose network, web or ssh.")
    if not address or len(address) > 300 or address != address.strip():
        raise ValueError("Enter an exact lab address without surrounding whitespace.")
    if any(ord(c) < 33 or ord(c) > 126 for c in address) or "%" in address or "\\" in address:
        raise ValueError("Encoded, spaced or ambiguous addresses are not allowed.")
    if not re.fullmatch(r"[0-9]{1,5}(,[0-9]{1,5}){0,7}", ports):
        raise ValueError("Use 1 to 8 explicit comma-separated TCP ports, without ranges.")
    port_tuple = tuple(sorted({int(p) for p in ports.split(",")}))
    if not all(1 <= p <= 65535 for p in port_tuple):
        raise ValueError("Ports must be between 1 and 65535.")
    path = ""
    host = address
    if kind == "web":
        try:
            url = urlsplit(address)
            port = url.port if url.port is not None else (443 if url.scheme == "https" else 80)
        except ValueError as exc:
            raise ValueError("Invalid HTTP(S) lab URL.") from exc
        if url.scheme not in {"http", "https"} or not url.hostname:
            raise ValueError("Only absolute HTTP and HTTPS URLs are accepted.")
        if url.username is not None or url.password is not None or url.fragment or url.query:
            raise ValueError("Credentials, fragments and free-form queries are not allowed.")
        if port_tuple != (port,):
            raise ValueError("The web URL and single approved port must agree.")
        if url.path and not re.fullmatch(r"/[A-Za-z0-9_./-]*", url.path):
            raise ValueError("Use a simple exact lab path.")
        if ".." in url.path or "//" in url.path:
            raise ValueError("Ambiguous paths are not allowed.")
        host, path = url.hostname, url.path or "/"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            "Use a literal lab IP; hostnames and command options are disabled."
        ) from exc
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        raise ValueError("This address is not a supported lab host.")
    if kind == "ssh" and len(port_tuple) != 1:
        raise ValueError("SSH requires one approved port.")
    normalized = str(ip)
    if kind == "web":
        host_text = f"[{ip}]" if ip.version == 6 else str(ip)
        normalized = f"{url.scheme}://{host_text}:{port}{path}"
    return TargetSpec(kind, normalized, port_tuple, path)


def authorize_target(target: TargetSpec, allowed: list[dict]) -> None:
    """Exact allowlist membership; private or loopback does not imply consent."""
    for entry in allowed:
        approved = normalize_target(entry["kind"], entry["address"], entry["ports"])
        if target == approved:
            return
    raise ValueError("This exact lab service is not in the operator-approved allowlist.")
