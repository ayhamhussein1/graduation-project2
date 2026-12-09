import pytest

from toolkit.scope import authorize_target, normalize_target


@pytest.mark.parametrize(
    "kind,address,ports",
    [
        ("network", "--script=anything", "80"),
        ("network", "127.0.0.1;whoami", "80"),
        ("network", "localhost", "80"),
        ("network", "127.0.0.1", "1-65535"),
        ("network", "127.0.0.1", "0"),
        ("network", "127.0.0.1", "65536"),
        ("network", "0.0.0.0", "80"),
        ("network", "224.0.0.1", "80"),
        ("network", "127.0.0.1", "1,2,3,4,5,6,7,8,9"),
        ("web", "file:///tmp/file", "80"),
        ("web", "http://user:password@127.0.0.1", "80"),
        ("web", "http://127.0.0.1:8000", "80"),
        ("web", "http://127.0.0.1:0", "80"),
        ("web", "http://127.0.0.1/#outside", "80"),
        ("web", "http://127.0.0.1/?url=http://example.com", "80"),
        ("web", "http://127.0.0.1/%2e%2e/path", "80"),
        ("web", "http://127.0.0.1/../path", "80"),
        ("web", "http://127.0.0.1\\@example.com", "80"),
        ("ssh", "127.0.0.1", "22,23"),
    ],
)
def test_ambiguous_and_out_of_scope_inputs_rejected(kind, address, ports):
    with pytest.raises(ValueError):
        normalize_target(kind, address, ports)


def test_exact_scope_is_required_even_on_loopback():
    candidate = normalize_target("network", "127.0.0.1", "8080")
    with pytest.raises(ValueError, match="allowlist"):
        authorize_target(candidate, [])
    allowed = [{"kind": "network", "address": "127.0.0.1", "ports": "8080"}]
    authorize_target(candidate, allowed)
    for other in (
        normalize_target("network", "127.0.0.2", "8080"),
        normalize_target("network", "127.0.0.1", "8080,8081"),
    ):
        with pytest.raises(ValueError):
            authorize_target(other, allowed)


def test_web_path_port_scheme_and_ip_are_part_of_approval():
    allowed = [{"kind": "web", "address": "http://127.0.0.1:8080/lab", "ports": "8080"}]
    authorize_target(normalize_target("web", "http://127.0.0.1:8080/lab", "8080"), allowed)
    for address in ("https://127.0.0.1:8080/lab", "http://127.0.0.1:8080/else"):
        with pytest.raises(ValueError):
            authorize_target(normalize_target("web", address, "8080"), allowed)
