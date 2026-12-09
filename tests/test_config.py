from __future__ import annotations

import textwrap

import pytest

from watchdoggy.config import ConfigError, load_config


def _write(tmp_path, body, secrets="cloudflare_token: t\npeer_shared_secret: 0123456789abcdef0123\n"):
    p = tmp_path / "c.yaml"
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    s = tmp_path / "s.yaml"
    s.write_text(secrets, encoding="utf-8")
    return p, s


BASE = """
node:
  id: surrey
  site: Surrey
peer:
  node_id: lboro
  base_url: http://peer
cloudflare:
  zone_id: z1
  records:
    - {zone: example.com, name: www.example.com, type: A}
    - {zone: example.com, name: www.example.com, type: AAAA}
monitoring:
  health_url: https://h.example.com/
ip_discovery:
  ipv4_services: ["https://a/v4", "https://b/v4"]
  ipv6_services: ["https://a/v6", "https://b/v6"]
local:
  internet_check_urls: ["https://i.test"]
"""


def test_loads_and_fingerprint_stable(tmp_path):
    p, s = _write(tmp_path, BASE)
    c, _ = load_config(p, secrets_path=s, environ={})
    assert c.node_id == "surrey"
    assert c.common_fingerprint() == load_config(p, secrets_path=s, environ={})[0].common_fingerprint()
    # Site-specific peer endpoint does not affect the common fingerprint.
    other = BASE.replace("http://peer", "http://different")
    p2, s2 = _write(tmp_path, other)
    assert load_config(p2, secrets_path=s2, environ={})[0].common_fingerprint() == c.common_fingerprint()


def test_fingerprint_changes_with_records(tmp_path):
    p, s = _write(tmp_path, BASE)
    c1, _ = load_config(p, secrets_path=s, environ={})
    changed = BASE.replace("type: A}", "type: A, proxied: true}")
    p2, s2 = _write(tmp_path, changed)
    c2, _ = load_config(p2, secrets_path=s2, environ={})
    assert c1.common_fingerprint() != c2.common_fingerprint()


def test_duplicate_records_rejected(tmp_path):
    dup = BASE.replace(
        "    - {zone: example.com, name: www.example.com, type: AAAA}",
        "    - {zone: example.com, name: www.example.com, type: A}",
    )
    p, s = _write(tmp_path, dup)
    with pytest.raises(ConfigError, match="duplicate"):
        load_config(p, secrets_path=s, environ={})


def test_requires_two_echo_services(tmp_path):
    one = BASE.replace('["https://a/v4", "https://b/v4"]', '["https://a/v4"]')
    p, s = _write(tmp_path, one)
    with pytest.raises(ConfigError, match="at least two"):
        load_config(p, secrets_path=s, environ={})


def test_missing_secret_fails(tmp_path):
    p, s = _write(tmp_path, BASE, secrets="cloudflare_token: t\n")
    with pytest.raises(ConfigError, match="peer shared secret"):
        load_config(p, secrets_path=s, environ={})


def test_env_overrides_secret(tmp_path):
    p, s = _write(tmp_path, BASE, secrets="cloudflare_token: from-file\npeer_shared_secret: 0123456789abcdef0123\n")
    _, sec = load_config(p, secrets_path=s, environ={"CF_API_TOKEN": "from-env"})
    assert sec.cloudflare_token == "from-env"


def test_record_outside_zone_rejected(tmp_path):
    bad = BASE.replace("name: www.example.com, type: A}", "name: www.other.com, type: A}")
    p, s = _write(tmp_path, bad)
    with pytest.raises(ConfigError, match="not inside zone"):
        load_config(p, secrets_path=s, environ={})
