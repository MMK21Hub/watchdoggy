from __future__ import annotations

import textwrap

import pytest

from watchdoggy.config import ConfigError, load_config
from watchdoggy.models import IpFamily

BASE = """
nodes:
  surrey:
    name: Surrey
    fqdn: "surrey.test"
    api: {bind: 100.64.0.1, port: 8787}
    local:
      internet_check_urls: ["https://i.test"]
    state: {db_path: /tmp/surrey.db}
  lboro:
    name: Lboro
    fqdn: "lboro.test"
    api: {bind: 100.64.0.2, port: 8787}
    local:
      internet_check_urls: ["https://i.test"]
    state: {db_path: /tmp/lboro.db}
ddns:
  domains:
    - www.example.com
cloudflare:
  zone_id: example.com
monitoring:
  health_url: https://h.example.com/
ip_discovery:
  ipv4_services: ["https://a/v4", "https://b/v4"]
  ipv6_services: ["https://a/v6", "https://b/v6"]
"""


def _write(tmp_path, body, secrets="cloudflare_token: t\npeer_shared_secret: 0123456789abcdef0123\n"):
    p = tmp_path / "c.yaml"
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    s = tmp_path / "s.yaml"
    s.write_text(secrets, encoding="utf-8")
    return p, s


def _load(tmp_path, body, *, node="surrey", **kw):
    p, s = _write(tmp_path, body)
    return load_config(p, node=node, secrets_path=s, environ={}, **kw)


def test_loads_selected_node(tmp_path):
    c, _ = _load(tmp_path, BASE, node="surrey")
    assert c.node_id == "surrey"
    assert c.name == "Surrey"
    assert c.peer.node_id == "lboro"
    assert c.api.bind == "100.64.0.1"
    assert c.state.db_path.as_posix() == "/tmp/surrey.db"
    # Selecting the other node yields mirrored settings.
    c2, _ = _load(tmp_path, BASE, node="lboro")
    assert c2.node_id == "lboro"
    assert c2.peer.node_id == "surrey"
    assert c2.api.bind == "100.64.0.2"
    assert c2.state.db_path.as_posix() == "/tmp/lboro.db"


def test_loader_supplies_defaults(tmp_path):
    body = """
    nodes:
      surrey:
        fqdn: surrey.test
        local: {internet_check_urls: ["https://i.test"]}
      lboro:
        fqdn: lboro.test
        local: {internet_check_urls: ["https://i.test"]}
    ddns:
      domains: [www.example.com]
    cloudflare:
      zone_id: example.com
    monitoring:
      health_url: https://h.example.com/
    ip_discovery:
      ipv4_services: ["https://a/v4", "https://b/v4"]
      ipv6_services: ["https://a/v6", "https://b/v6"]
    """
    c, _ = _load(tmp_path, body)

    assert c.name == "surrey"
    assert c.api.bind == "127.0.0.1"
    assert c.api.port == 8999
    assert c.state.db_path.as_posix() == "/var/lib/watchdoggy/state.db"
    assert c.peer.node_id == "lboro"
    assert c.peer.base_url == "http://127.0.0.1:8999"
    assert c.peer.heartbeat_interval_seconds == 10
    assert c.peer.request_timeout_seconds == 5
    assert c.peer.max_clock_skew_seconds == 120
    assert c.ddns.a is True
    assert c.ddns.aaaa is True
    assert c.nodes["surrey"].ipv4 is True
    assert c.nodes["surrey"].ipv6 is True
    assert c.required_families == (IpFamily.V4, IpFamily.V6)
    assert c.cloudflare.token_env == "CF_API_TOKEN"
    assert c.cloudflare.ttl_seconds == 60
    assert c.cloudflare.proxied is False
    assert c.cloudflare.api_base_url == "https://api.cloudflare.com/client/v4"
    assert c.cloudflare.max_attempts == 8
    assert c.monitoring.interval_seconds == 30
    assert c.monitoring.failure_window_seconds == 180
    assert c.monitoring.health_expected_status == 200
    assert c.monitoring.http_timeout_seconds == 5
    assert c.monitoring.icmp_timeout_seconds == 2
    assert c.monitoring.inbound_heartbeat_timeout_seconds == 60
    assert c.monitoring.sample_success_logs_every == 20
    assert c.ip_discovery.timeout_seconds == 5
    assert c.local.caddy_health_url == "http://127.0.0.1:2019/metrics"
    assert c.local.caddy_expected_status == 200
    assert c.local.timeout_seconds == 5
    assert c.log_level == "INFO"


def test_fingerprint_identical_across_nodes(tmp_path):
    # Shared file: both nodes must produce the same common fingerprint.
    p, s = _write(tmp_path, BASE)
    a, _ = load_config(p, node="surrey", secrets_path=s, environ={})
    b, _ = load_config(p, node="lboro", secrets_path=s, environ={})
    assert a.common_fingerprint() == b.common_fingerprint()


def test_unknown_node_rejected(tmp_path):
    with pytest.raises(ConfigError, match="not defined under nodes"):
        _load(tmp_path, BASE, node="nowhere")


def test_requires_exactly_two_nodes(tmp_path):
    one = textwrap.dedent(
        """
        nodes:
          surrey:
            fqdn: "surrey.test"
            local: {internet_check_urls: ["https://i.test"]}
        ddns: {domains: [www.example.com]}
        cloudflare: {zone_id: example.com}
        monitoring: {health_url: https://h.example.com/}
        ip_discovery:
          ipv4_services: ["https://a/v4", "https://b/v4"]
          ipv6_services: ["https://a/v6", "https://b/v6"]
        """
    )
    with pytest.raises(ConfigError, match="exactly two nodes"):
        _load(tmp_path, one)


def test_autodetect_by_hostname(tmp_path):
    p, s = _write(tmp_path, BASE)
    c, _ = load_config(p, hostname="lboro.test", secrets_path=s, environ={})
    assert c.node_id == "lboro"


def test_autodetect_ambiguous_refuses(tmp_path):
    ambiguous = BASE.replace('fqdn: "lboro.test"', 'fqdn: "shared.test"').replace(
        'fqdn: "surrey.test"', 'fqdn: "shared.test"'
    )
    p, s = _write(tmp_path, ambiguous)
    with pytest.raises(ConfigError, match="multiple nodes"):
        load_config(p, hostname="shared.test", secrets_path=s, environ={})


def test_autodetect_no_match_refuses(tmp_path):
    p, s = _write(tmp_path, BASE)
    with pytest.raises(ConfigError, match="matches no node"):
        load_config(p, hostname="unknown.host", secrets_path=s, environ={})


def test_domains_derive_both_records_by_default(tmp_path):
    c, _ = _load(tmp_path, BASE)
    assert c.ddns.domains[0].domain == "www.example.com"
    assert {(r.name, r.type) for r in c.cloudflare.records} == {
        ("www.example.com", "A"),
        ("www.example.com", "AAAA"),
    }
    assert all(r.proxied is False and r.valid_nodes is None for r in c.cloudflare.records)


def test_disable_ipv6_globally(tmp_path):
    c, _ = _load(tmp_path, BASE.replace("ddns:", "ddns:\n  aaaa: false"))
    assert [(r.name, r.type) for r in c.cloudflare.records] == [("www.example.com", "A")]


def test_domain_object_overrides(tmp_path):
    body = BASE.replace(
        "  domains:\n    - www.example.com",
        '  domains:\n    - domain: www.example.com\n      proxied: true\n      aaaa: false',
    )
    c, _ = _load(tmp_path, body)
    records = {(r.name, r.type): r.proxied for r in c.cloudflare.records}
    assert records == {("www.example.com", "A"): True}


def test_domain_valid_nodes(tmp_path):
    body = BASE.replace(
        "  domains:\n    - www.example.com",
        '  domains:\n    - domain: www.example.com\n      valid_nodes: [lboro]',
    )
    c, _ = _load(tmp_path, body)
    assert all(r.valid_nodes == ("lboro",) for r in c.cloudflare.records)


def test_valid_nodes_covering_all_nodes_is_unrestricted(tmp_path):
    body = BASE.replace(
        "  domains:\n    - www.example.com",
        '  domains:\n    - domain: www.example.com\n      valid_nodes: [surrey, lboro]',
    )
    c, _ = _load(tmp_path, body)
    assert all(r.valid_nodes is None for r in c.cloudflare.records)


def test_valid_nodes_unknown_node_rejected(tmp_path):
    body = BASE.replace(
        "  domains:\n    - www.example.com",
        '  domains:\n    - domain: www.example.com\n      valid_nodes: [nowhere]',
    )
    with pytest.raises(ConfigError, match="not a configured node"):
        _load(tmp_path, body)


def test_domain_object_both_families_off_rejected(tmp_path):
    body = BASE.replace(
        "  domains:\n    - www.example.com",
        "  domains:\n    - domain: www.example.com\n      a: false\n      aaaa: false",
    )
    with pytest.raises(ConfigError, match="both a and aaaa"):
        _load(tmp_path, body)


def test_duplicate_domains_rejected(tmp_path):
    body = BASE.replace("    - www.example.com", "    - www.example.com\n    - www.example.com")
    with pytest.raises(ConfigError, match="duplicate"):
        _load(tmp_path, body)


def test_empty_domains_rejected(tmp_path):
    body = BASE.replace("  domains:\n    - www.example.com", "  domains: []")
    with pytest.raises(ConfigError, match="non-empty"):
        _load(tmp_path, body)


def test_node_family_capabilities_parsed(tmp_path):
    body = BASE.replace(
        'fqdn: "surrey.test"', 'fqdn: "surrey.test"\n    ipv6: false'
    )
    c, _ = _load(tmp_path, body, node="surrey")
    assert c.nodes["surrey"].ipv4 is True
    assert c.nodes["surrey"].ipv6 is False
    assert c.required_families == (IpFamily.V4,)
    peer, _ = _load(tmp_path, body, node="lboro")
    assert peer.required_families == (IpFamily.V4, IpFamily.V6)


def test_ipv6_only_node_family_capabilities(tmp_path):
    body = BASE.replace(
        'fqdn: "surrey.test"', 'fqdn: "surrey.test"\n    ipv4: false'
    )
    c, _ = _load(tmp_path, body, node="surrey")
    assert c.nodes["surrey"].ipv4 is False
    assert c.required_families == (IpFamily.V6,)


def test_node_both_families_disabled_rejected(tmp_path):
    body = BASE.replace(
        'fqdn: "surrey.test"',
        'fqdn: "surrey.test"\n    ipv4: false\n    ipv6: false',
    )
    with pytest.raises(ConfigError, match="at least one of ipv4 or ipv6"):
        _load(tmp_path, body)


def test_node_family_invalid_bool_rejected(tmp_path):
    body = BASE.replace('fqdn: "surrey.test"', 'fqdn: "surrey.test"\n    ipv6: "no"')
    with pytest.raises(ConfigError, match="ipv6 must be a boolean"):
        _load(tmp_path, body)


def test_fingerprint_includes_node_family_capabilities(tmp_path):
    p, s = _write(tmp_path, BASE)
    base, _ = load_config(p, node="surrey", secrets_path=s, environ={})
    body = BASE.replace(
        'fqdn: "lboro.test"', 'fqdn: "lboro.test"\n    ipv6: false'
    )
    p2, s2 = _write(tmp_path, body)
    a, _ = load_config(p2, node="surrey", secrets_path=s2, environ={})
    b, _ = load_config(p2, node="lboro", secrets_path=s2, environ={})
    assert a.common_fingerprint() == b.common_fingerprint()
    assert a.common_fingerprint() != base.common_fingerprint()


def test_echo_services_omitted_when_no_node_uses_family(tmp_path):
    body = BASE.replace(
        'fqdn: "surrey.test"', 'fqdn: "surrey.test"\n    ipv6: false'
    ).replace(
        'fqdn: "lboro.test"', 'fqdn: "lboro.test"\n    ipv6: false'
    ).replace('  ipv6_services: ["https://a/v6", "https://b/v6"]\n', "")
    c, _ = _load(tmp_path, body)
    assert c.ip_discovery.ipv6_services == ()


def test_echo_services_required_for_any_node_using_family(tmp_path):
    body = BASE.replace(
        '  ipv6_services: ["https://a/v6", "https://b/v6"]', "  ipv6_services: []"
    ).replace(
        'fqdn: "lboro.test"', 'fqdn: "lboro.test"\n    ipv6: false'
    )
    with pytest.raises(ConfigError, match="ipv6_services requires at least two"):
        _load(tmp_path, body)


def test_requires_two_echo_services(tmp_path):
    body = BASE.replace('["https://a/v4", "https://b/v4"]', '["https://a/v4"]')
    with pytest.raises(ConfigError, match="at least two"):
        _load(tmp_path, body)


def test_missing_secret_fails(tmp_path):
    p, s = _write(tmp_path, BASE, secrets="cloudflare_token: t\n")
    with pytest.raises(ConfigError, match="peer shared secret"):
        load_config(p, node="surrey", secrets_path=s, environ={})


def test_env_overrides_secret(tmp_path):
    p, s = _write(tmp_path, BASE, secrets="cloudflare_token: from-file\npeer_shared_secret: 0123456789abcdef0123\n")
    _, sec = load_config(p, node="surrey", secrets_path=s, environ={"CF_API_TOKEN": "from-env"})
    assert sec.cloudflare_token == "from-env"


def test_wildcard_domain_rejected(tmp_path):
    body = BASE.replace("    - www.example.com", "    - '*.example.com'")
    with pytest.raises(ConfigError, match="wildcard"):
        _load(tmp_path, body)


def test_peer_url_override(tmp_path):
    body = BASE.replace(
        "    state: {db_path: /tmp/surrey.db}",
        "    peer_url: http://custom:9000\n    state: {db_path: /tmp/surrey.db}",
    )
    c, _ = _load(tmp_path, body)
    assert c.peer.base_url == "http://custom:9000"


def test_advertise_derives_peer_url(tmp_path):
    body = BASE.replace(
        "    state: {db_path: /tmp/lboro.db}",
        "    advertise: http://100.64.0.2:8787\n    state: {db_path: /tmp/lboro.db}",
    )
    c, _ = _load(tmp_path, body, node="surrey")
    assert c.peer.base_url == "http://100.64.0.2:8787"
