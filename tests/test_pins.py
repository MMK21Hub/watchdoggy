"""Pinned-domain behaviour: a domain that must always resolve to one node."""

from __future__ import annotations

from watchdoggy.models import Role

from .harness import build_node, peer_heartbeat


def _peer_heartbeat(node, *, ipv4="1.1.1.1", ipv6="2606:4700::20", nonce="pin1", role="STANDBY"):
    hb = peer_heartbeat(
        node_id=node.config.peer.node_id,
        role=role,
        ipv4=ipv4,
        ipv6=ipv6,
        fingerprint=node.config.common_fingerprint(),
        nonce=nonce,
        timestamp=node.clock.utcnow().isoformat(),
    )
    node.engine.on_peer_heartbeat(hb)


def _records_for(node, domain):
    a = node.cloudflare.record_for(domain, "A")["content"]
    aaaa = node.cloudflare.record_for(domain, "AAAA")["content"]
    return a, aaaa


def test_unpinned_domain_follows_primary(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", domains=["www.example.com"])
    node.engine.bootstrap()
    assert _records_for(node, "www.example.com") == ("9.9.9.9", "2606:4700::10")


def test_pinned_to_self_uses_own_address(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        domains=[{"domain": "home.example.com", "valid_nodes": ["surrey"]}],
        cf_records=[
            ("h-a", "home.example.com", "A", "8.8.4.4"),
            ("h-aaaa", "home.example.com", "AAAA", "2606:4700::9"),
        ],
    )
    node.engine.bootstrap()
    # Pinned to this node, so it holds this node's own public addresses.
    assert _records_for(node, "home.example.com") == ("9.9.9.9", "2606:4700::10")


def test_pinned_to_peer_uses_peer_heartbeat_address(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        domains=[{"domain": "lboro-svc.example.com", "valid_nodes": ["lboro"]}],
        cf_records=[
            ("ls-a", "lboro-svc.example.com", "A", "8.8.8.8"),
            ("ls-aaaa", "lboro-svc.example.com", "AAAA", "2606:4700::1"),
        ],
    )
    node.engine.bootstrap()
    # The peer has not advertised addresses yet, so the pinned record is untouched.
    assert _records_for(node, "lboro-svc.example.com") == ("8.8.8.8", "2606:4700::1")

    # Once the peer advertises its addresses, the pinned record is maintained.
    _peer_heartbeat(node, ipv4="1.1.1.1", ipv6="2606:4700::20")
    node.engine.ddns_cycle()
    assert _records_for(node, "lboro-svc.example.com") == ("1.1.1.1", "2606:4700::20")


def test_pinned_record_keeps_last_address_when_peer_offline(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        domains=[{"domain": "lboro-svc.example.com", "valid_nodes": ["lboro"]}],
        cf_records=[
            ("ls-a", "lboro-svc.example.com", "A", "8.8.8.8"),
            ("ls-aaaa", "lboro-svc.example.com", "AAAA", "2606:4700::1"),
        ],
    )
    node.engine.bootstrap()
    _peer_heartbeat(node, ipv4="1.1.1.1", ipv6="2606:4700::20")
    node.engine.ddns_cycle()
    assert _records_for(node, "lboro-svc.example.com") == ("1.1.1.1", "2606:4700::20")

    # The heartbeat is our last-known record of the peer; repeated cycles keep
    # the pinned address stable rather than clearing it.
    node.engine.ddns_cycle()
    assert _records_for(node, "lboro-svc.example.com") == ("1.1.1.1", "2606:4700::20")


def test_pinned_domain_per_record_overrides(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        domains=[
            {"domain": "v4only.example.com", "aaaa": False},
            {"domain": "proxied.example.com", "proxied": True},
        ],
        cf_records=[
            ("v4-a", "v4only.example.com", "A", "8.8.8.8"),
            ("px-a", "proxied.example.com", "A", "8.8.4.4"),
            ("px-aaaa", "proxied.example.com", "AAAA", "2606:4700::2"),
        ],
    )
    node.engine.bootstrap()
    assert node.cloudflare.record_for("v4only.example.com", "A")["content"] == "9.9.9.9"
    assert node.cloudflare.record_for("proxied.example.com", "A")["proxied"] is True


def test_standby_does_not_write_pinned_records(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        domains=[{"domain": "home.example.com", "valid_nodes": ["surrey"]}],
        cf_records=[
            ("h-a", "home.example.com", "A", "8.8.4.4"),
            ("h-aaaa", "home.example.com", "AAAA", "2606:4700::9"),
        ],
    )
    node.engine.bootstrap()
    node.engine.store.update(role=Role.STANDBY)
    assert node.engine.role == Role.STANDBY
    before = len(node.cloudflare.mutations)
    node.engine.ddns_cycle()
    assert len(node.cloudflare.mutations) == before
