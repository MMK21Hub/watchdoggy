"""End-to-end two-node tests against real loopback peer servers."""

from __future__ import annotations

from watchdoggy.models import Role

from .cluster import build_cluster


def test_bootstrap_primary_writes_dual_stack(tmp_path):
    cluster = build_cluster(tmp_path)
    try:
        surrey = cluster.nodes["surrey"]
        result = surrey.engine.bootstrap("primary")
        assert result.ok, result.message
        assert surrey.engine.role == Role.PRIMARY
        cf = cluster.world.cloudflare
        assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"
        assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::10"
        # Standby stays inert.
        assert cluster.nodes["lboro"].engine.role == Role.UNINITIALISED
    finally:
        cluster.close()


def test_startup_race_never_selects_primary_automatically(tmp_path):
    cluster = build_cluster(tmp_path, failure_window=30, interval=10)
    try:
        for _ in range(10):
            cluster.tick_all(advance=10)
        assert cluster.nodes["surrey"].engine.role == Role.UNINITIALISED
        assert cluster.nodes["lboro"].engine.role == Role.UNINITIALISED
        assert cluster.world.cloudflare.mutations == []
    finally:
        cluster.close()


def test_bootstrap_standby_first_then_primary(tmp_path):
    """Either node may be bootstrapped first; order does not matter."""
    cluster = build_cluster(tmp_path, failure_window=60, interval=10, inbound_timeout=30)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        # The standby is designated before any primary exists.
        assert lboro.engine.bootstrap("standby").ok
        assert lboro.engine.role == Role.STANDBY
        assert cluster.world.cloudflare.mutations == []

        assert surrey.engine.bootstrap("primary").ok
        cluster.tick_all(advance=10)

        # The standby monitors the primary and takes over when it disappears.
        surrey.peer_server.stop()
        cluster.world.down.add("surrey")
        cluster.world.probers["lboro"].icmp_down_addresses.update({"9.9.9.9", "2606:4700::10"})
        for _ in range(20):
            lboro.daemon.tick()
            cluster.clock.advance(10)
        assert lboro.engine.role == Role.PRIMARY
        assert cluster.world.cloudflare.record_for("www.example.com", "A")["content"] == "1.1.1.1"
    finally:
        cluster.close()


def test_bootstrap_rejects_non_uninitialised_node(tmp_path):
    cluster = build_cluster(tmp_path)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        assert surrey.engine.bootstrap("primary").ok
        assert surrey.engine.bootstrap("standby").message.startswith(
            "bootstrap requires UNINITIALISED state, currently PRIMARY"
        )
        assert surrey.engine.role == Role.PRIMARY
        assert lboro.engine.bootstrap("standby").ok
        again = lboro.engine.bootstrap("standby")
        assert not again.ok and "currently STANDBY" in again.message
    finally:
        cluster.close()


def test_two_nodes_exchange_heartbeats(tmp_path):
    cluster = build_cluster(tmp_path)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        surrey.engine.bootstrap("primary")
        cluster.tick_all()
        # After a tick, each node has received the other's heartbeat.
        assert surrey.heartbeats.view.heartbeat is not None
        assert lboro.heartbeats.view.heartbeat is not None
        assert lboro.heartbeats.view.heartbeat.role == "PRIMARY"
    finally:
        cluster.close()


def test_coordinated_manual_takeover_over_loopback(tmp_path):
    cluster = build_cluster(tmp_path)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        assert surrey.engine.bootstrap("primary").ok
        # Operator designates Lboro as the standby (not inferred from a race).
        assert lboro.engine.bootstrap("standby").ok
        cluster.tick_all()  # exchange heartbeats so config fingerprints match

        result = lboro.engine.takeover()
        assert result.ok, result.message
        assert lboro.engine.role == Role.PRIMARY
        # Surrey was demoted first and no longer owns DDNS.
        assert surrey.engine.role == Role.STANDBY
        # Records now point at Lboro addresses.
        cf = cluster.world.cloudflare
        assert cf.record_for("www.example.com", "A")["content"] == "1.1.1.1"
        assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::20"
    finally:
        cluster.close()


def _has_record(cf, name: str, rtype: str) -> bool:
    return any(r["name"] == name and r["type"] == rtype for r in cf.records.values())


def test_mixed_stack_failover_removes_and_recreates_aaaa(tmp_path):
    cluster = build_cluster(
        tmp_path, node_families={"lboro": {"ipv6": False}}
    )
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        assert surrey.engine.bootstrap("primary").ok
        cf = cluster.world.cloudflare
        assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"
        assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::10"

        assert lboro.engine.bootstrap("standby").ok
        cluster.tick_all()
        result = lboro.engine.takeover()
        assert result.ok, result.message
        assert lboro.engine.role == Role.PRIMARY
        assert cf.record_for("www.example.com", "A")["content"] == "1.1.1.1"
        assert not _has_record(cf, "www.example.com", "AAAA")

        cluster.tick_all()
        result = surrey.engine.failback()
        assert result.ok, result.message
        assert surrey.engine.role == Role.PRIMARY
        assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"
        assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::10"
    finally:
        cluster.close()


def test_failback_is_a_manual_coordinated_transfer(tmp_path):
    cluster = build_cluster(tmp_path)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        assert surrey.engine.bootstrap("primary").ok
        assert lboro.engine.bootstrap("standby").ok
        cluster.tick_all()
        assert lboro.engine.takeover().ok
        assert surrey.engine.role == Role.STANDBY
        cluster.tick_all()

        # Failback runs on Surrey (the destination) and swaps primacy back.
        result = surrey.engine.failback()
        assert result.ok, result.message
        assert surrey.engine.role == Role.PRIMARY
        assert lboro.engine.role == Role.STANDBY
        cf = cluster.world.cloudflare
        assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    finally:
        cluster.close()


def test_automatic_takeover_when_primary_disappears(tmp_path):
    cluster = build_cluster(tmp_path, failure_window=60, interval=10, inbound_timeout=30)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        assert surrey.engine.bootstrap("primary").ok
        cluster.tick_all()  # lboro learns surrey's config fingerprint
        assert lboro.engine.role == Role.UNINITIALISED

        # Manually bring lboro to STANDBY (operator promotes standby, not primary).
        assert lboro.engine.bootstrap("standby").ok
        # Surrey is fully gone: its peer server and outbound heartbeats stop,
        # and the public paths to it fail. Only Lboro keeps ticking.
        surrey.peer_server.stop()
        cluster.world.down.add("surrey")
        cluster.world.probers["lboro"].icmp_down_addresses.update({"9.9.9.9", "2606:4700::10"})

        for _ in range(20):
            lboro.daemon.tick()
            cluster.clock.advance(10)

        assert lboro.engine.role == Role.PRIMARY
        cf = cluster.world.cloudflare
        assert cf.record_for("www.example.com", "A")["content"] == "1.1.1.1"
    finally:
        cluster.close()


def test_no_automatic_failback_after_recovery(tmp_path):
    cluster = build_cluster(tmp_path, failure_window=60, interval=10, inbound_timeout=30)
    try:
        surrey = cluster.nodes["surrey"]
        lboro = cluster.nodes["lboro"]
        assert surrey.engine.bootstrap("primary").ok
        cluster.tick_all()
        assert lboro.engine.bootstrap("standby").ok
        surrey.peer_server.stop()
        cluster.world.down.add("surrey")
        cluster.world.probers["lboro"].icmp_down_addresses.update({"9.9.9.9", "2606:4700::10"})
        for _ in range(20):
            lboro.daemon.tick()
            cluster.clock.advance(10)
        assert lboro.engine.role == Role.PRIMARY

        # Surrey "comes back": bring its probes back, but it must not reclaim.
        cluster.world.down.discard("surrey")
        cluster.world.probers["lboro"].icmp_down_addresses.clear()
        for _ in range(20):
            lboro.daemon.tick()
            cluster.clock.advance(10)
        assert lboro.engine.role == Role.PRIMARY
        assert surrey.engine.role in (Role.STANDBY, Role.PRIMARY)
    finally:
        cluster.close()
