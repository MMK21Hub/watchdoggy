from __future__ import annotations

from watchdoggy.models import Role

from .harness import build_node, peer_heartbeat


def _record_peer_alive(node, *, role: str = "PRIMARY", fingerprint: str | None = None, nonce: str = "n1"):
    hb = peer_heartbeat(
        node_id=node.config.peer.node_id,
        role=role,
        ipv4="8.8.8.8",
        ipv6="2606:4700::20",
        fingerprint=fingerprint or node.config.common_fingerprint(),
        nonce=nonce,
        timestamp=node.clock.utcnow().isoformat(),
    )
    node.engine.on_peer_heartbeat(hb)


# -- Test 1: fresh nodes never write DNS until bootstrap -------------------
def test_fresh_node_never_writes_dns(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    assert node.engine.role == Role.UNINITIALISED
    node.engine.ddns_cycle()
    assert node.cloudflare.mutations == []
    assert node.cloudflare.verify_token_calls == 0


# -- Test 2: only primary DDNS, no writes when records match --------------
def test_bootstrap_then_ddns_writes_once_then_noop(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    result = node.engine.bootstrap("primary")
    assert result.ok, result.message
    assert node.engine.role == Role.PRIMARY
    first_writes = len(node.cloudflare.mutations)
    assert first_writes == 2
    assert node.cloudflare.record_for("www.example.com", "A")["content"] == node.echo.addresses["echo1.test/v4"]

    # A second cycle with unchanged addresses must not mutate.
    node.engine.ddns_cycle()
    assert len(node.cloudflare.mutations) == first_writes


def test_bootstrap_preflights_once_then_reads_back_once(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    result = node.engine.bootstrap("primary")
    assert result.ok, result.message
    # Token verified once; the zone is listed once for preflight and once for
    # the final read-back, with no per-record GETs for the updates.
    assert node.cloudflare.verify_token_calls == 1
    record_gets = [
        url for method, url, _ in node.http.calls
        if method == "GET" and "/dns_records" in url
    ]
    assert len(record_gets) == 2
    assert all("/dns_records/" not in url for url in record_gets)


def test_standby_never_writes_dns(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    # Force back to standby via peer demotion path.
    node.engine.serve_demote("test")
    assert node.engine.role == Role.STANDBY
    before = len(node.cloudflare.mutations)
    node.engine.ddns_cycle()
    assert len(node.cloudflare.mutations) == before


def test_ddns_with_unvalidated_address_changes_nothing(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    before = len(node.cloudflare.mutations)
    node.echo.addresses["echo1.test/v4"] = ""
    node.echo.addresses["echo2.test/v4"] = ""
    verification = node.engine.ddns_cycle()
    assert not verification.verified
    assert len(node.cloudflare.mutations) == before
    # Neither family's records were altered.
    assert node.cloudflare.record_for("www.example.com", "AAAA")["content"] == node.echo.addresses["echo1.test/v6"]


# -- Test 3: any one success resets window --------------------------------
def test_single_recovering_class_resets_window(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=180, interval=30)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    node.prober.icmp_up = False
    node.prober.http_ok = False

    # Fail everything for 170s (just under the window).
    for _ in range(6):
        node.engine.monitor_cycle()
        node.clock.advance(30)
    assert node.engine.role == Role.STANDBY

    # A single successful class (ICMP) resets the whole window.
    _record_peer_alive(node, nonce="recover")
    node.prober.http_ok = True  # HTTP health succeeds this cycle
    node.engine.monitor_cycle()
    node.prober.http_ok = False

    # 170s of continuous failure again: still short of a fresh window.
    for _ in range(6):
        node.clock.advance(30)
        node.engine.monitor_cycle()
    assert node.engine.role == Role.STANDBY

    # Past a fresh full window: takeover now fires.
    node.clock.advance(60)
    node.engine.monitor_cycle()
    assert node.engine.role == Role.PRIMARY


# -- Test 4: four failing classes trigger only after guards pass ----------
def test_full_quorum_triggers_takeover_after_guards(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=180, interval=30)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")

    # The peer was alive earlier (config matches), then went silent.
    _record_peer_alive(node, nonce="before-outage")

    # Make all four remote classes fail.
    node.prober.icmp_up = False
    node.prober.http_ok = False

    # No inbound heartbeat ever means inbound class fails. Outbound peer is unreachable.
    # Every class must fail for the full 180s window; the inbound class only starts
    # failing once the heartbeat ages past the 60s timeout, so allow ~300s.
    node.engine.monitor_cycle()
    assert node.engine.role == Role.STANDBY
    for _ in range(10):
        node.clock.advance(30)
        node.engine.monitor_cycle()

    assert node.engine.role == Role.PRIMARY


def test_takeover_blocked_when_local_check_fails(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    node.prober.icmp_up = False
    node.prober.http_ok = False
    node.prober.local_ok = False  # local Caddy/internet guard fails

    for _ in range(10):
        node.engine.monitor_cycle()
        node.clock.advance(10)
    assert node.engine.role == Role.STANDBY


def test_takeover_blocked_on_config_mismatch(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    node.prober.icmp_up = False
    node.prober.http_ok = False
    _record_peer_alive(node, fingerprint="mismatch-fingerprint")
    # Heartbeat is fresh now, so inbound class succeeds -> no quorum. Force it stale.
    node.heartbeats.last_inbound_monotonic = None

    for _ in range(6):
        node.engine.monitor_cycle()
        node.clock.advance(10)
    # Inbound heartbeat is stale -> all four fail, but fingerprint mismatch blocks.
    assert node.engine.role == Role.STANDBY


# -- Test 5: Tailscale-only or Caddy-only failure not enough --------------
def test_tailscale_only_failure_does_not_trigger(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    # ICMP and HTTP still succeed; only peer heartbeat stale.
    for _ in range(6):
        node.engine.monitor_cycle()
        node.clock.advance(10)
    assert node.engine.role == Role.STANDBY


def test_public_caddy_only_failure_does_not_trigger(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    node.prober.http_ok = False
    _record_peer_alive(node)
    # Keep refreshing inbound heartbeat each cycle so it stays alive.
    for _ in range(6):
        _record_peer_alive(node, nonce=f"n{node.clock.monotonic()}")
        node.engine.monitor_cycle()
        node.clock.advance(10)
    assert node.engine.role == Role.STANDBY


# -- Test 6: degraded storage blocks takeover ----------------------------
def test_degraded_storage_blocks_takeover(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    # Simulate degraded storage.
    node.store._enter_degraded("disk full")
    node.prober.icmp_up = False
    node.prober.http_ok = False
    for _ in range(6):
        node.engine.monitor_cycle()
        node.clock.advance(10)
    assert node.engine.role == Role.STANDBY
    # Manual takeover also blocked.
    result = node.engine.takeover(force=True)
    assert not result.ok


# -- Test 7: partial update resumes forward, including restart -----------
def test_partial_transfer_resumes_after_restart(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    # Fail the AAAA patch so the transfer stops mid-way.
    node.cloudflare.fail_patch_keys.add("www.example.com/AAAA")
    result = node.engine.bootstrap("primary")
    assert not result.ok
    assert node.engine.role == Role.TAKING_OVER
    # A was applied, AAAA not.
    assert node.cloudflare.record_for("www.example.com", "A")["content"] == node.echo.addresses["echo1.test/v4"]
    assert node.cloudflare.record_for("www.example.com", "AAAA")["content"] == "2606:4700::1"

    # "Restart": reopen the store from disk and reconstruct an engine.
    node.store.close()
    revived = build_node(
        tmp_path, node_id="surrey", peer_id="lboro", fake_cloudflare=node.cloudflare
    )
    assert revived.engine.role == Role.TAKING_OVER
    revived.cloudflare.fail_patch_keys.clear()
    resume = revived.engine.resume_transfer()
    assert resume is not None and resume.ok
    assert revived.engine.role == Role.PRIMARY
    assert revived.cloudflare.record_for("www.example.com", "AAAA")["content"] == revived.echo.addresses["echo1.test/v6"]


def test_bootstrap_resumes_incomplete_transfer(tmp_path):
    # Both records must be created; Cloudflare rejects the AAAA create (as it
    # does when a CNAME already occupies the name) after the A was applied.
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", cf_records=[])
    node.cloudflare.fail_create_keys.add("www.example.com/AAAA")
    assert not node.engine.bootstrap("primary").ok
    assert node.engine.role == Role.TAKING_OVER
    assert _has_record(node.cloudflare, "www.example.com", "A")

    # "Restart" and rerun bootstrap, as an operator would.
    node.store.close()
    revived = build_node(
        tmp_path, node_id="surrey", peer_id="lboro", cf_records=[], fake_cloudflare=node.cloudflare
    )
    revived.cloudflare.fail_create_keys.add("www.example.com/AAAA")
    blocked = revived.engine.bootstrap("primary")
    assert not blocked.ok
    assert blocked.message.startswith("bootstrap incomplete:")
    assert revived.engine.role == Role.TAKING_OVER

    revived.cloudflare.fail_create_keys.clear()
    posts_before = len(revived.cloudflare.mutations)
    resumed = revived.engine.bootstrap("primary")
    assert resumed.ok and resumed.message == "bootstrap complete"
    assert revived.engine.role == Role.PRIMARY
    assert revived.engine.state.transition.in_progress is False
    assert revived.cloudflare.record_for("www.example.com", "AAAA")["content"] == "2606:4700::10"
    # Only the pending AAAA was written; the applied A was left alone.
    assert len(revived.cloudflare.mutations) == posts_before + 1


def test_bootstrap_resume_aborts_to_uninitialised_before_mutation(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", cf_records=[])
    node.cloudflare.fail_create_keys.add("www.example.com/A")
    assert not node.engine.bootstrap("primary").ok
    assert node.engine.role == Role.TAKING_OVER
    # Nothing was applied, so Cloudflare being unavailable aborts the transfer.
    node.cloudflare.fail_preflight = True
    assert not node.engine.bootstrap("primary").ok
    assert node.engine.role == Role.UNINITIALISED
    # A fresh bootstrap then works once Cloudflare is reachable again.
    node.cloudflare.fail_preflight = False
    node.cloudflare.fail_create_keys.clear()
    assert node.engine.bootstrap("primary").ok
    assert node.engine.role == Role.PRIMARY


def test_bootstrap_standby_writes_nothing_and_blocks_on_preflight(tmp_path):
    node = build_node(tmp_path, node_id="lboro", peer_id="surrey")
    node.prober.local_ok = False
    blocked = node.engine.bootstrap("standby")
    assert not blocked.ok and blocked.message.startswith("bootstrap blocked: local checks failed")
    assert node.engine.role == Role.UNINITIALISED

    node.prober.local_ok = True
    result = node.engine.bootstrap("standby")
    assert result.ok, result.message
    assert node.engine.role == Role.STANDBY
    assert node.cloudflare.mutations == []
    # The validated addresses were recorded so a later takeover can use them.
    assert node.engine.state.ipv4 == node.echo.addresses["echo1.test/v4"]
    assert node.engine.ddns_cycle().verified is False
    assert node.engine.bootstrap("bogus").ok is False


# -- Test 8: coordinated manual swap demotes first -----------------------
def test_takeover_demotes_peer_first(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")

    calls: list[str] = []

    def demote_handler(method, url, *, headers=None, body=None, timeout=5.0):
        import json

        from watchdoggy.http import HttpResponse

        calls.append("demote")
        return HttpResponse(200, json.dumps({"ok": True, "role": "STANDBY"}).encode())

    node.http.add("http://127.0.0.1:9/v1/control/demote", demote_handler)
    # Avoid the peer-config mismatch guard by recording a matching heartbeat.
    _record_peer_alive(node)
    result = node.engine.takeover()
    assert result.ok, result.message
    assert calls == ["demote"]
    assert node.engine.role == Role.PRIMARY


def test_coordinated_takeover_aborts_if_peer_demote_fails(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    _record_peer_alive(node)
    before = len(node.cloudflare.mutations)
    result = node.engine.takeover()  # peer unreachable at 127.0.0.1:9
    assert not result.ok
    assert node.engine.role == Role.STANDBY
    assert len(node.cloudflare.mutations) == before


# -- Test 9: forced takeover guards still apply --------------------------
def test_forced_takeover_skips_peer_but_keeps_guards(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")

    # Peer fingerprint known and matching, but peer unreachable: forced works.
    _record_peer_alive(node, nonce="known-config")
    result = node.engine.takeover(force=True)
    assert result.ok, result.message
    assert node.engine.role == Role.PRIMARY

    # Now a fresh standby and prove forced still respects the local guard.
    (tmp_path / "n2").mkdir()
    node2 = build_node(tmp_path / "n2", node_id="surrey", peer_id="lboro")
    node2.engine.bootstrap("primary")
    node2.engine.serve_demote("standby")
    _record_peer_alive(node2, nonce="known-config-2")
    node2.prober.local_ok = False  # local Caddy/internet guard fails
    result2 = node2.engine.takeover(force=True)
    assert not result2.ok


def test_forced_takeover_requires_fingerprint_ack_on_mismatch(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    _record_peer_alive(node, fingerprint="different-config")
    result = node.engine.takeover(force=True)
    assert not result.ok
    assert "acknowledge" in result.message.lower()
    result2 = node.engine.takeover(
        force=True, acknowledge_fingerprint=node.config.common_fingerprint()
    )
    assert result2.ok


# -- Test 9b: no automatic failback --------------------------------------
def test_former_primary_does_not_auto_failback(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    # Many cycles with the peer behaving normally must never reclaim.
    _record_peer_alive(node)
    for _ in range(10):
        _record_peer_alive(node, nonce=f"x{node.clock.monotonic()}")
        node.engine.monitor_cycle()
        node.clock.advance(30)
    assert node.engine.role == Role.STANDBY


# -- Test 9c: dual-primary reconciliation --------------------------------
def test_dual_primary_peer_owns_dns_demotes_self(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    assert node.engine.role == Role.PRIMARY
    # Point DNS at the peer's addresses and have the peer claim PRIMARY.
    node.cloudflare.record_for("www.example.com", "A")["content"] = "8.8.8.8"
    node.cloudflare.record_for("www.example.com", "AAAA")["content"] = "2606:4700::20"
    _record_peer_alive(node, role="PRIMARY", nonce="dual1")
    assert node.engine.role == Role.STANDBY


def test_dual_primary_ambiguous_enters_conflict(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.cloudflare.record_for("www.example.com", "A")["content"] = "1.1.1.1"
    node.cloudflare.record_for("www.example.com", "AAAA")["content"] = "2606:4700::99"
    _record_peer_alive(node, role="PRIMARY", nonce="dual2")
    assert node.engine.role == Role.CONFLICT
    # Conflict must not write DNS.
    before = len(node.cloudflare.mutations)
    node.engine.ddns_cycle()
    assert len(node.cloudflare.mutations) == before


def test_cloudflare_preflight_failure_aborts_to_standby(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    assert node.engine.role == Role.STANDBY
    _record_peer_alive(node, nonce="cfg")
    # Cloudflare becomes unreachable before any mutation.
    node.cloudflare.fail_preflight = True
    before = len(node.cloudflare.mutations)
    result = node.engine.takeover(force=True)
    assert not result.ok
    assert node.engine.role == Role.STANDBY
    assert len(node.cloudflare.mutations) == before


def test_restart_resets_failure_window(tmp_path):
    # Long window so a short pre-restart failure streak never triggers takeover.
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=600, interval=10, inbound_timeout=30)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    _record_peer_alive(node, nonce="cfg")
    node.prober.icmp_up = False
    node.prober.http_ok = False
    # Accumulate 150s of continuous failure — under the 600s window.
    for _ in range(15):
        node.engine.monitor_cycle()
        node.clock.advance(10)
    assert node.engine.role == Role.STANDBY
    node.store.close()

    # Restart: the fresh monitor must reset the window and require a fresh 600s.
    revived = build_node(
        tmp_path, node_id="surrey", peer_id="lboro", failure_window=600, interval=10, inbound_timeout=30
    )
    assert revived.engine.role == Role.STANDBY
    revived.prober.icmp_up = False
    revived.prober.http_ok = False
    # A single cycle after restart must not fire, because the window restarted.
    revived.engine.monitor_cycle()
    assert revived.engine.role == Role.STANDBY


def test_conflict_is_inert(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    node.store.update(role=Role.CONFLICT)
    node.prober.icmp_up = False
    node.prober.http_ok = False
    before = len(node.cloudflare.mutations)
    for _ in range(10):
        node.engine.monitor_cycle()
        node.clock.advance(30)
    assert node.engine.role == Role.CONFLICT
    assert len(node.cloudflare.mutations) == before


# -- Test 10: per-node address-family capabilities ------------------------
def _has_record(cf, name: str, rtype: str) -> bool:
    return any(r["name"] == name and r["type"] == rtype for r in cf.records.values())


def test_v4_only_node_bootstrap_deletes_aaaa(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        node_families={"surrey": {"ipv6": False}},
    )
    guard = node.engine.preflight()
    assert guard.ok, guard.reason
    assert guard.observation is not None and guard.observation.ipv6 is None
    result = node.engine.bootstrap("primary")
    assert result.ok, result.message
    assert node.engine.role == Role.PRIMARY
    assert node.cloudflare.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    assert not _has_record(node.cloudflare, "www.example.com", "AAAA")
    state = node.store.load()
    assert state.ipv4 == "9.9.9.9"
    assert state.ipv6 is None

    mutations = len(node.cloudflare.mutations)
    verification = node.engine.ddns_cycle()
    assert verification.verified
    assert len(node.cloudflare.mutations) == mutations


def test_v4_only_preflight_ok_when_aaaa_record_missing(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        node_families={"surrey": {"ipv6": False}},
        cf_records=[("r-a", "www.example.com", "A", "8.8.8.8")],
    )
    guard = node.engine.preflight()
    assert guard.ok, guard.reason
    result = node.engine.bootstrap("primary")
    assert result.ok, result.message
    assert node.cloudflare.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    assert not _has_record(node.cloudflare, "www.example.com", "AAAA")


def test_ipv6_only_node_bootstrap_deletes_a(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        node_families={"surrey": {"ipv4": False}},
    )
    guard = node.engine.preflight()
    assert guard.ok, guard.reason
    assert guard.observation is not None and guard.observation.ipv4 is None
    result = node.engine.bootstrap("primary")
    assert result.ok, result.message
    assert node.engine.role == Role.PRIMARY
    assert not _has_record(node.cloudflare, "www.example.com", "A")
    assert (
        node.cloudflare.record_for("www.example.com", "AAAA")["content"]
        == "2606:4700::10"
    )
    state = node.store.load()
    assert state.ipv4 is None
    assert state.ipv6 == "2606:4700::10"


def test_transient_ipv6_failure_does_not_delete_aaaa(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    before = len(node.cloudflare.mutations)
    node.echo.addresses["echo1.test/v4"] = "9.9.9.10"
    node.echo.addresses["echo2.test/v4"] = "9.9.9.10"
    node.echo.addresses["echo1.test/v6"] = ""
    node.echo.addresses["echo2.test/v6"] = ""
    verification = node.engine.ddns_cycle()
    assert not verification.verified
    assert len(node.cloudflare.mutations) == before
    assert node.cloudflare.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    assert (
        node.cloudflare.record_for("www.example.com", "AAAA")["content"]
        == "2606:4700::10"
    )


def test_v4_only_transfer_delete_resumes_after_restart(tmp_path):
    node = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        node_families={"surrey": {"ipv6": False}},
    )
    node.cloudflare.fail_delete_keys.add("www.example.com/AAAA")
    result = node.engine.bootstrap("primary")
    assert not result.ok
    assert node.engine.role == Role.TAKING_OVER
    assert node.cloudflare.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    assert _has_record(node.cloudflare, "www.example.com", "AAAA")

    node.store.close()
    revived = build_node(
        tmp_path,
        node_id="surrey",
        peer_id="lboro",
        node_families={"surrey": {"ipv6": False}},
        fake_cloudflare=node.cloudflare,
    )
    assert revived.engine.role == Role.TAKING_OVER
    revived.cloudflare.fail_delete_keys.clear()
    resume = revived.engine.resume_transfer()
    assert resume is not None and resume.ok
    assert revived.engine.role == Role.PRIMARY
    assert not _has_record(revived.cloudflare, "www.example.com", "AAAA")
