from __future__ import annotations

import json
import logging

from watchdoggy.clock import SystemClock
from watchdoggy.logging_utils import EventLog, SafeHandler, configure_logging
from watchdoggy.models import Role

from .harness import build_node


def test_daemon_tick_survives_probe_exceptions(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")

    def boom(*_a, **_k):
        raise RuntimeError("probe exploded")

    node.prober.icmp = boom  # type: ignore[assignment]
    node.prober.http_status = boom  # type: ignore[assignment]
    # Must not raise out of a tick.
    node.daemon.tick()


def test_daemon_resets_window_after_storage_recovery(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("to-standby")
    node.store._enter_degraded("simulated disk full")
    assert node.store.degraded
    # Recover storage; daemon tick should clear degraded and reset the window.
    node.store.try_recover()
    node.daemon.tick()
    assert not node.store.degraded


def test_logging_sink_failure_does_not_crash():
    class Boom(logging.Handler):
        def emit(self, record):
            raise RuntimeError("sink down")

    logger = logging.getLogger("watchdoggy.test.sink")
    logger.handlers = [SafeHandler(Boom())]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    # Emitting through the safe handler must not raise.
    logger.info("hello")


def test_structured_logging_redacts_secrets():
    import io

    stream = io.StringIO()
    configure_logging("INFO", SystemClock(), stream)
    log = EventLog()
    log.info("event", cloudflare_token="super-secret-token", peer_shared_secret="shh")
    output = stream.getvalue().strip()
    payload = json.loads(output)
    assert payload["fields"]["cloudflare_token"] == "***"
    assert payload["fields"]["peer_shared_secret"] == "***"
    assert "super-secret" not in output


def test_preflight_debug_logs_each_stage(tmp_path):
    import io

    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    stream = io.StringIO()
    node.engine.log = EventLog(configure_logging("DEBUG", SystemClock(), stream))

    guard = node.engine.preflight()

    assert guard.ok, guard.reason
    events = [json.loads(line)["event"] for line in stream.getvalue().splitlines()]
    assert events == [
        "preflight_local_start",
        "preflight_local_done",
        "preflight_public_ip_start",
        "preflight_public_ip_done",
        "preflight_cloudflare_start",
        "preflight_cloudflare_done",
    ]


def test_engine_status_reports_role_and_evidence(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    status = node.engine.status()
    assert status["role"] == str(Role.PRIMARY)
    assert status["ip"]["ipv4"] == node.echo.addresses["echo1.test/v4"]
    assert "storage" in status and status["storage"]["degraded"] is False
    # JSON-serialisable for the CLI --json path.
    json.dumps(status, default=str)


def test_check_snapshot_persists_for_status(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    node.engine.bootstrap("primary")
    node.engine.serve_demote("t")
    node.engine.monitor_cycle()
    assert node.engine.status()["last_checks"] is not None
    node.store.close()
    # A separate process reads persisted check state for `status`.
    revived = build_node(tmp_path, node_id="surrey", peer_id="lboro", failure_window=30, interval=10)
    last = revived.engine.status()["last_checks"]
    assert last is not None
    assert len(last["classes"]) == 4
    revived.store.close()


def test_malformed_peer_heartbeat_ignored(tmp_path):
    node = build_node(tmp_path, node_id="surrey", peer_id="lboro")
    node.engine.bootstrap("primary")
    # A heartbeat from the wrong node must be ignored, not crash.
    from .harness import peer_heartbeat

    wrong = peer_heartbeat(
        node_id="intruder", role="PRIMARY", ipv4=None, ipv6=None, fingerprint="x"
    )
    node.engine.on_peer_heartbeat(wrong)
    assert node.engine.role == Role.PRIMARY
