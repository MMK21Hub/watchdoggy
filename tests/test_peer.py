from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from watchdoggy.clock import ManualClock, SystemClock
from watchdoggy.http import UrllibHttpClient
from watchdoggy.logging_utils import EventLog, configure_logging
from watchdoggy.models import PeerHeartbeat
from watchdoggy.peer import (
    PeerAuthError,
    PeerClient,
    PeerServer,
    PeerServerState,
    ReplayCache,
    sign,
)
from watchdoggy.util import nonce as make_nonce

SECRET = "0123456789abcdef0123456789abcdef"


class _Peer:
    def __init__(self) -> None:
        self.received: list[PeerHeartbeat] = []
        self.demotes: list[str] = []
        self.heartbeat = PeerHeartbeat(
            node_id="lboro",
            role="PRIMARY",
            ipv4="9.9.9.9",
            ipv6="2606:4700::1",
            common_fingerprint="fp",
            timestamp=SystemClock().utcnow().isoformat(),
            sequence=1,
            nonce="server-hb",
        )

    def state(self, clock) -> PeerServerState:
        return PeerServerState(
            local_heartbeat=lambda: self.heartbeat,
            local_status=lambda: {"role": "STANDBY", "node_id": "surrey"},
            on_heartbeat=self.received.append,
            on_demote=lambda reason: (self.demotes.append(reason) or {"role": "STANDBY", "changed": True}),
            peer_node_id="surrey",
            secret=SECRET,
            replay_cache=ReplayCache(max_skew_seconds=300),
            clock=clock,
            log=EventLog(configure_logging("CRITICAL")),
        )


@pytest.fixture
def peer_server():
    clock = SystemClock()
    peer = _Peer()
    server = PeerServer(peer.state(clock), "127.0.0.1", 0)
    server.start()
    yield peer, server, clock
    server.stop()


def _client(port: int, clock, *, secret: str = SECRET) -> PeerClient:
    return PeerClient(
        UrllibHttpClient(),
        base_url=f"http://127.0.0.1:{port}",
        node_id="surrey",
        secret=secret,
        timeout=2,
        clock=clock,
    )


def test_heartbeat_roundtrip(peer_server):
    peer, server, clock = peer_server
    client = _client(server.port, clock)
    hb = client.fetch_heartbeat()
    assert hb.node_id == "lboro"
    assert hb.role == "PRIMARY"


def test_send_heartbeat_is_recorded(peer_server):
    peer, server, clock = peer_server
    client = _client(server.port, clock)
    sent = PeerHeartbeat(
        node_id="surrey",
        role="STANDBY",
        ipv4="8.8.8.8",
        ipv6="2606:4700::10",
        common_fingerprint="fp",
        timestamp=clock.utcnow().isoformat(),
        sequence=2,
        nonce="client-nonce",
    )
    ack = client.send_heartbeat(sent)
    assert ack["ok"] is True
    assert peer.received and peer.received[0].node_id == "surrey"


def test_demote_control_roundtrip(peer_server):
    peer, server, clock = peer_server
    client = _client(server.port, clock)
    ack = client.request_demote("test")
    assert ack["role"] == "STANDBY"
    assert peer.demotes == ["test"]


def test_wrong_secret_rejected(peer_server):
    peer, server, clock = peer_server
    client = _client(server.port, clock, secret="wrong-secret-wrong-secret")
    with pytest.raises(PeerAuthError):
        client.fetch_heartbeat()


def test_replayed_nonce_rejected():
    from watchdoggy.peer import canonical_request

    clock = ManualClock()
    cache = ReplayCache(max_skew_seconds=300)
    ts = clock.utcnow().isoformat()
    cache.check_and_store("nonce-1", ts, clock)
    with pytest.raises(PeerAuthError, match="replay"):
        cache.check_and_store("nonce-1", ts, clock)


def test_stale_timestamp_rejected():
    clock = ManualClock()
    cache = ReplayCache(max_skew_seconds=10)
    from watchdoggy.clock import utc_iso
    from datetime import timedelta

    old = utc_iso(clock.utcnow() - timedelta(seconds=1000))
    with pytest.raises(PeerAuthError, match="skew"):
        cache.check_and_store("n", old, clock)


def test_unsigned_request_rejected(peer_server):
    peer, server, clock = peer_server
    req = urllib.request.Request(f"http://127.0.0.1:{server.port}/v1/heartbeat", method="GET")
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=2)
    assert exc.value.code == 401


def test_malformed_heartbeat_body_rejected(peer_server):
    peer, server, clock = peer_server
    body = json.dumps({"node_id": "surrey"}).encode()
    ts = clock.utcnow().isoformat()
    n = make_nonce()
    sig = sign(SECRET, "POST", "/v1/heartbeat", ts, n, body)
    req = urllib.request.Request(
        f"http://127.0.0.1:{server.port}/v1/heartbeat",
        data=body,
        method="POST",
        headers={
            "X-Watchdoggy-Node": "surrey",
            "X-Watchdoggy-Timestamp": ts,
            "X-Watchdoggy-Nonce": n,
            "X-Watchdoggy-Signature": sig,
            "Content-Type": "application/json",
        },
    )
    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(req, timeout=2)
    assert exc.value.code == 400


def test_unknown_route_404(peer_server):
    peer, server, clock = peer_server
    with pytest.raises(urllib.error.HTTPError) as exc:
        _raw_get(server.port, "/v1/nope", clock)
    assert exc.value.code == 404


def _raw_get(port: int, path: str, clock):
    body = b""
    ts = clock.utcnow().isoformat()
    n = make_nonce()
    sig = sign(SECRET, "GET", path, ts, n, body)
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        method="GET",
        headers={
            "X-Watchdoggy-Node": "surrey",
            "X-Watchdoggy-Timestamp": ts,
            "X-Watchdoggy-Nonce": n,
            "X-Watchdoggy-Signature": sig,
        },
    )
    with urllib.request.urlopen(req, timeout=2) as resp:
        return resp.status
