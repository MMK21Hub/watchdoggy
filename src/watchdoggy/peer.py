from __future__ import annotations

import hashlib
import hmac
import json
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self
from urllib.parse import urlsplit

from .clock import Clock, parse_utc
from .http import HttpClient, HttpError
from .logging_utils import EventLog
from .models import PeerHeartbeat
from .util import nonce as make_nonce

SIGNATURE_HEADER = "X-Watchdoggy-Signature"
NODE_HEADER = "X-Watchdoggy-Node"
TIMESTAMP_HEADER = "X-Watchdoggy-Timestamp"
NONCE_HEADER = "X-Watchdoggy-Nonce"


class PeerAuthError(Exception):
    pass


def canonical_request(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    digest = hashlib.sha256(body or b"").hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp}\n{nonce}\n{digest}".encode()


def sign(secret: str, method: str, path: str, timestamp: str, nonce: str, body: bytes) -> str:
    return hmac.new(
        secret.encode(), canonical_request(method, path, timestamp, nonce, body), hashlib.sha256
    ).hexdigest()


@dataclass
class ReplayCache:
    max_skew_seconds: float = 120.0
    _seen: dict[str, float] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def check_and_store(self, nonce: str, timestamp: str, clock: Clock) -> None:
        try:
            request_time = parse_utc(timestamp)
        except ValueError as exc:
            raise PeerAuthError(f"invalid timestamp {timestamp!r}") from exc
        now = clock.utcnow()
        skew = abs((now - request_time).total_seconds())
        if skew > self.max_skew_seconds:
            raise PeerAuthError(f"timestamp outside allowed skew ({skew:.0f}s)")
        now_mono = clock.monotonic()
        with self._lock:
            self._prune(now_mono)
            if nonce in self._seen:
                raise PeerAuthError("replayed nonce")
            self._seen[nonce] = now_mono

    def _prune(self, now_mono: float) -> None:
        horizon = now_mono - max(self.max_skew_seconds * 2, 300.0)
        stale = [key for key, seen in self._seen.items() if seen < horizon]
        for key in stale:
            del self._seen[key]


class PeerClient:
    """Signed peer client with bounded timeouts."""

    def __init__(
        self,
        client: HttpClient,
        *,
        base_url: str,
        node_id: str,
        secret: str,
        timeout: float,
        clock: Clock,
        log: EventLog | None = None,
    ) -> None:
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._node_id = node_id
        self._secret = secret
        self._timeout = timeout
        self._clock = clock
        self._log = log or EventLog()

    def _request(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
        payload = json.dumps(body or {}, sort_keys=True).encode() if method != "GET" else b""
        timestamp = self._clock.utcnow().isoformat(timespec="milliseconds").replace("+00:00", "Z")
        nonce = make_nonce()
        signature = sign(self._secret, method, path, timestamp, nonce, payload)
        headers = {
            NODE_HEADER: self._node_id,
            TIMESTAMP_HEADER: timestamp,
            NONCE_HEADER: nonce,
            SIGNATURE_HEADER: signature,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            resp = self._client.request(
                method, f"{self._base_url}{path}", headers=headers, body=payload or None, timeout=self._timeout
            )
        except HttpError as exc:
            raise PeerAuthError(f"peer request {path} failed: {exc}") from exc
        if resp.status == 401:
            raise PeerAuthError(f"peer rejected authentication for {path}")
        if resp.status < 200 or resp.status >= 300:
            raise PeerAuthError(f"peer {path} returned HTTP {resp.status}")
        try:
            return resp.json()
        except HttpError as exc:
            raise PeerAuthError(f"peer {path} returned invalid JSON") from exc

    def fetch_heartbeat(self) -> PeerHeartbeat:
        return PeerHeartbeat.from_mapping(self._request("GET", "/v1/heartbeat"))

    def send_heartbeat(self, heartbeat: PeerHeartbeat) -> dict[str, Any]:
        result = self._request("POST", "/v1/heartbeat", heartbeat.to_json())
        if not isinstance(result, dict):
            raise PeerAuthError("peer heartbeat acknowledgement malformed")
        return result

    def request_demote(self, reason: str) -> dict[str, Any]:
        result = self._request("POST", "/v1/control/demote", {"reason": reason})
        if not isinstance(result, dict):
            raise PeerAuthError("peer demote acknowledgement malformed")
        return result

    def fetch_status(self) -> dict[str, Any]:
        result = self._request("GET", "/v1/status")
        if not isinstance(result, dict):
            raise PeerAuthError("peer status malformed")
        return result


@dataclass
class PeerServerState:
    local_heartbeat: Callable[[], PeerHeartbeat]
    local_status: Callable[[], dict[str, Any]]
    on_heartbeat: Callable[[PeerHeartbeat], None]
    on_demote: Callable[[str], dict[str, Any]]
    peer_node_id: str
    secret: str
    replay_cache: ReplayCache
    clock: Clock
    log: EventLog = field(default_factory=EventLog)


class _Handler(BaseHTTPRequestHandler):
    server_version = "watchdoggy-peer/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        pass

    @property
    def state(self) -> PeerServerState:
        return self.server.state  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        raw = json.dumps(payload, sort_keys=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        # Do not keep connections alive across requests: a stopped server must
        # stop serving, and pooling clients would otherwise ride an existing
        # handler thread indefinitely.
        self.send_header("Connection", "close")
        self.close_connection = True
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        if length > 64 * 1024:
            raise PeerAuthError("request body too large")
        return self.rfile.read(length)

    def _authenticate(self, method: str, path: str, body: bytes) -> None:
        node = self.headers.get(NODE_HEADER, "")
        timestamp = self.headers.get(TIMESTAMP_HEADER, "")
        nonce = self.headers.get(NONCE_HEADER, "")
        signature = self.headers.get(SIGNATURE_HEADER, "")
        if not all((node, timestamp, nonce, signature)):
            raise PeerAuthError("missing authentication headers")
        if node != self.state.peer_node_id:
            raise PeerAuthError(f"unknown peer node {node!r}")
        expected = sign(self.state.secret, method, path, timestamp, nonce, body)
        if not hmac.compare_digest(expected, signature):
            raise PeerAuthError("invalid signature")
        self.state.replay_cache.check_and_store(nonce, timestamp, self.state.clock)

    def _dispatch(self, method: str) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            body = self._read_body()
        except PeerAuthError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        try:
            self._authenticate(method, path, body)
        except PeerAuthError as exc:
            self.state.log.warning("peer_auth_rejected", path=path, reason=str(exc))
            self._send_json(401, {"error": "unauthorized"})
            return

        try:
            self._route(method, path, body)
        except (PeerAuthError, json.JSONDecodeError, ValueError, TypeError) as exc:
            self._send_json(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - never crash the handler thread
            self.state.log.error("peer_handler_error", path=path, error=str(exc))
            self._send_json(500, {"error": "internal error"})

    def _route(self, method: str, path: str, body: bytes) -> None:
        if path == "/v1/heartbeat" and method == "GET":
            self._send_json(200, self.state.local_heartbeat().to_json())
            return
        if path == "/v1/heartbeat" and method == "POST":
            heartbeat = PeerHeartbeat.from_mapping(json.loads(body or b"{}"))
            if heartbeat.node_id != self.state.peer_node_id:
                raise PeerAuthError("heartbeat node_id mismatch")
            self.state.on_heartbeat(heartbeat)
            self._send_json(200, {"ok": True, "role": self.state.local_status().get("role")})
            return
        if path == "/v1/control/demote" and method == "POST":
            payload = json.loads(body or b"{}")
            reason = str(payload.get("reason", "")).strip() or "peer requested demotion"
            result = self.state.on_demote(reason)
            self._send_json(200, {"ok": True, **result})
            return
        if path == "/v1/status" and method == "GET":
            self._send_json(200, self.state.local_status())
            return
        self._send_json(404, {"error": "not found"})


class PeerServer:
    """Threaded HTTP peer API. Intended to bind only to the Tailscale address."""

    def __init__(self, state: PeerServerState, bind: str, port: int) -> None:
        self._server = ThreadingHTTPServer((bind, port), _Handler)
        self._server.state = state  # type: ignore[attr-defined]
        self._server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, name="peer-api", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()
