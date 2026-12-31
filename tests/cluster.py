"""Two-node loopback integration harness.

Runs two real `Engine`s (with real peer servers and real HTTP clients on
loopback) against a shared fake Cloudflare API and fake IP/health endpoints,
so bootstrap, takeover, failback and conflict flows are exercised end to end.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from watchdoggy.clock import ManualClock
from watchdoggy.config import Config, Secrets, load_config
from watchdoggy.daemon import Daemon
from watchdoggy.engine import Engine
from watchdoggy.ipdiscovery import IpDiscovery
from watchdoggy.logging_utils import EventLog, configure_logging
from watchdoggy.monitor import HeartbeatTracker, RemoteMonitor
from watchdoggy.peer import PeerClient, PeerServer, PeerServerState, ReplayCache
from watchdoggy.probes import LocalChecker
from watchdoggy.state import StateStore

from .conftest import CF_TOKEN, write_config
from .fakes import FakeCloudflare, FakeEcho, RoutingHttpClient


class SharedWorld:
    """Shared fake upstreams for both nodes."""

    def __init__(self) -> None:
        self.cloudflare = FakeCloudflare(zone_id="example.com")
        self.cloudflare.add_record("r-a", "www.example.com", "A", "8.8.8.8")
        self.cloudflare.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1")
        self.probers: dict[str, ClusterProber] = {}
        self.down: set[str] = set()

    def http_for(self, node_id: str) -> RoutingHttpClient:
        from watchdoggy.http import UrllibHttpClient

        http = RoutingHttpClient(fallback=UrllibHttpClient())
        ipv4 = "9.9.9.9" if node_id == "surrey" else "1.1.1.1"
        ipv6 = "2606:4700::10" if node_id == "surrey" else "2606:4700::20"

        echo = FakeEcho(
            addresses={
                "echo1.test/v4": ipv4,
                "echo2.test/v4": ipv4,
                "echo1.test/v6": ipv6,
                "echo2.test/v6": ipv6,
            }
        )
        # The public health URL reaches the *peer's* Caddy in each node's probe.
        peer_id = "lboro" if node_id == "surrey" else "surrey"
        http.add("https://echo1.test", echo.handler)
        http.add("https://echo2.test", echo.handler)

        def health_handler(*_a, **_k):
            return _resp(200 if peer_id not in self.down else 503)

        http.add("https://health.example.com", health_handler)
        http.add("https://caddy.local", lambda *a, **k: _resp(200 if node_id not in self.down else 503))
        http.add("https://internet.test", lambda *a, **k: _resp(200))
        http.add("https://api.cloudflare.test", self.cloudflare.handler)
        return http

    def prober_for(self, node_id: str, http: RoutingHttpClient) -> ClusterProber:
        prober = ClusterProber(http=http)
        self.probers[node_id] = prober
        return prober


def _resp(status: int):
    from watchdoggy.http import HttpResponse

    return HttpResponse(status, b"ok")


@dataclass
class ClusterProber:
    """Delegates HTTP to the routing client; ICMP honours down-addresses."""

    http: RoutingHttpClient
    icmp_down_addresses: set[str] = field(default_factory=set)
    icmp_up: bool = True
    icmp_calls: int = 0

    def icmp(self, address: str, *, timeout: float) -> bool:
        self.icmp_calls += 1
        if address in self.icmp_down_addresses:
            return False
        return self.icmp_up

    def http_status(self, url: str, *, expected_status: int, timeout: float) -> tuple[bool, str]:
        from watchdoggy.http import HttpError

        try:
            resp = self.http.request("GET", url, headers={"Accept": "*/*"}, timeout=timeout)
        except HttpError as exc:
            return False, str(exc)
        if resp.status == expected_status:
            return True, f"HTTP {resp.status}"
        return False, f"HTTP {resp.status} (expected {expected_status})"


@dataclass
class ClusterNode:
    node_id: str
    config: Config
    secrets: Secrets
    store: StateStore
    engine: Engine
    monitor: RemoteMonitor
    heartbeats: HeartbeatTracker
    peer_server: PeerServer
    http: RoutingHttpClient
    prober: ClusterProber
    daemon: Daemon

    @property
    def port(self) -> int:
        return self.peer_server.port


@dataclass
class Cluster:
    clock: ManualClock
    world: SharedWorld
    nodes: dict[str, ClusterNode] = field(default_factory=dict)

    def tick_all(self, *, advance: float = 0.0) -> None:
        for node in self.nodes.values():
            node.daemon.tick()
        if advance:
            self.clock.advance(advance)

    def close(self) -> None:
        for node in self.nodes.values():
            node.peer_server.stop()
            node.store.close()


def _build_cluster_node(
    base: Path,
    node_id: str,
    peer_id: str,
    peer_port: int,
    clock: ManualClock,
    world: SharedWorld,
    *,
    failure_window: float = 180.0,
    interval: float = 30.0,
    inbound_timeout: float = 60.0,
    api_port: int = 0,
    node_families: dict[str, dict[str, bool]] | None = None,
) -> ClusterNode:
    node_dir = base / node_id
    node_dir.mkdir(parents=True, exist_ok=True)
    config_path, secrets_path = write_config(
        node_dir,
        node_id=node_id,
        peer_id=peer_id,
        db_path=node_dir / "state.db",
        failure_window=failure_window,
        interval=interval,
        inbound_timeout=inbound_timeout,
        advertise={"surrey": "http://127.0.0.1:9", "lboro": "http://127.0.0.1:9"},
        api_port=api_port,
        node_families=node_families,
    )
    config, secrets = load_config(
        config_path, node=node_id, secrets_path=secrets_path, environ={"CF_API_TOKEN": CF_TOKEN}
    )
    log = EventLog(configure_logging("CRITICAL"))
    http = world.http_for(node_id)
    prober = world.prober_for(node_id, http)
    store = StateStore(config.state.db_path)
    store.initialize(config.node_id, config.common_fingerprint())

    idiscovery = IpDiscovery(
        http,
        config.ip_discovery.ipv4_services,
        config.ip_discovery.ipv6_services,
        timeout=1,
        clock=clock,
        required_families=config.required_families,
    )
    from watchdoggy.cloudflare import CloudflareClient

    cloudflare = CloudflareClient(http, config.cloudflare, secrets.cloudflare_token, timeout=1, sleep=lambda _s: None)
    local_checker = LocalChecker(
        prober,
        caddy_url=config.local.caddy_health_url,
        caddy_expected_status=config.local.caddy_expected_status,
        internet_urls=config.local.internet_check_urls,
        timeout=1,
    )
    heartbeats = HeartbeatTracker()
    peer_client = PeerClient(
        http,
        base_url=config.peer.base_url,
        node_id=config.node_id,
        secret=secrets.peer_shared_secret,
        timeout=2,
        clock=clock,
        log=log,
    )
    monitor = RemoteMonitor(config, clock, prober, peer_client, heartbeats, log)
    engine = Engine(
        config=config,
        secrets=secrets,
        clock=clock,
        store=store,
        idiscovery=idiscovery,
        cloudflare=cloudflare,
        local_checker=local_checker,
        peer_client=peer_client,
        heartbeats=heartbeats,
        monitor=monitor,
        log=log,
        sleep=lambda _s: None,
    )
    server_state = PeerServerState(
        local_heartbeat=engine.local_heartbeat,
        local_status=engine.status,
        on_heartbeat=engine.on_peer_heartbeat,
        on_demote=engine.serve_demote,
        peer_node_id=config.peer.node_id,
        secret=secrets.peer_shared_secret,
        replay_cache=ReplayCache(max_skew_seconds=config.peer.max_clock_skew_seconds),
        clock=clock,
        log=log,
    )
    peer_server = PeerServer(server_state, "127.0.0.1", api_port)
    peer_server.start()
    engine.startup()
    daemon = Daemon(engine, clock, log=log)
    return ClusterNode(
        node_id=node_id,
        config=config,
        secrets=secrets,
        store=store,
        engine=engine,
        monitor=monitor,
        heartbeats=heartbeats,
        peer_server=peer_server,
        http=http,
        prober=prober,
        daemon=daemon,
    )


def build_cluster(
    base: Path,
    *,
    failure_window: float = 180.0,
    interval: float = 30.0,
    inbound_timeout: float = 60.0,
    node_families: dict[str, dict[str, bool]] | None = None,
) -> Cluster:
    clock = ManualClock()
    world = SharedWorld()
    # Build both nodes with placeholder peer URLs (servers bind to ephemeral
    # ports), then point each peer client at the other's real bound port.
    surrey = _build_cluster_node(
        base, "surrey", "lboro", 0, clock, world,
        failure_window=failure_window, interval=interval, inbound_timeout=inbound_timeout,
        api_port=0, node_families=node_families,
    )
    lboro = _build_cluster_node(
        base, "lboro", "surrey", 0, clock, world,
        failure_window=failure_window, interval=interval, inbound_timeout=inbound_timeout,
        api_port=0, node_families=node_families,
    )
    surrey.engine.peer._base_url = f"http://127.0.0.1:{lboro.port}"
    lboro.engine.peer._base_url = f"http://127.0.0.1:{surrey.port}"
    return Cluster(clock=clock, world=world, nodes={"surrey": surrey, "lboro": lboro})
