from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from watchdoggy.clock import ManualClock
from watchdoggy.cloudflare import CloudflareClient
from watchdoggy.config import Config, Secrets, load_config
from watchdoggy.daemon import Daemon
from watchdoggy.engine import Engine
from watchdoggy.ipdiscovery import IpDiscovery
from watchdoggy.logging_utils import EventLog, configure_logging
from watchdoggy.monitor import HeartbeatTracker, RemoteMonitor
from watchdoggy.peer import PeerClient
from watchdoggy.probes import LocalChecker
from watchdoggy.state import StateStore

from .fakes import FakeCaddy, FakeCloudflare, FakeEcho, FakeInternet, RoutingHttpClient


@dataclass
class FakeProber:
    icmp_up: bool = True
    http_ok: bool = True
    local_ok: bool = True
    icmp_down_addresses: set[str] = field(default_factory=set)
    icmp_calls: int = 0
    http_calls: int = 0
    icmp_addresses: list[str] = field(default_factory=list)

    def icmp(self, address: str, *, timeout: float) -> bool:
        self.icmp_calls += 1
        self.icmp_addresses.append(address)
        if address in self.icmp_down_addresses:
            return False
        return self.icmp_up

    def http_status(self, url: str, *, expected_status: int, timeout: float) -> tuple[bool, str]:
        self.http_calls += 1
        # Local Caddy/internet checks target non-public hosts; the remote health
        # class targets the configured public health URL.
        is_local = "health.example.com" not in url
        if is_local:
            return (True, f"HTTP {expected_status}") if self.local_ok else (False, "HTTP 503")
        return (True, f"HTTP {expected_status}") if self.http_ok else (False, "HTTP 503")


@dataclass
class NodeHarness:
    config: Config
    secrets: Secrets
    clock: ManualClock
    store: StateStore
    engine: Engine
    monitor: RemoteMonitor
    heartbeats: HeartbeatTracker
    http: RoutingHttpClient
    cloudflare: FakeCloudflare
    prober: FakeProber
    echo: FakeEcho
    caddy: FakeCaddy
    internet: FakeInternet
    local_checker: LocalChecker
    daemon: Daemon


def build_node(
    tmp_path: Path,
    *,
    node_id: str,
    peer_id: str,
    ipv4: str = "9.9.9.9",
    ipv6: str = "2606:4700::10",
    peer_ipv4: str = "1.1.1.1",
    peer_ipv6: str = "2606:4700::20",
    ipv4_echo_ok: bool = True,
    failure_window: float = 180.0,
    interval: float = 30.0,
    inbound_timeout: float = 60.0,
    advertise: dict[str, str] | None = None,
    domains: list[str | dict] | None = None,
    node_families: dict[str, dict[str, bool]] | None = None,
    proxied: bool = False,
    cf_records: list[tuple[str, str, str, str]] | None = None,
    prober: FakeProber | None = None,
    fake_cloudflare: FakeCloudflare | None = None,
) -> NodeHarness:
    from .conftest import CF_TOKEN, write_config

    config_path, secrets_path = write_config(
        tmp_path,
        node_id=node_id,
        peer_id=peer_id,
        db_path=tmp_path / f"{node_id}.db",
        failure_window=failure_window,
        interval=interval,
        inbound_timeout=inbound_timeout,
        advertise=advertise,
        domains=domains,
        node_families=node_families,
        proxied=proxied,
    )
    config, secrets = load_config(
        config_path, node=node_id, secrets_path=secrets_path, environ={"CF_API_TOKEN": CF_TOKEN}
    )
    clock = ManualClock()

    http = RoutingHttpClient()
    echo = FakeEcho(
        addresses={
            "echo1.test/v4": ipv4 if ipv4_echo_ok else "",
            "echo2.test/v4": ipv4 if ipv4_echo_ok else "",
            "echo1.test/v6": ipv6,
            "echo2.test/v6": ipv6,
        }
    )
    caddy = FakeCaddy(ok=True)
    internet = FakeInternet(ok=True)
    cf = fake_cloudflare or FakeCloudflare(zone_id="example.com")
    if cf_records is None:
        cf_records = [
            ("r-a", "www.example.com", "A", "8.8.8.8"),
            ("r-aaaa", "www.example.com", "AAAA", "2606:4700::1"),
        ]
    for rid, name, rtype, content in cf_records:
        if rid not in cf.records:
            cf.add_record(rid, name, rtype, content)

    http.add("https://echo1.test", echo.handler)
    http.add("https://echo2.test", echo.handler)
    http.add("https://caddy.local", caddy.handler)
    http.add("https://internet.test", internet.handler)
    http.add("https://api.cloudflare.test", cf.handler)

    prober = prober or FakeProber()
    log = EventLog(configure_logging("CRITICAL"))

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
    cloudflare = CloudflareClient(
        http, config.cloudflare, secrets.cloudflare_token, timeout=1, sleep=lambda _s: None
    )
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
        timeout=1,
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
    engine.startup()
    daemon = Daemon(engine, clock, log=log)
    return NodeHarness(
        config=config,
        secrets=secrets,
        clock=clock,
        store=store,
        engine=engine,
        monitor=monitor,
        heartbeats=heartbeats,
        http=http,
        cloudflare=cf,
        prober=prober,
        echo=echo,
        caddy=caddy,
        internet=internet,
        local_checker=local_checker,
        daemon=daemon,
    )


def peer_heartbeat(
    *,
    node_id: str,
    role: str,
    ipv4: str | None,
    ipv6: str | None,
    fingerprint: str,
    sequence: int = 1,
    nonce: str = "abc123",
    timestamp: str = "2026-01-01T00:00:00.000Z",
):
    from watchdoggy.models import PeerHeartbeat

    return PeerHeartbeat(
        node_id=node_id,
        role=role,
        ipv4=ipv4,
        ipv6=ipv6,
        common_fingerprint=fingerprint,
        timestamp=timestamp,
        sequence=sequence,
        nonce=nonce,
    )
