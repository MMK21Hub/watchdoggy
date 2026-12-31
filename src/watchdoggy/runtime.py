from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .clock import Clock, SystemClock
from .cloudflare import CloudflareClient
from .config import Config, Secrets, load_config
from .engine import Engine
from .http import HttpClient, HttpxHttpClient
from .ipdiscovery import IpDiscovery
from .logging_utils import EventLog, configure_logging
from .monitor import HeartbeatTracker, RemoteMonitor
from .peer import PeerClient, PeerServer, PeerServerState, ReplayCache
from .probes import LocalChecker, Prober, SystemProber
from .state import StateStore


@dataclass
class Runtime:
    config: Config
    secrets: Secrets
    clock: Clock
    store: StateStore
    engine: Engine
    monitor: RemoteMonitor
    heartbeats: HeartbeatTracker
    peer_server: PeerServer | None = None
    http_client: HttpClient | None = None

    def close(self) -> None:
        if self.peer_server is not None:
            self.peer_server.stop()
        if self.http_client is not None:
            close = getattr(self.http_client, "close", None)
            if callable(close):
                close()
        self.store.close()


def build_runtime(
    config_path: str | Path,
    *,
    node: str | None = None,
    hostname: str | None = None,
    secrets_path: str | Path | None = None,
    clock: Clock | None = None,
    http_client: HttpClient | None = None,
    prober: Prober | None = None,
    serve_peer: bool = False,
    rng: random.Random | None = None,
    sleep: Callable[[float], None] | None = None,
    log: EventLog | None = None,
    log_level: str | None = None,
) -> Runtime:
    config, secrets = load_config(
        config_path, node=node, hostname=hostname, secrets_path=secrets_path
    )
    log = log or EventLog(configure_logging(log_level or config.log_level, clock))
    clock = clock or SystemClock()
    client = http_client or HttpxHttpClient()
    prober = prober or SystemProber(client)

    store = StateStore(config.state.db_path)
    store.initialize(config.node_id, config.common_fingerprint())

    idiscovery = IpDiscovery(
        client,
        config.ip_discovery.ipv4_services,
        config.ip_discovery.ipv6_services,
        timeout=config.ip_discovery.timeout_seconds,
        clock=clock,
        required_families=config.required_families,
    )
    cloudflare = CloudflareClient(
        client,
        config.cloudflare,
        secrets.cloudflare_token,
        timeout=max(10.0, config.monitoring.http_timeout_seconds),
        rng=rng,
        sleep=sleep,
    )
    local_checker = LocalChecker(
        prober,
        caddy_url=config.local.caddy_health_url,
        caddy_expected_status=config.local.caddy_expected_status,
        internet_urls=config.local.internet_check_urls,
        timeout=config.local.timeout_seconds,
    )
    heartbeats = HeartbeatTracker()
    peer_client = PeerClient(
        client,
        base_url=config.peer.base_url,
        node_id=config.node_id,
        secret=secrets.peer_shared_secret,
        timeout=config.peer.request_timeout_seconds,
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
        sleep=sleep,
    )

    peer_server = None
    if serve_peer:
        state = PeerServerState(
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
        peer_server = PeerServer(state, config.api.bind, config.api.port)
        peer_server.start()

    return Runtime(
        config=config,
        secrets=secrets,
        clock=clock,
        store=store,
        engine=engine,
        monitor=monitor,
        heartbeats=heartbeats,
        peer_server=peer_server,
        http_client=client if http_client is None else None,
    )
