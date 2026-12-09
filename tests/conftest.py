from __future__ import annotations

import textwrap
from pathlib import Path

from watchdoggy.clock import ManualClock
from watchdoggy.config import Config, Secrets, load_config
from watchdoggy.models import CheckClass

PEER_SECRET = "0123456789abcdef0123456789abcdef"
CF_TOKEN = "cf-test-token-abcdef"


def write_config(
    tmp_path: Path,
    *,
    node_id: str = "surrey",
    peer_id: str = "lboro",
    db_path: Path | None = None,
    records: list[dict] | None = None,
    failure_window: float = 180.0,
    interval: float = 30.0,
    inbound_timeout: float = 60.0,
    cf_api: str = "https://api.cloudflare.test/client/v4",
    ipv4_services: tuple[str, ...] = ("https://echo1.test/v4", "https://echo2.test/v4"),
    ipv6_services: tuple[str, ...] = ("https://echo1.test/v6", "https://echo2.test/v6"),
    peer_base_url: str = "http://127.0.0.1:9",
    api_port: int = 0,
    extra: str = "",
) -> tuple[Path, Path]:
    db_path = db_path or (tmp_path / "state.db")
    records = records or [
        {"zone": "example.com", "name": "www.example.com", "type": "A", "proxied": False},
        {"zone": "example.com", "name": "www.example.com", "type": "AAAA", "proxied": False},
    ]
    record_lines = "\n".join(
        f'    - {{zone: "{r["zone"]}", name: "{r["name"]}", type: {r["type"]}, proxied: {str(r.get("proxied", False)).lower()}}}'
        for r in records
    )
    v4 = ", ".join(f'"{u}"' for u in ipv4_services)
    v6 = ", ".join(f'"{u}"' for u in ipv6_services)
    document = textwrap.dedent(
        f"""
        node:
          id: {node_id}
          site: {node_id.title()}
        api:
          bind: 127.0.0.1
          port: {api_port}
        peer:
          node_id: {peer_id}
          base_url: {peer_base_url}
          heartbeat_interval_seconds: 10
          request_timeout_seconds: 1
        cloudflare:
          token_env: CF_API_TOKEN
          zone_id: zone123
          ttl_seconds: 60
          api_base_url: {cf_api}
          max_attempts: 3
          records:
        RECORD_LINES_PLACEHOLDER
        monitoring:
          interval_seconds: {interval}
          failure_window_seconds: {failure_window}
          health_url: https://health.example.com/
          health_expected_status: 200
          http_timeout_seconds: 1
          icmp_timeout_seconds: 1
          inbound_heartbeat_timeout_seconds: {inbound_timeout}
          sample_success_logs_every: 5
        ip_discovery:
          ipv4_services: [{v4}]
          ipv6_services: [{v6}]
          timeout_seconds: 1
        local:
          caddy_health_url: https://caddy.local/config/
          caddy_expected_status: 200
          internet_check_urls: ["https://internet.test/"]
          timeout_seconds: 1
        state:
          db_path: {db_path}
          memory_fallback: true
        logging:
          level: DEBUG
        {extra}
        """
    )
    document = document.replace("RECORD_LINES_PLACEHOLDER", record_lines)
    config_path = tmp_path / f"{node_id}.yaml"
    config_path.write_text(document, encoding="utf-8")
    secrets_path = tmp_path / f"{node_id}.secrets.yaml"
    secrets_path.write_text(
        f'cloudflare_token: "{CF_TOKEN}"\npeer_shared_secret: "{PEER_SECRET}"\n', encoding="utf-8"
    )
    return config_path, secrets_path


def load(tmp_path: Path, **kwargs) -> tuple[Config, Secrets]:
    config_path, secrets_path = write_config(tmp_path, **kwargs)
    import os

    environ = {"CF_API_TOKEN": CF_TOKEN}
    return load_config(config_path, secrets_path=secrets_path, environ=environ)


def make_clock() -> ManualClock:
    return ManualClock()
