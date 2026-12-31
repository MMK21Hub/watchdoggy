from __future__ import annotations

import textwrap
from pathlib import Path

from watchdoggy.clock import ManualClock
from watchdoggy.config import Config, Secrets, load_config

PEER_SECRET = "0123456789abcdef0123456789abcdef"
CF_TOKEN = "cf-test-token-abcdef"

NODE_IDS = ("surrey", "lboro")


def _fmt_domain(item: str | dict) -> str:
    if isinstance(item, str):
        return f'      - "{item}"'
    parts = [f'domain: "{item["domain"]}"']
    for key in ("a", "aaaa", "proxied"):
        if key in item:
            parts.append(f"{key}: {str(bool(item[key])).lower()}")
    if "valid_nodes" in item:
        nodes = ", ".join(f'"{n}"' for n in item["valid_nodes"])
        parts.append(f"valid_nodes: [{nodes}]")
    return "      - {" + ", ".join(parts) + "}"


def write_config(
    tmp_path: Path,
    *,
    node_id: str = "surrey",
    peer_id: str = "lboro",
    db_path: Path | None = None,
    domains: list[str | dict] | None = None,
    a: bool = True,
    aaaa: bool = True,
    proxied: bool = False,
    failure_window: float = 180.0,
    interval: float = 30.0,
    inbound_timeout: float = 60.0,
    cf_api: str = "https://api.cloudflare.test/client/v4",
    ipv4_services: tuple[str, ...] = ("https://echo1.test/v4", "https://echo2.test/v4"),
    ipv6_services: tuple[str, ...] = ("https://echo1.test/v6", "https://echo2.test/v6"),
    advertise: dict[str, str] | None = None,
    node_families: dict[str, dict[str, bool]] | None = None,
    api_port: int = 0,
    extra: str = "",
) -> tuple[Path, Path]:
    """Write a single shared two-node config file; return (config_path, secrets_path).

    Both nodes read the same bytes and select themselves with ``node=``. Per-node
    state paths and advertise URLs are the only site-specific values.
    """
    default_db = db_path or (tmp_path / "state.db")
    if domains is None:
        domains = ["www.example.com"]
    advertise = advertise or {}
    node_families = node_families or {}
    domain_lines = "\n".join(_fmt_domain(d) for d in domains)
    v4 = ", ".join(f'"{u}"' for u in ipv4_services)
    v6 = ", ".join(f'"{u}"' for u in ipv6_services)

    def node_block(nid: str, port: int, dbp: Path) -> str:
        adv = advertise.get(nid, "http://127.0.0.1:9")
        caps = node_families.get(nid, {})
        ipv4 = str(caps.get("ipv4", True)).lower()
        ipv6 = str(caps.get("ipv6", True)).lower()
        return textwrap.indent(
            textwrap.dedent(
                f"""
                {nid}:
                  name: {nid.title()}
                  fqdn: "{nid}.test"
                  ipv4: {ipv4}
                  ipv6: {ipv6}
                  api: {{bind: 127.0.0.1, port: {port}}}
                  advertise: {adv}
                  local:
                    caddy_health_url: https://caddy.local/config/
                    internet_check_urls: ["https://internet.test/"]
                    timeout_seconds: 1
                  state: {{db_path: {dbp}}}
                """
            ).strip("\n"),
            "  ",
        )

    nodes_yaml = node_block(node_id, api_port, default_db) + "\n" + node_block(
        peer_id, 0, tmp_path / f"{peer_id}.db"
    )
    document = textwrap.dedent(
        f"""
        nodes:
        NODES_PLACEHOLDER
        peer:
          heartbeat_interval_seconds: 10
          request_timeout_seconds: 1
        ddns:
          a: {str(a).lower()}
          aaaa: {str(aaaa).lower()}
          domains:
        DOMAIN_LINES_PLACEHOLDER
        cloudflare:
          token_env: CF_API_TOKEN
          zone_id: example.com
          ttl_seconds: 60
          proxied: {str(proxied).lower()}
          api_base_url: {cf_api}
          max_attempts: 3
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
        logging:
          level: DEBUG
        {extra}
        """
    )
    document = document.replace("NODES_PLACEHOLDER", nodes_yaml.rstrip())
    document = document.replace("DOMAIN_LINES_PLACEHOLDER", domain_lines)
    config_path = tmp_path / "config.yaml"
    config_path.write_text(document, encoding="utf-8")
    secrets_path = tmp_path / "secrets.yaml"
    secrets_path.write_text(
        f'cloudflare_token: "{CF_TOKEN}"\npeer_shared_secret: "{PEER_SECRET}"\n', encoding="utf-8"
    )
    return config_path, secrets_path


def load(tmp_path: Path, *, node: str = "surrey", **kwargs) -> tuple[Config, Secrets]:
    config_path, secrets_path = write_config(tmp_path, **kwargs)
    return load_config(
        config_path, node=node, secrets_path=secrets_path, environ={"CF_API_TOKEN": CF_TOKEN}
    )


def make_clock() -> ManualClock:
    return ManualClock()
