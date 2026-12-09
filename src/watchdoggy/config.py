from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


class ConfigError(ValueError):
    """Raised when configuration is missing or malformed."""


SENSITIVE_KEYS = {"cloudflare_token", "peer_shared_secret"}


@dataclass(frozen=True)
class RecordSpec:
    name: str
    type: str
    proxied: bool = False

    def __post_init__(self) -> None:
        if self.type not in ("A", "AAAA"):
            raise ConfigError(f"record {self.name} has unsupported type {self.type!r}")
        if not self.name:
            raise ConfigError("record requires a name")
        if "*" in self.name:
            raise ConfigError(f"record {self.name}: wildcards are not supported")

    @property
    def key(self) -> str:
        return f"{self.name}/{self.type}"


@dataclass(frozen=True)
class DdnsConfig:
    """Operator-facing DDNS inputs: a plain list of domains in the single zone.

    Every domain gets an A and/or AAAA record (both enabled by default). The
    records are derived and handed to CloudflareConfig; all global options live
    under ``cloudflare`` (e.g. ``proxied``).
    """

    domains: tuple[str, ...] = ()
    a: bool = True
    aaaa: bool = True

    def build_records(self, *, proxied: bool) -> tuple[RecordSpec, ...]:
        if not self.domains:
            raise ConfigError("ddns.domains must be a non-empty list")
        if not self.a and not self.aaaa:
            raise ConfigError("ddns: at least one of a/aaaa must be enabled")
        records: list[RecordSpec] = []
        for domain in self.domains:
            if self.a:
                records.append(RecordSpec(name=domain, type="A", proxied=proxied))
            if self.aaaa:
                records.append(RecordSpec(name=domain, type="AAAA", proxied=proxied))
        return tuple(records)


@dataclass(frozen=True)
class CloudflareConfig:
    token_env: str
    zone_id: str
    records: tuple[RecordSpec, ...]
    ttl_seconds: int = 60
    proxied: bool = False
    api_base_url: str = "https://api.cloudflare.com/client/v4"
    max_attempts: int = 8


@dataclass(frozen=True)
class MonitoringConfig:
    interval_seconds: float = 30.0
    failure_window_seconds: float = 180.0
    health_url: str = ""
    health_expected_status: int = 200
    http_timeout_seconds: float = 5.0
    icmp_timeout_seconds: float = 2.0
    inbound_heartbeat_timeout_seconds: float = 60.0
    sample_success_logs_every: int = 20


@dataclass(frozen=True)
class IpDiscoveryConfig:
    ipv4_services: tuple[str, ...] = ()
    ipv6_services: tuple[str, ...] = ()
    timeout_seconds: float = 5.0


@dataclass(frozen=True)
class LocalChecksConfig:
    caddy_health_url: str = "http://127.0.0.1:2019/config/"
    caddy_expected_status: int = 200
    internet_check_urls: tuple[str, ...] = ()
    timeout_seconds: float = 5.0


@dataclass(frozen=True)
class PeerConfig:
    node_id: str = ""
    base_url: str = ""
    heartbeat_interval_seconds: float = 10.0
    request_timeout_seconds: float = 5.0
    max_clock_skew_seconds: float = 120.0


@dataclass(frozen=True)
class ApiConfig:
    bind: str = "127.0.0.1"
    port: int = 8787


@dataclass(frozen=True)
class StateConfig:
    db_path: Path = Path("state.db")
    memory_fallback: bool = True


@dataclass(frozen=True)
class Config:
    node_id: str
    site: str
    api: ApiConfig
    peer: PeerConfig
    ddns: DdnsConfig
    cloudflare: CloudflareConfig
    monitoring: MonitoringConfig
    ip_discovery: IpDiscoveryConfig
    local: LocalChecksConfig
    state: StateConfig
    log_level: str = "INFO"

    def common_fingerprint(self) -> str:
        """Stable hash of behaviour that must match across peers.

        Site-specific credentials and endpoints (tokens, peer URL, Caddy URL,
        echo service URLs) are deliberately excluded.
        """
        canonical = {
            "version": 2,
            "records": sorted(
                [
                    {
                        "name": r.name.lower(),
                        "type": r.type,
                        "proxied": bool(r.proxied),
                    }
                    for r in self.cloudflare.records
                ],
                key=lambda item: (item["name"], item["type"]),
            ),
            "ddns": {
                "domains": sorted(d.lower() for d in self.ddns.domains),
                "a": self.ddns.a,
                "aaaa": self.ddns.aaaa,
            },
            "ttl_seconds": self.cloudflare.ttl_seconds,
            "health": {
                "url": self.monitoring.health_url,
                "expected_status": self.monitoring.health_expected_status,
            },
            "timing": {
                "interval_seconds": self.monitoring.interval_seconds,
                "failure_window_seconds": self.monitoring.failure_window_seconds,
                "inbound_heartbeat_timeout_seconds": self.monitoring.inbound_heartbeat_timeout_seconds,
                "heartbeat_interval_seconds": self.peer.heartbeat_interval_seconds,
            },
            "failover": {
                "require_all_classes": True,
                "automatic_failback": False,
                "check_classes": ["icmp", "http", "inbound_heartbeat", "outbound_heartbeat"],
            },
        }
        blob = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(blob).hexdigest()


@dataclass
class Secrets:
    cloudflare_token: str = field(repr=False)
    peer_shared_secret: str = field(repr=False)

    def all_values(self) -> set[str]:
        return {v for v in (self.cloudflare_token, self.peer_shared_secret) if v}


def _require(mapping: Mapping[str, Any], key: str, where: str) -> Any:
    if key not in mapping or mapping[key] is None:
        raise ConfigError(f"missing required config key {where}.{key}")
    return mapping[key]


def _str_tuple(value: Any, where: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if not isinstance(value, (list, tuple)):
        raise ConfigError(f"{where} must be a list of strings")
    out = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"{where} entries must be non-empty strings")
        out.append(item.strip())
    return tuple(out)


def _section(doc: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = doc.get(name) or {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{name} must be a mapping")
    return value


def load_config(
    path: str | Path,
    *,
    secrets_path: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
) -> tuple[Config, Secrets]:
    environ = os.environ if environ is None else environ
    config_path = Path(path)
    try:
        raw = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {config_path}: {exc}") from exc
    try:
        doc = yaml.safe_load(raw) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {config_path}: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise ConfigError("top level of config must be a mapping")

    node = _section(doc, "node")
    node_id = str(_require(node, "id", "node")).strip()
    site = str(node.get("site") or node_id).strip()
    if not node_id or not site:
        raise ConfigError("node.id and node.site must be non-empty")

    api_doc = _section(doc, "api")
    api = ApiConfig(
        bind=str(api_doc.get("bind", "127.0.0.1")),
        port=int(api_doc.get("port", 8787)),
    )

    peer_doc = _section(doc, "peer")
    peer = PeerConfig(
        node_id=str(peer_doc.get("node_id", "")).strip(),
        base_url=str(peer_doc.get("base_url", "")).strip().rstrip("/"),
        heartbeat_interval_seconds=float(peer_doc.get("heartbeat_interval_seconds", 10)),
        request_timeout_seconds=float(peer_doc.get("request_timeout_seconds", 5)),
        max_clock_skew_seconds=float(peer_doc.get("max_clock_skew_seconds", 120)),
    )
    if not peer.node_id:
        raise ConfigError("peer.node_id is required")
    if peer.node_id == node_id:
        raise ConfigError("peer.node_id must differ from node.id")

    ddns_doc = _section(doc, "ddns")
    domains_raw = ddns_doc.get("domains") or []
    domains: list[str] = []
    for index, item in enumerate(domains_raw if isinstance(domains_raw, list) else []):
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"ddns.domains[{index}] must be a non-empty string")
        domains.append(item.strip().strip(".").lower())
    if not isinstance(domains_raw, list) or not domains:
        raise ConfigError("ddns.domains must be a non-empty list of domain names")
    if len(set(domains)) != len(domains):
        raise ConfigError("ddns.domains contains duplicate entries")
    ddns = DdnsConfig(
        domains=tuple(domains),
        a=bool(ddns_doc.get("a", True)),
        aaaa=bool(ddns_doc.get("aaaa", True)),
    )

    cf_doc = _section(doc, "cloudflare")
    zone_id = str(_require(cf_doc, "zone_id", "cloudflare")).strip()
    proxied = bool(cf_doc.get("proxied", False))
    records = ddns.build_records(proxied=proxied)
    cloudflare = CloudflareConfig(
        token_env=str(cf_doc.get("token_env", "CF_API_TOKEN")),
        zone_id=zone_id,
        records=records,
        ttl_seconds=int(cf_doc.get("ttl_seconds", 60)),
        proxied=proxied,
        api_base_url=str(cf_doc.get("api_base_url", "https://api.cloudflare.com/client/v4")).rstrip("/"),
        max_attempts=int(cf_doc.get("max_attempts", 8)),
    )
    if cloudflare.ttl_seconds < 1:
        raise ConfigError("cloudflare.ttl_seconds must be >= 1")

    mon_doc = _section(doc, "monitoring")
    monitoring = MonitoringConfig(
        interval_seconds=float(mon_doc.get("interval_seconds", 30)),
        failure_window_seconds=float(mon_doc.get("failure_window_seconds", 180)),
        health_url=str(_require(mon_doc, "health_url", "monitoring")).strip(),
        health_expected_status=int(mon_doc.get("health_expected_status", 200)),
        http_timeout_seconds=float(mon_doc.get("http_timeout_seconds", 5)),
        icmp_timeout_seconds=float(mon_doc.get("icmp_timeout_seconds", 2)),
        inbound_heartbeat_timeout_seconds=float(mon_doc.get("inbound_heartbeat_timeout_seconds", 60)),
        sample_success_logs_every=int(mon_doc.get("sample_success_logs_every", 20)),
    )
    if monitoring.interval_seconds <= 0 or monitoring.failure_window_seconds <= 0:
        raise ConfigError("monitoring intervals must be positive")
    if monitoring.inbound_heartbeat_timeout_seconds <= 0:
        raise ConfigError("monitoring.inbound_heartbeat_timeout_seconds must be positive")

    ip_doc = _section(doc, "ip_discovery")
    ip_discovery = IpDiscoveryConfig(
        ipv4_services=_str_tuple(ip_doc.get("ipv4_services"), "ip_discovery.ipv4_services"),
        ipv6_services=_str_tuple(ip_doc.get("ipv6_services"), "ip_discovery.ipv6_services"),
        timeout_seconds=float(ip_doc.get("timeout_seconds", 5)),
    )
    if len(ip_discovery.ipv4_services) < 2:
        raise ConfigError("ip_discovery.ipv4_services requires at least two services")
    if len(ip_discovery.ipv6_services) < 2:
        raise ConfigError("ip_discovery.ipv6_services requires at least two services")

    local_doc = _section(doc, "local")
    local = LocalChecksConfig(
        caddy_health_url=str(local_doc.get("caddy_health_url", "http://127.0.0.1:2019/config/")),
        caddy_expected_status=int(local_doc.get("caddy_expected_status", 200)),
        internet_check_urls=_str_tuple(local_doc.get("internet_check_urls"), "local.internet_check_urls"),
        timeout_seconds=float(local_doc.get("timeout_seconds", 5)),
    )
    if not local.internet_check_urls:
        raise ConfigError("local.internet_check_urls must not be empty")

    state_doc = _section(doc, "state")
    state = StateConfig(
        db_path=Path(str(state_doc.get("db_path", "state.db"))).expanduser(),
        memory_fallback=bool(state_doc.get("memory_fallback", True)),
    )

    logging_doc = _section(doc, "logging")
    log_level = str(logging_doc.get("level", "INFO")).upper()
    if log_level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise ConfigError(f"unknown logging.level {log_level!r}")

    config = Config(
        node_id=node_id,
        site=site,
        api=api,
        peer=peer,
        ddns=ddns,
        cloudflare=cloudflare,
        monitoring=monitoring,
        ip_discovery=ip_discovery,
        local=local,
        state=state,
        log_level=log_level,
    )

    secrets_doc: Mapping[str, Any] = {}
    if secrets_path is not None:
        secret_file = Path(secrets_path)
        try:
            parsed = yaml.safe_load(secret_file.read_text(encoding="utf-8")) or {}
        except OSError as exc:
            raise ConfigError(f"cannot read secrets {secret_file}: {exc}") from exc
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {secret_file}: {exc}") from exc
        if not isinstance(parsed, Mapping):
            raise ConfigError("top level of secrets file must be a mapping")
        secrets_doc = parsed

    cf_token = environ.get(cloudflare.token_env) or secrets_doc.get("cloudflare_token")
    peer_secret = environ.get("WATCHDOGGY_PEER_SECRET") or secrets_doc.get("peer_shared_secret")
    if not cf_token:
        raise ConfigError(
            f"Cloudflare token missing: set ${cloudflare.token_env} or secrets.cloudflare_token"
        )
    if not peer_secret:
        raise ConfigError("peer shared secret missing: set $WATCHDOGGY_PEER_SECRET or secrets.peer_shared_secret")
    if len(str(peer_secret)) < 16:
        raise ConfigError("peer shared secret must be at least 16 characters")

    secrets = Secrets(cloudflare_token=str(cf_token), peer_shared_secret=str(peer_secret))
    return config, secrets
