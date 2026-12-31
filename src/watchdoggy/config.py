from __future__ import annotations

import hashlib
import json
import os
import socket
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import IpFamily


class ConfigError(ValueError):
    """Raised when configuration is missing or malformed."""


SENSITIVE_KEYS = {"cloudflare_token", "peer_shared_secret"}


@dataclass(frozen=True)
class RecordSpec:
    name: str
    type: str
    proxied: bool = False
    # Nodes this name is allowed to resolve to. None means "no restriction"
    # (any node may serve it, i.e. normal active/standby failover).
    valid_nodes: tuple[str, ...] | None = None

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
class DomainSpec:
    """One managed domain, optionally overriding global family/proxy defaults.

    A plain string entry inherits every global default. An object entry may set
    ``a``/``aaaa``/``proxied`` and ``valid_nodes`` (the nodes this name may
    resolve to; a single node pins it to that node).
    """

    domain: str
    a: bool | None = None
    aaaa: bool | None = None
    proxied: bool | None = None
    valid_nodes: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        if not self.domain:
            raise ConfigError("ddns domain entry requires a non-empty domain")
        if "*" in self.domain:
            raise ConfigError(f"ddns domain {self.domain}: wildcards are not supported")


@dataclass(frozen=True)
class DdnsConfig:
    """Operator-facing DDNS inputs: a list of domains in the single zone.

    Global family/proxy defaults live here (``a``/``aaaa``) and under
    ``cloudflare`` (``proxied``); per-domain entries may override them.
    """

    domains: tuple[DomainSpec, ...]
    a: bool
    aaaa: bool

    def build_records(
        self, *, global_proxied: bool, node_ids: Mapping[str, Any]
    ) -> tuple[RecordSpec, ...]:
        if not self.domains:
            raise ConfigError("ddns.domains must be a non-empty list")
        records: list[RecordSpec] = []
        for spec in self.domains:
            a = self.a if spec.a is None else spec.a
            aaaa = self.aaaa if spec.aaaa is None else spec.aaaa
            proxied = global_proxied if spec.proxied is None else spec.proxied
            if not a and not aaaa:
                raise ConfigError(f"ddns domain {spec.domain}: both a and aaaa are disabled")
            valid = spec.valid_nodes
            # An empty valid_nodes list is the same as "no restriction", and a
            # list that covers every node is the default failover behaviour too.
            if valid is not None:
                for node_id in valid:
                    if node_id not in node_ids:
                        raise ConfigError(
                            f"ddns domain {spec.domain}: valid_nodes entry {node_id!r} "
                            "is not a configured node"
                        )
                if not valid or set(valid) >= set(node_ids):
                    valid = None
            if a:
                records.append(
                    RecordSpec(name=spec.domain, type="A", proxied=proxied, valid_nodes=valid)
                )
            if aaaa:
                records.append(
                    RecordSpec(name=spec.domain, type="AAAA", proxied=proxied, valid_nodes=valid)
                )
        return tuple(records)


@dataclass(frozen=True)
class CloudflareConfig:
    token_env: str
    zone_id: str
    records: tuple[RecordSpec, ...]
    ttl_seconds: int
    proxied: bool
    api_base_url: str
    max_attempts: int


@dataclass(frozen=True)
class MonitoringConfig:
    interval_seconds: float
    failure_window_seconds: float
    health_url: str
    health_expected_status: int
    http_timeout_seconds: float
    icmp_timeout_seconds: float
    inbound_heartbeat_timeout_seconds: float
    sample_success_logs_every: int


@dataclass(frozen=True)
class IpDiscoveryConfig:
    ipv4_services: tuple[str, ...]
    ipv6_services: tuple[str, ...]
    timeout_seconds: float


@dataclass(frozen=True)
class LocalChecksConfig:
    caddy_health_url: str
    caddy_expected_status: int
    internet_check_urls: tuple[str, ...]
    timeout_seconds: float


@dataclass(frozen=True)
class PeerConfig:
    node_id: str
    base_url: str
    heartbeat_interval_seconds: float
    request_timeout_seconds: float
    max_clock_skew_seconds: float


@dataclass(frozen=True)
class ApiConfig:
    bind: str
    port: int


@dataclass(frozen=True)
class StateConfig:
    db_path: Path


@dataclass(frozen=True)
class NodeSettings:
    """Per-node site-specific settings parsed from the ``nodes`` map."""

    node_id: str
    name: str
    fqdn: str
    ipv4: bool
    ipv6: bool
    api_bind: str
    api_port: int
    advertise: str
    caddy_health_url: str
    caddy_expected_status: int
    internet_check_urls: tuple[str, ...]
    local_timeout_seconds: float
    db_path: Path
    peer_url: str | None


@dataclass(frozen=True)
class Config:
    node_id: str
    name: str
    api: ApiConfig
    peer: PeerConfig
    ddns: DdnsConfig
    cloudflare: CloudflareConfig
    monitoring: MonitoringConfig
    ip_discovery: IpDiscoveryConfig
    local: LocalChecksConfig
    state: StateConfig
    nodes: Mapping[str, NodeSettings]
    log_level: str

    def node_has_ip_family(self, node_id: str, family: IpFamily) -> bool:
        try:
            node = self.nodes[node_id]
        except KeyError as exc:
            raise ConfigError(f"node {node_id!r} is not configured") from exc
        return node.ipv4 if family is IpFamily.V4 else node.ipv6

    def node_families(self, node_id: str) -> tuple[IpFamily, ...]:
        """Address families this node declares it has."""
        families: list[IpFamily] = []
        if self.node_has_ip_family(node_id, IpFamily.V4):
            families.append(IpFamily.V4)
        if self.node_has_ip_family(node_id, IpFamily.V6):
            families.append(IpFamily.V6)
        return tuple(families)

    @property
    def required_families(self) -> tuple[IpFamily, ...]:
        """Address families that must be freshly discovered for this node."""
        return self.node_families(self.node_id)

    def common_fingerprint(self) -> str:
        """Stable hash of behaviour that must match across peers.

        Site-specific credentials and endpoints (tokens, peer URL, Caddy URL,
        echo service URLs, api bindings, state paths) are deliberately excluded,
        so the two nodes' fingerprints match by construction when they share
        this file.
        """
        canonical = {
            "version": 4,
            "node_families": {
                node_id: {
                    "ipv4": self.nodes[node_id].ipv4,
                    "ipv6": self.nodes[node_id].ipv6,
                }
                for node_id in sorted(self.nodes)
            },
            "records": sorted(
                [
                    {
                        "name": r.name.lower(),
                        "type": r.type,
                        "proxied": bool(r.proxied),
                        "valid_nodes": sorted(r.valid_nodes) if r.valid_nodes else None,
                    }
                    for r in self.cloudflare.records
                ],
                key=lambda item: (item["name"], item["type"]),
            ),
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


def _as_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where} must be a mapping")
    return value


def _parse_domain(index: int, item: Any) -> DomainSpec:
    where = f"ddns.domains[{index}]"
    if isinstance(item, str):
        if not item.strip():
            raise ConfigError(f"{where} must be a non-empty domain string")
        return DomainSpec(domain=item.strip().strip(".").lower())
    if not isinstance(item, Mapping):
        raise ConfigError(f"{where} must be a string or a mapping")
    domain = str(_require(item, "domain", where)).strip().strip(".").lower()
    valid_nodes_raw = item.get("valid_nodes")
    valid_nodes: tuple[str, ...] | None = None
    if valid_nodes_raw is not None:
        if isinstance(valid_nodes_raw, str):
            valid_nodes = (valid_nodes_raw.strip(),)
        elif isinstance(valid_nodes_raw, (list, tuple)):
            valid_nodes = tuple(str(v).strip() for v in valid_nodes_raw if str(v).strip())
        else:
            raise ConfigError(f"{where}.valid_nodes must be a list of node ids")
    return DomainSpec(
        domain=domain,
        a=_opt_bool(item.get("a"), f"{where}.a"),
        aaaa=_opt_bool(item.get("aaaa"), f"{where}.aaaa"),
        proxied=_opt_bool(item.get("proxied"), f"{where}.proxied"),
        valid_nodes=valid_nodes,
    )


def _opt_bool(value: Any, where: str) -> bool | None:
    if value is None:
        return None
    if not isinstance(value, bool):
        raise ConfigError(f"{where} must be a boolean")
    return value


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _parse_node(
    node_id: str, doc: Mapping[str, Any], shared_local: Mapping[str, Any]
) -> NodeSettings:
    where = f"nodes.{node_id}"
    ipv4 = _opt_bool(doc.get("ipv4"), f"{where}.ipv4")
    ipv6 = _opt_bool(doc.get("ipv6"), f"{where}.ipv6")
    ipv4_enabled = True if ipv4 is None else ipv4
    ipv6_enabled = True if ipv6 is None else ipv6
    if not ipv4_enabled and not ipv6_enabled:
        raise ConfigError(f"{where}: at least one of ipv4 or ipv6 must be enabled")
    api_doc = _as_mapping(doc.get("api"), f"{where}.api")
    api_bind = str(api_doc.get("bind", "127.0.0.1")).strip()
    api_port = int(api_doc.get("port", 8999))
    advertise = str(doc.get("advertise") or "").strip().rstrip("/")
    if not advertise:
        advertise = f"http://{api_bind}:{api_port}"

    local_doc = {**shared_local, **_as_mapping(doc.get("local"), f"{where}.local")}
    caddy_health_url = str(local_doc.get("caddy_health_url", "http://127.0.0.1:2019/metrics"))
    caddy_status = int(local_doc.get("caddy_expected_status", 200))
    internet_urls = _str_tuple(
        local_doc.get("internet_check_urls"), f"{where}.local.internet_check_urls"
    )
    local_timeout = float(local_doc.get("timeout_seconds", 5))

    state_doc = _as_mapping(doc.get("state"), f"{where}.state")
    db_path = Path(str(state_doc.get("db_path", "/var/lib/watchdoggy/state.db"))).expanduser()

    return NodeSettings(
        node_id=node_id,
        name=str(doc.get("name") or node_id).strip(),
        fqdn=(_opt_str(doc.get("fqdn")) or "").lower(),
        ipv4=ipv4_enabled,
        ipv6=ipv6_enabled,
        api_bind=api_bind,
        api_port=api_port,
        advertise=advertise,
        caddy_health_url=caddy_health_url,
        caddy_expected_status=caddy_status,
        internet_check_urls=internet_urls,
        local_timeout_seconds=local_timeout,
        db_path=db_path,
        peer_url=_opt_str(doc.get("peer_url")),
    )


def _local_fqdn(hostname: str | None) -> str:
    if hostname:
        return hostname.strip().lower()
    try:
        return socket.getfqdn().strip().lower()
    except OSError:
        return ""


def _detect_node(nodes: Mapping[str, NodeSettings], hostname: str | None) -> str:
    fqdn = _local_fqdn(hostname)
    if not fqdn:
        raise ConfigError("could not determine this host's FQDN; pass --node")
    matches = [
        node_id for node_id, settings in nodes.items() if settings.fqdn and settings.fqdn == fqdn
    ]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise ConfigError(
            f"this host's FQDN {fqdn!r} matches no node; pass --node or set nodes.*.fqdn"
        )
    raise ConfigError(
        f"this host's FQDN {fqdn!r} matches multiple nodes {sorted(matches)}; pass --node"
    )


def load_config(
    path: str | Path,
    *,
    node: str | None = None,
    secrets_path: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
    hostname: str | None = None,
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

    nodes_doc = _section(doc, "nodes")
    if not isinstance(nodes_doc, Mapping) or not nodes_doc:
        raise ConfigError("nodes must be a non-empty mapping of node_id -> settings")
    shared_local = _section(doc, "local")
    nodes: dict[str, NodeSettings] = {}
    for node_id, node_doc in nodes_doc.items():
        if not isinstance(node_doc, Mapping):
            raise ConfigError(f"nodes.{node_id} must be a mapping")
        nodes[str(node_id)] = _parse_node(str(node_id), node_doc, shared_local)
    if len(nodes) != 2:
        raise ConfigError("exactly two nodes must be configured (active/standby pair)")

    selected_id = node.strip() if node else _detect_node(nodes, hostname)
    if selected_id not in nodes:
        raise ConfigError(f"node {selected_id!r} is not defined under nodes")
    selected = nodes[selected_id]
    peer_ids = [nid for nid in nodes if nid != selected_id]
    peer_id = peer_ids[0]
    peer_node = nodes[peer_id]
    peer_url = selected.peer_url or peer_node.advertise

    peer_doc = _section(doc, "peer")
    peer = PeerConfig(
        node_id=peer_id,
        base_url=peer_url.rstrip("/"),
        heartbeat_interval_seconds=float(peer_doc.get("heartbeat_interval_seconds", 10)),
        request_timeout_seconds=float(peer_doc.get("request_timeout_seconds", 5)),
        max_clock_skew_seconds=float(peer_doc.get("max_clock_skew_seconds", 120)),
    )
    api = ApiConfig(bind=selected.api_bind, port=selected.api_port)

    ddns_doc = _section(doc, "ddns")
    domains_raw = ddns_doc.get("domains")
    if not isinstance(domains_raw, list) or not domains_raw:
        raise ConfigError("ddns.domains must be a non-empty list")
    domains = tuple(_parse_domain(index, item) for index, item in enumerate(domains_raw))
    seen: set[str] = set()
    for spec in domains:
        if spec.domain in seen:
            raise ConfigError(f"ddns.domains contains duplicate entry {spec.domain}")
        seen.add(spec.domain)
    ddns = DdnsConfig(
        domains=domains,
        a=bool(ddns_doc.get("a", True)),
        aaaa=bool(ddns_doc.get("aaaa", True)),
    )

    cf_doc = _section(doc, "cloudflare")
    zone_id = str(_require(cf_doc, "zone_id", "cloudflare")).strip()
    proxied = bool(cf_doc.get("proxied", False))
    records = ddns.build_records(global_proxied=proxied, node_ids=nodes)
    cloudflare = CloudflareConfig(
        token_env=str(cf_doc.get("token_env", "CF_API_TOKEN")),
        zone_id=zone_id,
        records=records,
        ttl_seconds=int(cf_doc.get("ttl_seconds", 60)),
        proxied=proxied,
        api_base_url=str(cf_doc.get("api_base_url", "https://api.cloudflare.com/client/v4")).rstrip(
            "/"
        ),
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
        inbound_heartbeat_timeout_seconds=float(
            mon_doc.get("inbound_heartbeat_timeout_seconds", 60)
        ),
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
    if any(node.ipv4 for node in nodes.values()) and len(ip_discovery.ipv4_services) < 2:
        raise ConfigError("ip_discovery.ipv4_services requires at least two services")
    if any(node.ipv6 for node in nodes.values()) and len(ip_discovery.ipv6_services) < 2:
        raise ConfigError("ip_discovery.ipv6_services requires at least two services")

    if not selected.internet_check_urls:
        raise ConfigError(f"nodes.{selected_id}.local.internet_check_urls must not be empty")
    local = LocalChecksConfig(
        caddy_health_url=selected.caddy_health_url,
        caddy_expected_status=selected.caddy_expected_status,
        internet_check_urls=selected.internet_check_urls,
        timeout_seconds=selected.local_timeout_seconds,
    )
    state = StateConfig(db_path=selected.db_path)

    logging_doc = _section(doc, "logging")
    log_level = str(logging_doc.get("level", "INFO")).upper()
    if log_level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise ConfigError(f"unknown logging.level {log_level!r}")

    config = Config(
        node_id=selected_id,
        name=selected.name,
        api=api,
        peer=peer,
        ddns=ddns,
        cloudflare=cloudflare,
        monitoring=monitoring,
        ip_discovery=ip_discovery,
        local=local,
        state=state,
        nodes=nodes,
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
        raise ConfigError(
            "peer shared secret missing: set $WATCHDOGGY_PEER_SECRET or secrets.peer_shared_secret"
        )
    if len(str(peer_secret)) < 16:
        raise ConfigError("peer shared secret must be at least 16 characters")

    secrets = Secrets(cloudflare_token=str(cf_token), peer_shared_secret=str(peer_secret))
    return config, secrets
