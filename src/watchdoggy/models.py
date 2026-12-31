from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .clock import utc_iso


class Role(StrEnum):
    UNINITIALISED = "UNINITIALISED"
    STANDBY = "STANDBY"
    PRIMARY = "PRIMARY"
    TAKING_OVER = "TAKING_OVER"
    DEGRADED = "DEGRADED"
    CONFLICT = "CONFLICT"


class IpFamily(StrEnum):
    """Public IP address family.

    Named like Rust's ``V4``/``V6`` variants; the string value matches the
    ``ipv4``/``ipv6`` keys used in configuration.
    """

    V4 = "ipv4"
    V6 = "ipv6"

    @property
    def version(self) -> int:
        return 4 if self is IpFamily.V4 else 6

    @property
    def record_type(self) -> str:
        return "A" if self is IpFamily.V4 else "AAAA"

    @property
    def label(self) -> str:
        return f"IPv{self.version}"

    @classmethod
    def from_version(cls, version: int) -> IpFamily:
        if version == 4:
            return cls.V4
        if version == 6:
            return cls.V6
        raise ValueError(f"unsupported IP family version {version!r}")

    @classmethod
    def from_record_type(cls, record_type: str) -> IpFamily:
        if record_type == "A":
            return cls.V4
        if record_type == "AAAA":
            return cls.V6
        raise ValueError(f"unsupported DNS record type {record_type!r}")


ACTIVE_ROLES = frozenset({Role.PRIMARY, Role.TAKING_OVER})
INERT_ROLES = frozenset({Role.UNINITIALISED, Role.CONFLICT})


class CheckClass(StrEnum):
    ICMP = "icmp"
    HTTP = "http"
    INBOUND_HEARTBEAT = "inbound_heartbeat"
    OUTBOUND_HEARTBEAT = "outbound_heartbeat"


ALL_CHECK_CLASSES: tuple[CheckClass, ...] = (
    CheckClass.ICMP,
    CheckClass.HTTP,
    CheckClass.INBOUND_HEARTBEAT,
    CheckClass.OUTBOUND_HEARTBEAT,
)


@dataclass(frozen=True)
class CheckSample:
    cls: CheckClass
    ok: bool
    at: float
    detail: str = ""

    def to_json(self) -> dict[str, Any]:
        return {"class": str(self.cls), "ok": self.ok, "at": self.at, "detail": self.detail}


@dataclass
class FailureWindow:
    """Tracks continuous failure of specific check classes."""

    started_at: float | None = None
    last_ok: dict[CheckClass, float] = field(default_factory=dict)
    consecutive_failures: dict[CheckClass, int] = field(default_factory=dict)

    def record_success(self, cls: CheckClass, at: float) -> None:
        self.last_ok[cls] = at
        self.consecutive_failures[cls] = 0

    def record_failure(self, cls: CheckClass, at: float) -> None:
        self.consecutive_failures[cls] = self.consecutive_failures.get(cls, 0) + 1
        if self.started_at is None:
            self.started_at = at

    def any_success(self, cls: CheckClass, since: float) -> bool:
        return self.last_ok.get(cls, float("-inf")) >= since

    def reset(self) -> None:
        self.started_at = None
        self.consecutive_failures.clear()


@dataclass
class IpObservation:
    ipv4: str | None = None
    ipv6: str | None = None
    observed_at: float | None = None
    error: str = ""
    required_families: tuple[IpFamily, ...] = (IpFamily.V4, IpFamily.V6)

    @property
    def complete(self) -> bool:
        return all(
            (self.ipv4 if family is IpFamily.V4 else self.ipv6) is not None
            for family in self.required_families
        )

    def to_json(self) -> dict[str, Any]:
        return {
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "observed_at": self.observed_at,
            "error": self.error,
            "required_families": [family.value for family in self.required_families],
        }


@dataclass(frozen=True)
class PeerHeartbeat:
    node_id: str
    role: str
    ipv4: str | None
    ipv6: str | None
    common_fingerprint: str
    timestamp: str
    sequence: int
    nonce: str

    def to_json(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "role": self.role,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "common_fingerprint": self.common_fingerprint,
            "timestamp": self.timestamp,
            "sequence": self.sequence,
            "nonce": self.nonce,
        }

    @staticmethod
    def from_mapping(data: Any) -> PeerHeartbeat:
        if not isinstance(data, dict):
            raise TypeError("heartbeat payload must be an object")
        try:
            return PeerHeartbeat(
                node_id=str(data["node_id"]),
                role=str(data["role"]),
                ipv4=_optional_str(data.get("ipv4")),
                ipv6=_optional_str(data.get("ipv6")),
                common_fingerprint=str(data["common_fingerprint"]),
                timestamp=str(data["timestamp"]),
                sequence=int(data["sequence"]),
                nonce=str(data["nonce"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"malformed heartbeat: {exc}") from exc


def _optional_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


@dataclass
class PeerView:
    heartbeat: PeerHeartbeat | None = None
    received_at: float | None = None
    last_error: str = ""
    last_attempt_at: float | None = None

    def to_json(self) -> dict[str, Any]:
        return {
            "heartbeat": self.heartbeat.to_json() if self.heartbeat else None,
            "received_at": self.received_at,
            "last_error": self.last_error,
            "last_attempt_at": self.last_attempt_at,
        }


@dataclass
class DnsVerification:
    verified: bool = False
    detail: str = ""
    at: str | None = None
    records: list[dict[str, Any]] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "detail": self.detail,
            "at": self.at,
            "records": self.records,
        }


def now_iso() -> str:
    return utc_iso()
