from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .clock import Clock
from .http import HttpClient, HttpError
from .models import IpFamily, IpObservation


@dataclass(frozen=True)
class DiscoveryResult:
    ipv4: str | None
    ipv6: str | None
    error: str = ""
    required_families: tuple[IpFamily, ...] = (IpFamily.V4, IpFamily.V6)

    @property
    def complete(self) -> bool:
        return all(
            (self.ipv4 if family is IpFamily.V4 else self.ipv6) is not None
            for family in self.required_families
        )


def is_usable_public_address(value: str, family: IpFamily) -> bool:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if addr.version != family.version:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    ):
        return False
    return not (isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None)


class IpDiscovery:
    """Discovers the node's public addresses from multiple HTTPS echo services.

    A family is only returned when at least two services respond and all
    successful responses agree. Any disagreement rejects the family.
    """

    def __init__(
        self,
        client: HttpClient,
        ipv4_services: tuple[str, ...],
        ipv6_services: tuple[str, ...],
        *,
        timeout: float = 5.0,
        clock: Clock | None = None,
        required_families: tuple[IpFamily, ...] = (IpFamily.V4, IpFamily.V6),
    ) -> None:
        if not required_families:
            raise ValueError("required_families must not be empty")
        self._client = client
        self._ipv4 = ipv4_services
        self._ipv6 = ipv6_services
        self._timeout = timeout
        self._clock = clock
        self._required = tuple(sorted(set(required_families), key=lambda family: family.version))

    def discover(self) -> DiscoveryResult:
        v4: str | None = None
        v6: str | None = None
        errors: list[str] = []
        if IpFamily.V4 in self._required:
            v4, v4_error = self._discover_family(IpFamily.V4, self._ipv4)
            if v4_error:
                errors.append(v4_error)
        if IpFamily.V6 in self._required:
            v6, v6_error = self._discover_family(IpFamily.V6, self._ipv6)
            if v6_error:
                errors.append(v6_error)
        return DiscoveryResult(
            ipv4=v4,
            ipv6=v6,
            error="; ".join(errors),
            required_families=self._required,
        )

    def _discover_family(
        self, family: IpFamily, services: tuple[str, ...]
    ) -> tuple[str | None, str]:
        answers: dict[str, list[str]] = {}
        failures: list[str] = []
        for url in services:
            try:
                resp = self._client.request("GET", url, headers={"Accept": "text/plain"}, timeout=self._timeout)
            except HttpError as exc:
                failures.append(f"{url}: {exc}")
                continue
            if resp.status != 200:
                failures.append(f"{url}: HTTP {resp.status}")
                continue
            candidate = resp.text().strip()
            if not is_usable_public_address(candidate, family):
                failures.append(f"{url}: rejected address {candidate!r}")
                continue
            answers.setdefault(candidate, []).append(url)
        if len(answers) > 1:
            return None, f"{family.label} echo disagreement: {sorted(answers)}"
        if not answers:
            detail = (
                f"{family.label} discovery failed: " + "; ".join(failures)
                if failures
                else f"{family.label} no services"
            )
            return None, detail
        address = next(iter(answers))
        if len(next(iter(answers.values()))) < 2:
            return None, f"{family.label} address {address} confirmed by only one service"
        return address, ""

    def observe(self) -> IpObservation:
        result = self.discover()
        if self._clock is not None:
            observed_at = self._clock.monotonic() if result.complete else None
        else:
            observed_at = None
        return IpObservation(
            ipv4=result.ipv4,
            ipv6=result.ipv6,
            observed_at=observed_at,
            error=result.error,
            required_families=result.required_families,
        )
