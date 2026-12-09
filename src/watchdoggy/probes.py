from __future__ import annotations

import ipaddress
import platform
import subprocess
from dataclasses import dataclass
from typing import Protocol

from .http import HttpClient, HttpError


class Prober(Protocol):
    def icmp(self, address: str, *, timeout: float) -> bool: ...

    def http_status(self, url: str, *, expected_status: int, timeout: float) -> tuple[bool, str]: ...


class SystemProber:
    """Real ICMP and HTTP probes with bounded timeouts."""

    def __init__(self, client: HttpClient) -> None:
        self._client = client

    def icmp(self, address: str, *, timeout: float) -> bool:
        try:
            addr = ipaddress.ip_address(address)
        except ValueError:
            return False
        try:
            if platform.system() == "Windows":
                args = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), str(addr)]
            elif addr.version == 6:
                args = ["ping", "-6", "-c", "1", "-W", str(max(1, int(round(timeout)))), str(addr)]
            else:
                args = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), str(addr)]
            completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
                args,
                capture_output=True,
                timeout=max(1.0, timeout + 2.0),
                check=False,
            )
            return completed.returncode == 0
        except (OSError, subprocess.SubprocessError, ValueError):
            return False

    def http_status(self, url: str, *, expected_status: int, timeout: float) -> tuple[bool, str]:
        try:
            resp = self._client.request("GET", url, headers={"Accept": "*/*"}, timeout=timeout)
        except HttpError as exc:
            return False, str(exc)
        if resp.status == expected_status:
            return True, f"HTTP {resp.status}"
        return False, f"HTTP {resp.status} (expected {expected_status})"


@dataclass(frozen=True)
class LocalCheckResult:
    caddy_ok: bool
    internet_ok: bool
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.caddy_ok and self.internet_ok


class LocalChecker:
    """Checks this node's Caddy admin/health endpoint and internet reachability."""

    def __init__(
        self,
        prober: Prober,
        *,
        caddy_url: str,
        caddy_expected_status: int,
        internet_urls: tuple[str, ...],
        timeout: float,
    ) -> None:
        self._prober = prober
        self._caddy_url = caddy_url
        self._caddy_status = caddy_expected_status
        self._internet_urls = internet_urls
        self._timeout = timeout

    def check(self) -> LocalCheckResult:
        caddy_ok, caddy_detail = self._prober.http_status(
            self._caddy_url, expected_status=self._caddy_status, timeout=self._timeout
        )
        internet_ok = False
        internet_details: list[str] = []
        for url in self._internet_urls:
            ok, detail = self._prober.http_status(url, expected_status=200, timeout=self._timeout)
            internet_details.append(f"{url}={detail}")
            if ok:
                internet_ok = True
                break
        detail = f"caddy={caddy_detail}; internet={'; '.join(internet_details) or 'none'}"
        return LocalCheckResult(caddy_ok=caddy_ok, internet_ok=internet_ok, detail=detail)
