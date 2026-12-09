from __future__ import annotations

import http.client
import json
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol


class HttpError(Exception):
    """Transport-level failure (DNS, connect, TLS, timeout)."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)

    def json(self) -> Any:
        if not self.body:
            raise HttpError("empty response body")
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HttpError(f"invalid JSON response: {exc}") from exc

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class HttpClient(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 5.0,
    ) -> HttpResponse: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Surface 3xx responses instead of following them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibHttpClient:
    """Bounded-timeout HTTP client built on urllib.

    TLS verification is on by default. Redirects are surfaced as their raw
    status rather than followed, so health checks see the true response.
    """

    def __init__(self, user_agent: str = "watchdoggy/0.1") -> None:
        self._user_agent = user_agent
        self._ssl_context = ssl.create_default_context()
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 5.0,
    ) -> HttpResponse:
        if timeout <= 0:
            raise HttpError("request timeout must be positive")
        merged = {"User-Agent": self._user_agent}
        if headers:
            merged.update(headers)
        req = urllib.request.Request(url, data=body, method=method, headers=merged)
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                return HttpResponse(
                    status=resp.status,
                    body=resp.read(),
                    headers={k.lower(): v for k, v in resp.headers.items()},
                )
        except urllib.error.HTTPError as exc:
            raw = b""
            try:
                raw = exc.read()
            except Exception:  # noqa: BLE001, S110 - body best-effort on HTTP errors
                pass
            headers_map = {k.lower(): v for k, v in (exc.headers or {}).items()}
            return HttpResponse(status=exc.code, body=raw, headers=headers_map)
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, http.client.HTTPException, OSError) as exc:
            raise HttpError(f"{type(exc).__name__}: {exc}") from exc


def get_json(client: HttpClient, url: str, *, headers: Mapping[str, str] | None = None, timeout: float = 5.0) -> Any:
    resp = client.request("GET", url, headers=headers, timeout=timeout)
    if resp.status < 200 or resp.status >= 300:
        raise HttpError(f"HTTP {resp.status} for {url}")
    return resp.json()
