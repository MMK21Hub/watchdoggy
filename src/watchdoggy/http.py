from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx2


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


class HttpxHttpClient:
    """Pooled, keep-alive HTTP client built on httpx2.

    TLS verification is on by default. Redirects are surfaced as their raw
    status rather than followed, so health checks see the true response.
    """

    def __init__(self, user_agent: str = "watchdoggy/0.1") -> None:
        self._client = httpx2.Client(
            follow_redirects=False,
            headers={"User-Agent": user_agent},
            limits=httpx2.Limits(max_connections=10, max_keepalive_connections=10, keepalive_expiry=30.0),
        )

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
        try:
            resp = self._client.request(
                method,
                url,
                headers=dict(headers) if headers else None,
                content=body,
                timeout=timeout,
            )
        except (httpx2.HTTPError, httpx2.InvalidURL) as exc:
            raise HttpError(f"{type(exc).__name__}: {exc}") from exc
        return HttpResponse(
            status=resp.status_code,
            body=resp.content,
            headers={k.lower(): v for k, v in resp.headers.items()},
        )

    def close(self) -> None:
        self._client.close()


def get_json(client: HttpClient, url: str, *, headers: Mapping[str, str] | None = None, timeout: float = 5.0) -> Any:
    resp = client.request("GET", url, headers=headers, timeout=timeout)
    if resp.status < 200 or resp.status >= 300:
        raise HttpError(f"HTTP {resp.status} for {url}")
    return resp.json()
