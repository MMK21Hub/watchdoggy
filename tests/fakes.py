from __future__ import annotations

import json
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlsplit

from watchdoggy.http import HttpResponse


@dataclass
class FakeEcho:
    """Serves public-IP echo endpoints keyed by host/path."""

    addresses: dict[str, str] = field(default_factory=dict)
    status: int = 200
    body_override: str | None = None

    def handler(self, method: str, url: str, *, headers=None, body=None, timeout=5.0) -> HttpResponse:
        if self.body_override is not None:
            return HttpResponse(self.status, self.body_override.encode())
        parsed = urlsplit(url)
        key = f"{parsed.hostname}{parsed.path}"
        value = self.addresses.get(key, self.addresses.get(parsed.path, ""))
        if not value:
            return HttpResponse(404, b"no")
        return HttpResponse(self.status, value.encode())


@dataclass
class FakeCaddy:
    ok: bool = True
    status: int = 200
    calls: int = 0

    def handler(self, method: str, url: str, *, headers=None, body=None, timeout=5.0) -> HttpResponse:
        self.calls += 1
        return HttpResponse(self.status if self.ok else 503, b"{}")


@dataclass
class FakeInternet:
    ok: bool = True
    status: int = 200

    def handler(self, method: str, url: str, *, headers=None, body=None, timeout=5.0) -> HttpResponse:
        return HttpResponse(self.status if self.ok else 500, b"ok")


class RoutingHttpClient:
    """Routes requests to handlers by URL prefix; falls back to a real client.

    Fake-handled prefixes cover Cloudflare, echo services and health checks;
    anything else (e.g. loopback peer APIs) goes over the real network so the
    integration harness exercises the actual wire protocol.
    """

    def __init__(self, fallback=None) -> None:
        self.routes: list[tuple[str, Any]] = []
        self.calls: list[tuple[str, str, bytes | None]] = []
        self._fallback = fallback

    def add(self, prefix: str, handler) -> None:
        self.routes.append((prefix, handler))

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 5.0,
    ) -> HttpResponse:
        self.calls.append((method, url, body))
        for prefix, handler in self.routes:
            if url.startswith(prefix):
                return handler(method, url, headers=headers, body=body, timeout=timeout)
        if self._fallback is not None:
            return self._fallback.request(method, url, headers=headers, body=body, timeout=timeout)
        from watchdoggy.http import HttpError

        raise HttpError(f"connection refused: {method} {url}")


# -- fake Cloudflare -------------------------------------------------
class FakeCloudflare:
    """In-memory Cloudflare DNS API v4 subset with record storage."""

    def __init__(self, zone_id: str = "example.com") -> None:
        self.zone_id = zone_id
        self.records: dict[str, dict[str, Any]] = {}
        self.token_valid = True
        self.fail_preflight = False
        self.fail_patch_keys: set[str] = set()
        self.reject_patch_keys: set[str] = set()
        self.fail_create_keys: set[str] = set()
        self.fail_delete_keys: set[str] = set()
        self.fail_patch_after: int | None = None
        self.patch_attempts = 0
        self.rate_limit_next = 0
        self.mutations: list[dict[str, Any]] = []
        self.verify_token_calls = 0
        self._created = 0
        self._lock = threading.Lock()

    def _next_id(self) -> str:
        self._created += 1
        rid = f"created-{self._created}"
        while rid in self.records:
            self._created += 1
            rid = f"created-{self._created}"
        return rid

    def add_record(self, rid: str, name: str, rtype: str, content: str, ttl: int = 60, proxied: bool = False) -> None:
        self.records[rid] = {
            "id": rid,
            "name": name,
            "type": rtype,
            "content": content,
            "ttl": ttl,
            "proxied": proxied,
        }

    def handler(self, method: str, url: str, *, headers=None, body=None, timeout=5.0) -> HttpResponse:
        parsed = urlsplit(url)
        path = parsed.path
        query = parse_qs(parsed.query)
        with self._lock:
            if path == "/client/v4/user/tokens/verify":
                self.verify_token_calls += 1
                if not self.token_valid:
                    return self._json(403, {"success": False, "errors": [{"code": 1000}]})
                return self._json(200, {"success": True, "result": {"status": "active"}})

            if self.fail_preflight and method == "GET" and "/dns_records" in path:
                return self._json(500, {"success": False, "errors": [{"code": 1}]})

            if self.rate_limit_next > 0 and method == "PATCH":
                self.rate_limit_next -= 1
                return HttpResponse(429, json.dumps({"success": False}).encode(), {"retry-after": "0"})

            zone_prefix = f"/client/v4/zones/{self.zone_id}/dns_records"
            if path == zone_prefix and method == "GET":
                rtype = query.get("type", [None])[0]
                name = query.get("name", [None])[0]
                found = [
                    r for r in self.records.values()
                    if (rtype is None or r["type"] == rtype)
                    and (name is None or r["name"].lower() == name.rstrip(".").lower())
                ]
                return self._json(200, {"success": True, "result": found})

            if path == zone_prefix and method == "POST":
                payload = json.loads(body or b"{}")
                name = str(payload.get("name", "")).rstrip(".")
                rtype = str(payload.get("type", ""))
                key = f"{name}/{rtype}"
                if key in self.fail_create_keys:
                    return self._json(500, {"success": False, "errors": [{"code": 4}]})
                rid = self._next_id()
                record = {
                    "id": rid,
                    "name": name,
                    "type": rtype,
                    "content": str(payload.get("content", "")),
                    "ttl": int(payload.get("ttl", 60)),
                    "proxied": bool(payload.get("proxied", False)),
                }
                self.records[rid] = record
                self.mutations.append({"method": "POST", "id": rid, **payload})
                return self._json(200, {"success": True, "result": record})

            match = re.fullmatch(rf"{re.escape(zone_prefix)}/([^/]+)", path)
            if match:
                rid = match.group(1)
                record = self.records.get(rid)
                if record is None:
                    return self._json(404, {"success": False, "errors": [{"code": 81044}]})
                if method == "GET":
                    return self._json(200, {"success": True, "result": record})
                if method == "PATCH":
                    key = f"{record['name']}/{record['type']}"
                    self.patch_attempts += 1
                    if key in self.reject_patch_keys:
                        return self._json(
                            400,
                            {
                                "success": False,
                                "errors": [
                                    {
                                        "code": 81054,
                                        "message": "A CNAME record with that host already exists.",
                                    }
                                ],
                            },
                        )
                    if key in self.fail_patch_keys:
                        return self._json(500, {"success": False, "errors": [{"code": 2}]})
                    if self.fail_patch_after is not None and self.patch_attempts > self.fail_patch_after:
                        return self._json(500, {"success": False, "errors": [{"code": 3}]})
                    payload = json.loads(body or b"{}")
                    record.update(
                        {
                            "content": payload.get("content", record["content"]),
                            "ttl": payload.get("ttl", record["ttl"]),
                            "proxied": payload.get("proxied", record["proxied"]),
                        }
                    )
                    self.mutations.append({"id": rid, **payload})
                    return self._json(200, {"success": True, "result": record})
                if method == "DELETE":
                    key = f"{record['name']}/{record['type']}"
                    if key in self.fail_delete_keys:
                        return self._json(500, {"success": False, "errors": [{"code": 5}]})
                    del self.records[rid]
                    self.mutations.append(
                        {
                            "method": "DELETE",
                            "id": rid,
                            "name": record["name"],
                            "type": record["type"],
                        }
                    )
                    return self._json(200, {"success": True, "result": {"id": rid}})
            return self._json(404, {"success": False, "errors": [{"code": 7000}]})

    @staticmethod
    def _json(status: int, payload: dict) -> HttpResponse:
        return HttpResponse(status, json.dumps(payload).encode())

    def record_for(self, name: str, rtype: str) -> dict[str, Any]:
        for record in self.records.values():
            if record["name"] == name and record["type"] == rtype:
                return record
        raise KeyError(f"{name} {rtype}")
