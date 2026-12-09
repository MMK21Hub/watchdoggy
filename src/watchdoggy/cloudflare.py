from __future__ import annotations

import json
import random
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .config import CloudflareConfig, RecordSpec
from .http import HttpClient, HttpError, HttpResponse
from .util import backoff_delay, parse_retry_after


class CloudflareError(Exception):
    """Any Cloudflare API failure, including preflight and verification."""


class CloudflareRateLimited(CloudflareError):
    def __init__(self, message: str, retry_after: float | None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


@dataclass(frozen=True)
class RemoteRecord:
    id: str
    name: str
    type: str
    content: str
    proxied: bool
    ttl: int

    @property
    def key(self) -> str:
        return f"{self.name}/{self.type}"

    def matches(self, spec: RecordSpec, content: str, ttl: int, effective_ttl: int | None = None) -> bool:
        same_content = self.content.strip().lower() == content.strip().lower()
        same_proxy = bool(self.proxied) == bool(spec.proxied)
        expected_ttl = effective_ttl if effective_ttl is not None else ttl
        # Cloudflare uses ttl=1 for "automatic"; proxied records often report 1.
        ttl_ok = self.ttl == expected_ttl or (spec.proxied and self.ttl in (1, expected_ttl))
        return same_content and same_proxy and ttl_ok


@dataclass
class RecordChange:
    spec: RecordSpec
    record_id: str
    old_content: str
    new_content: str
    ttl: int
    proxied: bool
    applied: bool = False
    verified: bool = False


class CloudflareClient:
    def __init__(
        self,
        client: HttpClient,
        config: CloudflareConfig,
        token: str,
        *,
        timeout: float = 10.0,
        rng: random.Random | None = None,
        sleep=None,
    ) -> None:
        self._client = client
        self._config = config
        self._token = token
        self._timeout = timeout
        self._rng = rng or random.Random()
        self._sleep = sleep
        self._effective_ttl_notes: dict[str, int] = {}

    # -- HTTP helpers --------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> HttpResponse:
        url = f"{self._config.api_base_url}{path}"
        payload = json.dumps(body).encode() if body is not None else None
        try:
            resp = self._client.request(
                method, url, headers=self._headers(), body=payload, timeout=self._timeout
            )
        except HttpError as exc:
            raise CloudflareError(f"{method} {path} failed: {exc}") from exc
        if resp.status == 429:
            raise CloudflareRateLimited(
                f"{method} {path} rate limited", parse_retry_after(resp.headers.get("retry-after"))
            )
        return resp

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        resp = self._request(method, path, body)
        try:
            payload = resp.json()
        except HttpError as exc:
            raise CloudflareError(f"{method} {path} returned non-JSON (HTTP {resp.status})") from exc
        if resp.status < 200 or resp.status >= 300:
            errors = payload.get("errors") if isinstance(payload, dict) else None
            raise CloudflareError(f"{method} {path} HTTP {resp.status}: {errors}")
        if isinstance(payload, dict) and payload.get("success") is False:
            raise CloudflareError(f"{method} {path} unsuccessful: {payload.get('errors')}")
        return payload.get("result") if isinstance(payload, dict) else None

    # -- public API ----------------------------------------------------
    def verify_token(self) -> None:
        self._call("GET", "/user/tokens/verify")

    def list_records(self, spec: RecordSpec) -> list[RemoteRecord]:
        from urllib.parse import quote

        query = f"?type={spec.type}&name={quote(spec.name)}&per_page=100"
        result = self._call("GET", f"/zones/{self._config.zone_id}/dns_records{query}")
        if not isinstance(result, list):
            raise CloudflareError(f"unexpected record list for {spec.name}")
        records: list[RemoteRecord] = []
        for item in result:
            if not isinstance(item, dict):
                raise CloudflareError("malformed record entry from Cloudflare")
            try:
                records.append(
                    RemoteRecord(
                        id=str(item["id"]),
                        name=str(item["name"]).rstrip("."),
                        type=str(item["type"]),
                        content=str(item["content"]),
                        proxied=bool(item.get("proxied", False)),
                        ttl=int(item.get("ttl", 1)),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise CloudflareError(f"malformed record entry: {exc}") from exc
        return records

    def resolve_one(self, spec: RecordSpec) -> RemoteRecord:
        """Return the single managed record, enforcing exactly-one semantics."""
        records = [r for r in self.list_records(spec) if r.name.lower() == spec.name.lower()]
        if len(records) != 1:
            raise CloudflareError(
                f"expected exactly one {spec.type} record named {spec.name}, found {len(records)}"
            )
        record = records[0]
        if record.type != spec.type:
            raise CloudflareError(f"record {spec.name} has unexpected type {record.type}")
        return record

    def preflight(self) -> dict[str, RemoteRecord]:
        """Verify token plus every configured record lookup. No mutations."""
        self.verify_token()
        resolved: dict[str, RemoteRecord] = {}
        for spec in self._config.records:
            resolved[spec.key] = self.resolve_one(spec)
        return resolved

    def plan(
        self, desired: Mapping[str, str | None], resolved: dict[str, RemoteRecord] | None = None
    ) -> list[RecordChange]:
        """Compute needed changes without mutating anything.

        ``desired`` maps record key ("name/type") to the address it should hold.
        A ``None`` value means the desired address is not currently known (e.g. a
        domain pinned to an offline peer); that record is left untouched.
        """
        resolved = resolved if resolved is not None else self.preflight()
        plan: list[RecordChange] = []
        for spec in self._config.records:
            content = desired.get(spec.key)
            if content is None:
                continue
            record = resolved[spec.key]
            if record.matches(spec, content, self._config.ttl_seconds):
                continue
            plan.append(
                RecordChange(
                    spec=spec,
                    record_id=record.id,
                    old_content=record.content,
                    new_content=content,
                    ttl=self._config.ttl_seconds,
                    proxied=spec.proxied,
                )
            )
        return plan

    def apply_change(self, change: RecordChange) -> None:
        """Update one record and verify it by reading back. Idempotent."""
        body = {
            "content": change.new_content,
            "ttl": change.ttl,
            "proxied": change.proxied,
        }
        self._call("PATCH", f"/zones/{self._config.zone_id}/dns_records/{change.record_id}", body)
        change.applied = True
        self._verify(change)

    def _verify(self, change: RecordChange) -> None:
        result = self._call("GET", f"/zones/{self._config.zone_id}/dns_records/{change.record_id}")
        if not isinstance(result, dict):
            raise CloudflareError(f"record {change.spec.key} read-back was empty")
        content = str(result.get("content", "")).strip().lower()
        if content != change.new_content.strip().lower():
            raise CloudflareError(
                f"record {change.spec.key} read-back mismatch: {content!r} != {change.new_content!r}"
            )
        effective_ttl = int(result.get("ttl", change.ttl))
        if effective_ttl != change.ttl:
            self._effective_ttl_notes[change.spec.key] = effective_ttl
        change.verified = True

    def apply_all(
        self,
        changes: list[RecordChange],
        *,
        on_progress=None,
    ) -> list[RecordChange]:
        """Apply changes forward with bounded retries and rate-limit handling.

        Stops at the first change that cannot be applied so the caller can
        persist progress and resume forward later.
        """
        remaining = list(changes)
        for change in remaining:
            self.update_record(change)
            if on_progress is not None:
                on_progress()
        return [c for c in changes if c.applied and c.verified]

    def update_record(self, change: RecordChange) -> None:
        last_error: Exception | None = None
        for attempt in range(1, self._config.max_attempts + 1):
            try:
                self.apply_change(change)
                return
            except CloudflareRateLimited as exc:
                last_error = exc
                self._wait(exc.retry_after if exc.retry_after is not None else backoff_delay(attempt, rng=self._rng))
            except CloudflareError as exc:
                last_error = exc
                self._wait(backoff_delay(attempt, rng=self._rng))
        raise CloudflareError(
            f"failed to update {change.spec.key} after {self._config.max_attempts} attempts: {last_error}"
        )

    def _wait(self, seconds: float) -> None:
        seconds = max(0.0, min(seconds, 120.0))
        if self._sleep is not None:
            self._sleep(seconds)
        else:
            import time

            time.sleep(seconds)

    @property
    def effective_ttl_notes(self) -> dict[str, int]:
        return dict(self._effective_ttl_notes)
