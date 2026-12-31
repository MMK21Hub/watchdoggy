from __future__ import annotations

import json
import random
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .config import CloudflareConfig, RecordSpec
from .http import HttpClient, HttpError, HttpResponse
from .util import backoff_delay, parse_retry_after


class CloudflareError(Exception):
    """Any Cloudflare API failure, including preflight and verification."""


class CloudflareRateLimited(CloudflareError):
    def __init__(self, message: str, retry_after: float | None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class CloudflareRejected(CloudflareError):
    """The API refused the request (HTTP 4xx); retrying cannot help.

    Raised for errors such as a conflicting record (code 81054: a CNAME
    already exists on that host) or an invalid record body.
    """


# 4xx statuses that describe a transient condition rather than a rejected request.
_RETRYABLE_4XX = frozenset({408, 429})


def _is_rejected(status: int) -> bool:
    return 400 <= status < 500 and status not in _RETRYABLE_4XX


class Absent:
    """Desired-state sentinel: the managed record must not exist."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "ABSENT"


ABSENT = Absent()
DesiredRecord = str | None | Absent
ChangeAction = Literal["create", "update", "delete"]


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
    action: ChangeAction
    record_id: str | None
    old_content: str | None
    new_content: str | None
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

    def _error_message(self, method: str, path: str, resp: HttpResponse) -> str:
        try:
            payload = resp.json()
        except HttpError:
            return f"{method} {path} HTTP {resp.status}"
        errors = payload.get("errors") if isinstance(payload, dict) else None
        return f"{method} {path} HTTP {resp.status}: {errors}"

    def _call_payload(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        resp = self._request(method, path, body)
        if _is_rejected(resp.status):
            raise CloudflareRejected(self._error_message(method, path, resp))
        try:
            payload = resp.json()
        except HttpError as exc:
            raise CloudflareError(f"{method} {path} returned non-JSON (HTTP {resp.status})") from exc
        if resp.status < 200 or resp.status >= 300:
            errors = payload.get("errors") if isinstance(payload, dict) else None
            raise CloudflareError(f"{method} {path} HTTP {resp.status}: {errors}")
        if not isinstance(payload, dict):
            raise CloudflareError(f"{method} {path} returned an unexpected payload")
        if payload.get("success") is False:
            raise CloudflareError(f"{method} {path} unsuccessful: {payload.get('errors')}")
        return payload

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        return self._call_payload(method, path, body).get("result")

    def _delete(self, path: str) -> None:
        resp = self._request("DELETE", path)
        if resp.status == 404:
            return
        if _is_rejected(resp.status):
            raise CloudflareRejected(self._error_message("DELETE", path, resp))
        try:
            payload = resp.json()
        except HttpError as exc:
            raise CloudflareError(f"DELETE {path} returned non-JSON (HTTP {resp.status})") from exc
        if resp.status < 200 or resp.status >= 300:
            errors = payload.get("errors") if isinstance(payload, dict) else None
            raise CloudflareError(f"DELETE {path} HTTP {resp.status}: {errors}")
        if isinstance(payload, dict) and payload.get("success") is False:
            raise CloudflareError(f"DELETE {path} unsuccessful: {payload.get('errors')}")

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

    def resolve_optional(self, spec: RecordSpec) -> RemoteRecord | None:
        """Return the single managed record, or None when it is absent.

        Zero or one record is valid because mixed-family nodes create and delete
        records as ownership moves. More than one is ambiguous and remains an error.
        """
        records = [r for r in self.list_records(spec) if r.name.lower() == spec.name.lower()]
        if len(records) > 1:
            raise CloudflareError(
                f"expected at most one {spec.type} record named {spec.name}, found {len(records)}"
            )
        if not records:
            return None
        record = records[0]
        if record.type != spec.type:
            raise CloudflareError(f"record {spec.name} has unexpected type {record.type}")
        return record

    def _list_zone_records(self) -> list[RemoteRecord]:
        """Fetch every DNS record in the zone, following pagination."""
        records: list[RemoteRecord] = []
        page = 1
        while True:
            path = f"/zones/{self._config.zone_id}/dns_records?per_page=100&page={page}"
            payload = self._call_payload("GET", path)
            result = payload.get("result")
            if not isinstance(result, list):
                raise CloudflareError("unexpected zone record list from Cloudflare")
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
            info = payload.get("result_info")
            total_pages = int(info.get("total_pages", page)) if isinstance(info, dict) else page
            if page >= total_pages:
                return records
            page += 1

    def read_records(self) -> dict[str, RemoteRecord | None]:
        """Read the whole zone once and resolve every configured record."""
        by_key: dict[str, list[RemoteRecord]] = {}
        for record in self._list_zone_records():
            by_key.setdefault(record.key.lower(), []).append(record)
        resolved: dict[str, RemoteRecord | None] = {}
        for spec in self._config.records:
            matches = by_key.get(spec.key.lower(), [])
            if len(matches) > 1:
                raise CloudflareError(
                    f"expected at most one {spec.type} record named {spec.name}, found {len(matches)}"
                )
            if not matches:
                resolved[spec.key] = None
                continue
            record = matches[0]
            if record.type != spec.type:
                raise CloudflareError(f"record {spec.name} has unexpected type {record.type}")
            resolved[spec.key] = record
        return resolved

    def preflight(self) -> dict[str, RemoteRecord | None]:
        """Verify token and read the whole zone once. No mutations."""
        self.verify_token()
        return self.read_records()

    def plan(
        self,
        desired: Mapping[str, DesiredRecord],
        resolved: dict[str, RemoteRecord | None] | None = None,
    ) -> list[RecordChange]:
        """Compute needed changes without mutating anything.

        ``desired`` maps record key ("name/type") to:
        - a string: the address the record should hold,
        - ``ABSENT``: the record must not exist,
        - ``None``: the desired state is unknown (e.g. a pinned domain whose
          peer has not advertised an address); the record is left untouched.
        """
        resolved = resolved if resolved is not None else self.preflight()
        plan: list[RecordChange] = []
        for spec in self._config.records:
            intent = desired.get(spec.key)
            if intent is None:
                continue
            if spec.key not in resolved:
                raise CloudflareError(f"preflight did not resolve record {spec.key}")
            record = resolved[spec.key]
            if intent is ABSENT:
                if record is None:
                    continue
                plan.append(
                    RecordChange(
                        spec=spec,
                        action="delete",
                        record_id=record.id,
                        old_content=record.content,
                        new_content=None,
                        ttl=self._config.ttl_seconds,
                        proxied=spec.proxied,
                    )
                )
                continue
            if not isinstance(intent, str):
                raise CloudflareError(f"invalid desired state for {spec.key}: {intent!r}")
            if record is None:
                plan.append(
                    RecordChange(
                        spec=spec,
                        action="create",
                        record_id=None,
                        old_content=None,
                        new_content=intent,
                        ttl=self._config.ttl_seconds,
                        proxied=spec.proxied,
                    )
                )
                continue
            if record.matches(spec, intent, self._config.ttl_seconds):
                continue
            plan.append(
                RecordChange(
                    spec=spec,
                    action="update",
                    record_id=record.id,
                    old_content=record.content,
                    new_content=intent,
                    ttl=self._config.ttl_seconds,
                    proxied=spec.proxied,
                )
            )
        return plan

    def apply_change(self, change: RecordChange) -> None:
        """Apply one create/update/delete and verify it. Idempotent."""
        if change.action == "create":
            self._apply_create(change)
        elif change.action == "delete":
            self._apply_delete(change)
        elif change.action == "update":
            self._apply_update(change)
        else:
            raise CloudflareError(f"unknown record action {change.action!r}")

    def _note_effective_ttl(self, change: RecordChange, result: Any) -> None:
        if not isinstance(result, dict):
            return
        effective_ttl = int(result.get("ttl", change.ttl))
        if effective_ttl != change.ttl:
            self._effective_ttl_notes[change.spec.key] = effective_ttl

    def _patch_record(self, record_id: str, change: RecordChange) -> None:
        body = {
            "content": change.new_content,
            "ttl": change.ttl,
            "proxied": change.proxied,
        }
        result = self._call("PATCH", f"/zones/{self._config.zone_id}/dns_records/{record_id}", body)
        self._note_effective_ttl(change, result)

    def _apply_update(self, change: RecordChange) -> None:
        if change.record_id is None:
            raise CloudflareError(f"update {change.spec.key} has no record id")
        if change.new_content is None:
            raise CloudflareError(f"update {change.spec.key} has no content")
        self._patch_record(change.record_id, change)
        change.applied = True
        change.verified = True

    def _apply_create(self, change: RecordChange) -> None:
        if change.new_content is None:
            raise CloudflareError(f"create {change.spec.key} has no content")
        existing = self.resolve_optional(change.spec)
        if existing is not None:
            # A previous attempt may have created the record before its response
            # was lost; converge it with a PATCH rather than creating a duplicate.
            change.record_id = existing.id
            self._patch_record(existing.id, change)
            change.applied = True
            change.verified = True
            return
        body = {
            "type": change.spec.type,
            "name": change.spec.name,
            "content": change.new_content,
            "ttl": change.ttl,
            "proxied": change.proxied,
        }
        result = self._call("POST", f"/zones/{self._config.zone_id}/dns_records", body)
        if not isinstance(result, dict) or "id" not in result:
            raise CloudflareError(f"create {change.spec.key} returned no record id")
        change.record_id = str(result["id"])
        self._note_effective_ttl(change, result)
        change.applied = True
        change.verified = True

    def _apply_delete(self, change: RecordChange) -> None:
        existing = self.resolve_optional(change.spec)
        if existing is not None:
            path = f"/zones/{self._config.zone_id}/dns_records/{existing.id}"
            self._delete(path)
            change.record_id = existing.id
        change.applied = True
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
        """Apply one change, retrying only transient failures.

        ``CloudflareRejected`` propagates immediately: a rejected request
        fails the same way however many times it is repeated.
        """
        last_error: Exception | None = None
        for attempt in range(1, self._config.max_attempts + 1):
            try:
                self.apply_change(change)
                return
            except CloudflareRateLimited as exc:
                last_error = exc
                self._wait(exc.retry_after if exc.retry_after is not None else backoff_delay(attempt, rng=self._rng))
            except CloudflareRejected:
                raise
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
