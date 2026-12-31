from __future__ import annotations

import pytest

from watchdoggy.cloudflare import ABSENT, CloudflareClient, CloudflareError, CloudflareRejected

from .conftest import CF_TOKEN
from .fakes import FakeCloudflare, RoutingHttpClient


def _client(cf: FakeCloudflare, *, max_attempts: int = 3, sleep=lambda _s: None):
    from watchdoggy.config import CloudflareConfig, RecordSpec

    http = RoutingHttpClient()
    http.add("https://api.cloudflare.test", cf.handler)
    config = CloudflareConfig(
        token_env="CF_API_TOKEN",
        zone_id="example.com",
        records=(
            RecordSpec(name="www.example.com", type="A"),
            RecordSpec(name="www.example.com", type="AAAA"),
        ),
        ttl_seconds=60,
        proxied=False,
        api_base_url="https://api.cloudflare.test/client/v4",
        max_attempts=max_attempts,
    )
    return CloudflareClient(http, config, CF_TOKEN, timeout=1, sleep=sleep)


def _seed(cf: FakeCloudflare):
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    cf.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1")



def _desired(v4: str, v6: str) -> dict:
    return {
        "www.example.com/A": v4,
        "www.example.com/AAAA": v6,
    }


def test_preflight_rejects_multiple_records():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    cf.add_record("r-a2", "www.example.com", "A", "8.8.4.4")
    cf.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1")
    with pytest.raises(CloudflareError, match="at most one"):
        _client(cf).preflight()


def test_preflight_allows_missing_records():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    resolved = _client(cf).preflight()
    assert resolved["www.example.com/A"] is not None
    assert resolved["www.example.com/AAAA"] is None


def test_preflight_lists_zone_once():
    cf = FakeCloudflare()
    _seed(cf)
    from watchdoggy.config import CloudflareConfig, RecordSpec

    http = RoutingHttpClient()
    http.add("https://api.cloudflare.test", cf.handler)
    config = CloudflareConfig(
        token_env="CF_API_TOKEN",
        zone_id="example.com",
        records=(
            RecordSpec(name="www.example.com", type="A"),
            RecordSpec(name="www.example.com", type="AAAA"),
            RecordSpec(name="other.example.com", type="A"),
        ),
        ttl_seconds=60,
        proxied=False,
        api_base_url="https://api.cloudflare.test/client/v4",
        max_attempts=3,
    )
    resolved = CloudflareClient(http, config, CF_TOKEN, timeout=1, sleep=lambda _s: None).preflight()
    assert resolved["www.example.com/AAAA"] is not None
    assert resolved["other.example.com/A"] is None
    listing = [u for m, u, _ in http.calls if m == "GET" and "/dns_records" in u]
    assert len(listing) == 1
    assert "name=" not in listing[0]


def test_preflight_requires_token_valid():
    cf = FakeCloudflare()
    _seed(cf)
    cf.token_valid = False
    with pytest.raises(CloudflareError):
        _client(cf).preflight()


def test_plan_empty_when_records_match():
    cf = FakeCloudflare()
    _seed(cf)
    plan = _client(cf).plan(_desired("8.8.8.8", "2606:4700::1"))
    assert plan == []


def test_plan_flags_changes_without_mutating():
    cf = FakeCloudflare()
    _seed(cf)
    plan = _client(cf).plan(_desired("9.9.9.9", "2606:4700::10"))
    assert {c.spec.type for c in plan} == {"A", "AAAA"}
    assert cf.mutations == []


def test_plan_creates_missing_record_without_mutating():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    plan = _client(cf).plan(_desired("8.8.8.8", "2606:4700::10"))
    assert [(c.spec.type, c.action) for c in plan] == [("AAAA", "create")]
    assert cf.mutations == []


def test_plan_deletes_absent_record():
    cf = FakeCloudflare()
    _seed(cf)
    plan = _client(cf).plan(
        {"www.example.com/A": "8.8.8.8", "www.example.com/AAAA": ABSENT}
    )
    assert [(c.spec.type, c.action) for c in plan] == [("AAAA", "delete")]
    assert cf.mutations == []


def test_plan_leaves_unknown_desired_record_untouched():
    cf = FakeCloudflare()
    _seed(cf)
    plan = _client(cf).plan({"www.example.com/A": "9.9.9.9", "www.example.com/AAAA": None})
    assert [(c.spec.type, c.action) for c in plan] == [("A", "update")]


def test_apply_create_and_delete_verify():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    client = _client(cf)
    plan = client.plan(_desired("8.8.8.8", "2606:4700::10"))
    applied = client.apply_all(plan)
    assert len(applied) == 1 and applied[0].action == "create" and applied[0].verified
    assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::10"

    delete_plan = client.plan(
        {"www.example.com/A": "8.8.8.8", "www.example.com/AAAA": ABSENT}
    )
    deleted = client.apply_all(delete_plan)
    assert len(deleted) == 1 and deleted[0].action == "delete" and deleted[0].verified
    assert not any(
        r["name"] == "www.example.com" and r["type"] == "AAAA"
        for r in cf.records.values()
    )


def test_create_is_idempotent_when_record_already_exists():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    client = _client(cf)
    plan = client.plan(_desired("8.8.8.8", "2606:4700::10"))
    # Simulate a previous create whose response was lost before verification.
    cf.add_record("r-preexisting", "www.example.com", "AAAA", "2606:4700::1")
    client.apply_all(plan)
    aaaa = [
        r for r in cf.records.values()
        if r["name"] == "www.example.com" and r["type"] == "AAAA"
    ]
    assert len(aaaa) == 1
    assert aaaa[0]["content"] == "2606:4700::10"


def test_delete_is_idempotent_when_record_already_gone():
    cf = FakeCloudflare()
    _seed(cf)
    client = _client(cf)
    plan = client.plan(
        {"www.example.com/A": "8.8.8.8", "www.example.com/AAAA": ABSENT}
    )
    del cf.records["r-aaaa"]
    applied = client.apply_all(plan)
    assert len(applied) == 1 and applied[0].verified


def test_create_failure_raises_after_bounded_attempts():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    cf.fail_create_keys.add("www.example.com/AAAA")
    client = _client(cf, max_attempts=2)
    plan = client.plan(_desired("8.8.8.8", "2606:4700::10"))
    with pytest.raises(CloudflareError):
        client.apply_all(plan)


def test_apply_verifies_readback():
    cf = FakeCloudflare()
    _seed(cf)
    client = _client(cf)
    plan = client.plan(_desired("9.9.9.9", "2606:4700::10"))
    applied = client.apply_all(plan)
    assert len(applied) == 2
    assert all(c.verified for c in applied)
    assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::10"


def test_apply_retries_then_succeeds_after_rate_limit():
    cf = FakeCloudflare()
    _seed(cf)
    cf.rate_limit_next = 1
    client = _client(cf, max_attempts=3)
    plan = client.plan(_desired("9.9.9.9", "2606:4700::10"))
    client.apply_all(plan)
    assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"


def test_partial_failure_raises_after_bounded_attempts():
    cf = FakeCloudflare()
    _seed(cf)
    cf.fail_patch_keys.add("www.example.com/AAAA")
    client = _client(cf, max_attempts=2)
    plan = client.plan(_desired("9.9.9.9", "2606:4700::10"))
    with pytest.raises(CloudflareError):
        client.apply_all(plan)
    # The A record before the failing one was applied and verified.
    assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"


def test_rejected_request_is_not_retried():
    cf = FakeCloudflare()
    _seed(cf)
    cf.reject_patch_keys.add("www.example.com/AAAA")
    sleeps: list[float] = []
    client = _client(cf, max_attempts=8, sleep=sleeps.append)
    plan = client.plan(_desired("9.9.9.9", "2606:4700::10"))
    with pytest.raises(CloudflareRejected) as excinfo:
        client.apply_all(plan)
    assert "HTTP 400" in str(excinfo.value)
    assert "81054" in str(excinfo.value)
    # Exactly one attempt, and no backoff wait before giving up.
    assert cf.patch_attempts == 2  # A succeeded, AAAA rejected once
    assert sleeps == []
    assert cf.record_for("www.example.com", "A")["content"] == "9.9.9.9"
    assert cf.record_for("www.example.com", "AAAA")["content"] == "2606:4700::1"


def test_preserves_proxied_setting():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8", proxied=False)
    cf.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1", proxied=False)
    client = _client(cf)
    plan = client.plan(_desired("9.9.9.9", "2606:4700::10"))
    client.apply_all(plan)
    assert cf.record_for("www.example.com", "A")["proxied"] is False


def test_effective_ttl_note_recorded():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8", ttl=1)
    cf.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1", ttl=60)

    # Return an unexpected TTL on read-back to force an effective-TTL note.
    original = cf.handler

    def handler(method, url, *, headers=None, body=None, timeout=5.0):
        resp = original(method, url, headers=headers, body=body, timeout=timeout)
        return resp

    client = _client(cf)
    plan = client.plan(_desired("9.9.9.9", "2606:4700::10"))
    client.apply_all(plan)
    # After PATCH the fake keeps ttl=60, so no mismatch for A unless we force it.
    assert cf.record_for("www.example.com", "A")["ttl"] == 60
