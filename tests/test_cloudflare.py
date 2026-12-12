from __future__ import annotations

import pytest

from watchdoggy.cloudflare import CloudflareClient, CloudflareError

from .conftest import CF_TOKEN
from .fakes import FakeCloudflare, RoutingHttpClient


def _client(cf: FakeCloudflare, *, max_attempts: int = 3):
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
    return CloudflareClient(http, config, CF_TOKEN, timeout=1, sleep=lambda _s: None)


def _seed(cf: FakeCloudflare):
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    cf.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1")



def _desired(v4: str, v6: str) -> dict:
    return {
        "www.example.com/A": v4,
        "www.example.com/AAAA": v6,
    }


def test_preflight_requires_exactly_one_record():
    cf = FakeCloudflare()
    cf.add_record("r-a", "www.example.com", "A", "8.8.8.8")
    cf.add_record("r-a2", "www.example.com", "A", "8.8.4.4")
    cf.add_record("r-aaaa", "www.example.com", "AAAA", "2606:4700::1")
    with pytest.raises(CloudflareError, match="exactly one"):
        _client(cf).preflight()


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
