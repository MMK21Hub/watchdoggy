from __future__ import annotations

from watchdoggy.ipdiscovery import IpDiscovery, is_usable_public_address
from watchdoggy.models import IpFamily

from .fakes import FakeEcho, RoutingHttpClient


def _discovery(tmp_path, mapping, v4=("https://a/v4", "https://b/v4"), v6=("https://a/v6", "https://b/v6")):
    http = RoutingHttpClient()
    echo = FakeEcho(addresses=mapping)
    http.add("https://a", echo.handler)
    http.add("https://b", echo.handler)
    return IpDiscovery(http, v4, v6, timeout=1)


def _discovery_with_http(mapping, *, required_families):
    http = RoutingHttpClient()
    echo = FakeEcho(addresses=mapping)
    http.add("https://a", echo.handler)
    http.add("https://b", echo.handler)
    v4 = ("https://a/v4", "https://b/v4")
    v6 = ("https://a/v6", "https://b/v6")
    return IpDiscovery(http, v4, v6, timeout=1, required_families=required_families), http


def test_agreeing_services_return_addresses():
    d = _discovery(
        None,
        {
            "a/v4": "8.8.8.8",
            "b/v4": "8.8.8.8",
            "a/v6": "2606:4700::5",
            "b/v6": "2606:4700::5",
        },
    )
    result = d.discover()
    assert result.ipv4 == "8.8.8.8"
    assert result.ipv6 == "2606:4700::5"


def test_disagreement_rejects_family():
    d = _discovery(
        None,
        {
            "a/v4": "8.8.8.8",
            "b/v4": "8.8.4.4",
            "a/v6": "2606:4700::5",
            "b/v6": "2606:4700::5",
        },
    )
    result = d.discover()
    assert result.ipv4 is None
    assert "disagreement" in result.error
    assert result.ipv6 == "2606:4700::5"
    assert not result.complete


def test_single_response_insufficient():
    d = _discovery(
        None,
        {
            "a/v4": "8.8.8.8",
            "b/v4": "",
            "a/v6": "2606:4700::5",
            "b/v6": "2606:4700::5",
        },
    )
    result = d.discover()
    assert result.ipv4 is None
    assert "only one service" in result.error


def test_private_and_loopback_rejected():
    for value, family in [
        ("10.0.0.1", IpFamily.V4),
        ("127.0.0.1", IpFamily.V4),
        ("169.254.1.1", IpFamily.V4),
        ("0.0.0.0", IpFamily.V4),
        ("::1", IpFamily.V6),
        ("fe80::1", IpFamily.V6),
        ("::", IpFamily.V6),
    ]:
        assert not is_usable_public_address(value, family), value


def test_public_addresses_accepted():
    assert is_usable_public_address("8.8.8.8", IpFamily.V4)
    assert is_usable_public_address("2606:4700::5", IpFamily.V6)


def test_wrong_family_rejected():
    assert not is_usable_public_address("2606:4700::5", IpFamily.V4)
    assert not is_usable_public_address("8.8.8.8", IpFamily.V6)


def test_ip_family_enum_helpers():
    assert IpFamily.V4.version == 4
    assert IpFamily.V6.version == 6
    assert IpFamily.V4.record_type == "A"
    assert IpFamily.V6.record_type == "AAAA"
    assert IpFamily.V4.label == "IPv4"
    assert IpFamily.V6.label == "IPv6"
    assert IpFamily.from_version(4) is IpFamily.V4
    assert IpFamily.from_version(6) is IpFamily.V6
    assert IpFamily.from_record_type("A") is IpFamily.V4
    assert IpFamily.from_record_type("AAAA") is IpFamily.V6


def test_echo_down_fails_family():
    d = _discovery(
        None,
        {"a/v4": "8.8.8.8", "b/v4": "8.8.8.8", "a/v6": "", "b/v6": ""},
    )
    result = d.discover()
    assert result.ipv6 is None
    assert result.ipv4 == "8.8.8.8"


def test_v4_only_required_families_skips_ipv6():
    d, http = _discovery_with_http(
        {"a/v4": "8.8.8.8", "b/v4": "8.8.8.8"},
        required_families=(IpFamily.V4,),
    )
    result = d.discover()
    assert result.ipv4 == "8.8.8.8"
    assert result.ipv6 is None
    assert result.error == ""
    assert result.complete
    assert all("/v6" not in url for _method, url, _body in http.calls)


def test_ipv6_only_required_families_skips_ipv4():
    d, http = _discovery_with_http(
        {"a/v6": "2606:4700::5", "b/v6": "2606:4700::5"},
        required_families=(IpFamily.V6,),
    )
    result = d.discover()
    assert result.ipv4 is None
    assert result.ipv6 == "2606:4700::5"
    assert result.error == ""
    assert result.complete
    assert all("/v4" not in url for _method, url, _body in http.calls)


def test_required_family_failure_reported():
    d = _discovery(
        None,
        {"a/v4": "8.8.8.8", "b/v4": "8.8.8.8"},
    )
    result = d.discover()
    assert result.ipv4 == "8.8.8.8"
    assert not result.complete
    assert "IPv6 discovery failed" in result.error
