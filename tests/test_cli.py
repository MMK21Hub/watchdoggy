from __future__ import annotations

import json
import os
import subprocess
import sys

from .conftest import write_config


def _env():
    env = dict(os.environ)
    env["CF_API_TOKEN"] = "cf-test-token-abcdef"
    return env


def test_cli_status_and_preflight_exit_codes(tmp_path):
    config_path, secrets_path = write_config(tmp_path)
    # status on a fresh node works without network (reads local state only).
    result = subprocess.run(
        [
            sys.executable, "-m", "watchdoggy", "status",
            "-c", str(config_path), "--secrets", str(secrets_path),
            "--node", "surrey", "--json",
        ],
        capture_output=True,
        text=True,
        env=_env(),
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["node_id"] == "surrey"
    assert payload["role"] == "UNINITIALISED"


def test_cli_environment_paths_and_node(tmp_path):
    config_path, secrets_path = write_config(tmp_path)
    env = _env()
    env.update(
        WATCHDOGGY_CONFIG=str(config_path),
        WATCHDOGGY_SECRETS=str(secrets_path),
        WATCHDOGGY_NODE="surrey",
    )
    result = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "status", "--json"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["node_id"] == "surrey"
    assert payload["role"] == "UNINITIALISED"


def test_cli_autodetect_by_fqdn(tmp_path):
    import socket

    config_path, secrets_path = write_config(tmp_path)
    fqdn = socket.getfqdn().lower()
    # Point the surrey node's fqdn at this machine's actual FQDN.
    text = config_path.read_text()
    text = text.replace('fqdn: "surrey.test"', f'fqdn: "{fqdn}"')
    config_path.write_text(text)
    result = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "status", "-c", str(config_path),
         "--secrets", str(secrets_path), "--json"],
        capture_output=True,
        text=True,
        env=_env(),
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["node_id"] == "surrey"


def test_cli_unknown_node_is_config_error(tmp_path):
    config_path, secrets_path = write_config(tmp_path)
    result = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "status", "-c", str(config_path),
         "--secrets", str(secrets_path), "--node", "nowhere"],
        capture_output=True,
        text=True,
        env=_env(),
        timeout=30,
        check=False,
    )
    assert result.returncode == 2
    assert "configuration error" in result.stderr


def test_cli_missing_config_is_usage_error(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "status", "-c", str(tmp_path / "nope.yaml")],
        capture_output=True,
        text=True,
        env=_env(),
        timeout=30,
        check=False,
    )
    assert result.returncode == 2
    assert "configuration error" in result.stderr


def test_cli_bootstrap_requires_explicit_target(tmp_path):
    # Bare bootstrap must never default to a role; argparse rejects it.
    result = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "bootstrap"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 2
    assert "--primary" in result.stderr and "--standby" in result.stderr

    both = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "bootstrap", "--primary", "--standby"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert both.returncode == 2


def test_cli_help_lists_commands():
    result = subprocess.run(
        [sys.executable, "-m", "watchdoggy", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0
    for command in ("status", "preflight", "bootstrap", "takeover", "failback", "run"):
        assert command in result.stdout
