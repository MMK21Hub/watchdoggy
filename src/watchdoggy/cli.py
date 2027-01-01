from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from collections.abc import Sequence

from .config import ConfigError
from .daemon import Daemon
from .engine import ActionResult
from .logging_utils import EventLog
from .runtime import build_runtime
from .state import StateError


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        "-c",
        default=os.environ.get("WATCHDOGGY_CONFIG", "config.yaml"),
        help="path to config YAML (defaults to $WATCHDOGGY_CONFIG, else config.yaml)",
    )
    parser.add_argument(
        "--secrets",
        default=os.environ.get("WATCHDOGGY_SECRETS"),
        help="path to secrets YAML (defaults to $WATCHDOGGY_SECRETS, if set)",
    )
    parser.add_argument(
        "--node",
        "-n",
        default=os.environ.get("WATCHDOGGY_NODE"),
        help="node id this host is (defaults to $WATCHDOGGY_NODE, else auto-detect "
        "from nodes.*.hostnames)",
    )
    parser.add_argument("--log-level", default=None, help="override logging level")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="watchdoggy", description="Two-site ingress watchdog")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="run the long-lived daemon")
    _add_common(run_p)
    run_p.add_argument("--no-serve-peer", action="store_true", help="do not bind the peer API")

    status_p = sub.add_parser("status", help="show current role, checks and DNS state")
    _add_common(status_p)
    status_p.add_argument("--json", action="store_true", help="emit JSON")

    preflight_p = sub.add_parser("preflight", help="run local readiness checks without changing state")
    _add_common(preflight_p)
    preflight_p.add_argument("--json", action="store_true")

    bootstrap_p = sub.add_parser(
        "bootstrap",
        help="establish this node's initial role (rerun --primary to finish an interrupted bootstrap)",
    )
    _add_common(bootstrap_p)
    target = bootstrap_p.add_mutually_exclusive_group(required=True)
    target.add_argument("--primary", action="store_true", help="write DNS records and become the first PRIMARY")
    target.add_argument("--standby", action="store_true", help="validate this site and become STANDBY")

    takeover_p = sub.add_parser("takeover", help="coordinated transfer to this node")
    _add_common(takeover_p)
    takeover_p.add_argument("--force", action="store_true", help="proceed when the peer is unreachable")
    takeover_p.add_argument(
        "--acknowledge-fingerprint",
        default=None,
        help="required with --force when common config does not match the peer",
    )

    failback_p = sub.add_parser("failback", help="coordinated transfer back to the other site")
    _add_common(failback_p)
    failback_p.add_argument("--force", action="store_true")
    failback_p.add_argument("--acknowledge-fingerprint", default=None)

    return parser


def _print_result(result: ActionResult, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"ok": result.ok, "message": result.message, "data": result.data}, indent=2))
    else:
        print(("OK: " if result.ok else "FAILED: ") + result.message)
        if result.data:
            print(json.dumps(result.data, indent=2))
    return 0 if result.ok else 1


def _format_status(status: dict) -> str:
    checks = status.get("last_checks")
    if checks:
        classes = ", ".join(
            f"{c['class']}={'ok' if c['ok'] else 'FAIL'}" for c in checks.get("classes", [])
        )
        checks_line = f"{classes} (reason: {checks.get('reason', '')})"
    else:
        checks_line = "no checks recorded yet"
    lines = [
        f"node:        {status['node_id']} ({status['name']})",
        f"role:        {status['role']}",
        f"degraded:    {status['degraded']}",
        f"addresses:   ipv4={status['ip']['ipv4']} ipv6={status['ip']['ipv6']}",
        f"peer:        {status['peer']['node_id']} config_matches={status['peer']['config_matches']}",
        f"transition:  {status['transition']}",
        f"storage:     {status['storage']}",
        f"checks:      {checks_line}",
        f"local check: {status['local_check']}",
        f"dns:         {status['last_dns_verification']}",
        f"last reason: {status['last_reason']}",
    ]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        runtime = build_runtime(
            args.config,
            node=args.node,
            secrets_path=args.secrets,
            serve_peer=args.command == "run" and not getattr(args, "no_serve_peer", False),
            log_level=args.log_level,
        )
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except StateError as exc:
        print(f"state error: {exc}", file=sys.stderr)
        return 3

    log = EventLog()
    try:
        engine = runtime.engine
        engine.startup()

        if args.command == "status":
            payload = engine.status()
            if args.json:
                print(json.dumps(payload, indent=2, default=str))
            else:
                print(_format_status(payload))
            return 0

        if args.command == "preflight":
            guard = engine.preflight()
            if args.json:
                print(json.dumps({"ok": guard.ok, "reason": guard.reason}, indent=2))
            else:
                print(("OK: " if guard.ok else "FAILED: ") + guard.reason)
            return 0 if guard.ok else 1

        if args.command == "bootstrap":
            return _print_result(engine.bootstrap("primary" if args.primary else "standby"), False)

        if args.command == "takeover":
            return _print_result(
                engine.takeover(
                    force=args.force, acknowledge_fingerprint=args.acknowledge_fingerprint
                ),
                False,
            )

        if args.command == "failback":
            return _print_result(
                engine.failback(
                    force=args.force, acknowledge_fingerprint=args.acknowledge_fingerprint
                ),
                False,
            )

        if args.command == "run":
            stop = threading.Event()

            def _handle(signum: int, _frame: object) -> None:
                log.info("shutdown_signal", signal=signum)
                stop.set()

            signal.signal(signal.SIGTERM, _handle)
            signal.signal(signal.SIGINT, _handle)
            daemon = Daemon(engine, runtime.clock, log=log)
            log.info("daemon_running")
            daemon.run(stop=stop)
            log.info("daemon_stopped")
            return 0

        parser.error("unknown command")
        return 2
    finally:
        runtime.close()
