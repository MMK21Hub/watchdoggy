from __future__ import annotations

from dataclasses import dataclass, field

from .clock import Clock, parse_utc
from .config import Config
from .logging_utils import EventLog
from .models import (
    ALL_CHECK_CLASSES,
    CheckClass,
    CheckSample,
    PeerHeartbeat,
    PeerView,
)
from .peer import PeerAuthError, PeerClient
from .probes import Prober


@dataclass
class HeartbeatTracker:
    """Tracks inbound heartbeats from the peer and detects staleness."""

    view: PeerView = field(default_factory=PeerView)
    last_inbound_monotonic: float | None = None
    last_sequence: int = -1
    last_nonce: str = ""

    def record(self, heartbeat: PeerHeartbeat, now_monotonic: float) -> bool:
        if heartbeat.nonce == self.last_nonce:
            return False
        self.view.heartbeat = heartbeat
        self.view.received_at = now_monotonic
        self.view.last_error = ""
        self.last_inbound_monotonic = now_monotonic
        self.last_sequence = max(self.last_sequence, heartbeat.sequence)
        self.last_nonce = heartbeat.nonce
        return True

    def fresh(self, now_monotonic: float, timeout_seconds: float) -> bool:
        if self.last_inbound_monotonic is None:
            return False
        return (now_monotonic - self.last_inbound_monotonic) <= timeout_seconds

    def primary_addresses(self) -> tuple[str | None, str | None]:
        hb = self.view.heartbeat
        if hb is None:
            return None, None
        return hb.ipv4, hb.ipv6


@dataclass
class TakeoverDecision:
    triggered: bool
    reason: str = ""
    evidence: list[CheckSample] = field(default_factory=list)
    checks: list[CheckSample] = field(default_factory=list)


class RemoteMonitor:
    """Evaluates the four remote check classes against the strict failure window.

    The window is expressed with per-class "last success" timestamps. All four
    classes must be failing now, and each must have had no success for at least
    the configured window. Initialising every class's last-success to the
    monitor's creation time means a restart always requires a fresh full window
    (the restart-resets-window rule), and any single success clears the window.
    """

    def __init__(
        self,
        config: Config,
        clock: Clock,
        prober: Prober,
        peer_client: PeerClient,
        heartbeats: HeartbeatTracker,
        log: EventLog | None = None,
    ) -> None:
        self._config = config
        self._clock = clock
        self._prober = prober
        self._peer = peer_client
        self._hb = heartbeats
        self._log = log or EventLog()
        origin = clock.monotonic()
        self._last_success: dict[CheckClass, float] = {cls: origin for cls in ALL_CHECK_CLASSES}
        self._last_sample: dict[CheckClass, float] = {}
        self._window_announced = False

    @property
    def window_started(self) -> bool:
        return self._window_announced

    def reset_window(self) -> None:
        origin = self._clock.monotonic()
        self._last_success = {cls: origin for cls in ALL_CHECK_CLASSES}
        self._last_sample.clear()
        self._window_announced = False

    def collect(self) -> list[CheckSample]:
        now = self._clock.monotonic()
        samples: list[CheckSample] = []

        # 1. ICMP against the primary's advertised public addresses.
        ipv4, ipv6 = self._hb.primary_addresses()
        icmp_ok = False
        icmp_detail_parts: list[str] = []
        for address in (ipv4, ipv6):
            if not address:
                continue
            try:
                ok = self._prober.icmp(address, timeout=self._config.monitoring.icmp_timeout_seconds)
            except Exception as exc:  # noqa: BLE001 - a probe failure is a failed sample
                ok = False
                icmp_detail_parts.append(f"{address}=error:{exc}")
                continue
            icmp_detail_parts.append(f"{address}={'up' if ok else 'down'}")
            icmp_ok = icmp_ok or ok
        if ipv4 is None and ipv6 is None:
            icmp_detail_parts.append("no-advertised-addresses")
        samples.append(
            CheckSample(CheckClass.ICMP, icmp_ok, now, ", ".join(icmp_detail_parts) or "no-addresses")
        )

        # 2. Public Caddy HTTP health via the configured dedicated URL.
        try:
            http_ok, http_detail = self._prober.http_status(
                self._config.monitoring.health_url,
                expected_status=self._config.monitoring.health_expected_status,
                timeout=self._config.monitoring.http_timeout_seconds,
            )
        except Exception as exc:  # noqa: BLE001
            http_ok, http_detail = False, f"error:{exc}"
        samples.append(CheckSample(CheckClass.HTTP, http_ok, now, http_detail))

        # 3. Inbound heartbeat freshness.
        inbound_ok = self._hb.fresh(now, self._config.monitoring.inbound_heartbeat_timeout_seconds)
        age = None if self._hb.last_inbound_monotonic is None else now - self._hb.last_inbound_monotonic
        samples.append(
            CheckSample(
                CheckClass.INBOUND_HEARTBEAT,
                inbound_ok,
                now,
                "no-heartbeat" if age is None else f"age={age:.0f}s",
            )
        )

        # 4. Outbound heartbeat with a valid authenticated response.
        self._hb.view.last_attempt_at = now
        outbound_ok = False
        outbound_detail = ""
        try:
            heartbeat = self._peer.fetch_heartbeat()
            if heartbeat.node_id != self._config.peer.node_id:
                outbound_detail = "wrong-node"
            else:
                skew_ok, skew_detail = self._clock_skew_ok(heartbeat.timestamp)
                if not skew_ok:
                    outbound_detail = skew_detail
                else:
                    self._hb.view.heartbeat = heartbeat
                    self._hb.view.last_error = ""
                    outbound_ok = True
                    outbound_detail = f"role={heartbeat.role}"
        except (PeerAuthError, ValueError, TypeError) as exc:
            outbound_detail = str(exc)
            self._hb.view.last_error = outbound_detail
        samples.append(CheckSample(CheckClass.OUTBOUND_HEARTBEAT, outbound_ok, now, outbound_detail))

        return samples

    def _clock_skew_ok(self, timestamp: str) -> tuple[bool, str]:
        allowed = self._config.peer.max_clock_skew_seconds
        if allowed <= 0:
            return True, ""
        try:
            peer_time = parse_utc(timestamp)
        except ValueError:
            return False, f"bad-timestamp:{timestamp}"
        skew = abs((self._clock.utcnow() - peer_time).total_seconds())
        if skew > allowed:
            return False, f"clock-skew:{skew:.0f}s"
        return True, ""

    def evaluate(self) -> TakeoverDecision:
        """Sample, update the failure window, and decide on automatic takeover."""
        samples = self.collect()
        now = self._clock.monotonic()
        for sample in samples:
            self._last_sample[sample.cls] = now
            if sample.ok:
                self._last_success[sample.cls] = now

        all_failed = all(not s.ok for s in samples)
        if not all_failed:
            if self._window_announced:
                self._log.info("failure_window_ended", classes_ok=[str(s.cls) for s in samples if s.ok])
            self._window_announced = False
            self._log_sampled(samples)
            return TakeoverDecision(triggered=False, reason="one-or-more-classes-alive", checks=samples)

        window = self._config.monitoring.failure_window_seconds
        # Seconds since each class last succeeded; the window is bounded by the
        # least-failing class because every class must have failed throughout.
        since_success = {
            cls: now - self._last_success.get(cls, now) for cls in ALL_CHECK_CLASSES
        }
        fresh_sample_missing = [
            str(cls)
            for cls in ALL_CHECK_CLASSES
            if cls not in self._last_sample or now - self._last_sample[cls] > window
        ]
        elapsed = min(since_success.values()) if since_success else 0.0

        if elapsed < window or fresh_sample_missing:
            if not self._window_announced:
                self._window_announced = True
                self._log.warning(
                    "sustained_failure_window_started",
                    classes=[str(s.cls) for s in samples],
                    window_seconds=window,
                )
            self._log_sampled(samples)
            reason = (
                f"window-not-elapsed ({elapsed:.0f}/{window:.0f}s)"
                if elapsed < window
                else f"classes-not-sampled:{','.join(fresh_sample_missing)}"
            )
            return TakeoverDecision(triggered=False, reason=reason, checks=samples)

        # Immediate final check: conditions must still hold right now.
        final_samples = self.collect()
        for sample in final_samples:
            self._last_sample[sample.cls] = now
            if sample.ok:
                self._last_success[sample.cls] = now
        if any(s.ok for s in final_samples):
            self._log.info("takeover_aborted_final_check_recovered")
            self.reset_window()
            return TakeoverDecision(triggered=False, reason="final-check-recovered", checks=final_samples)

        self._log.warning(
            "sustained_failure_window_confirmed",
            elapsed_seconds=round(elapsed, 1),
            evidence=[s.to_json() for s in final_samples],
        )
        return TakeoverDecision(
            triggered=True,
            reason=f"all four classes failed for {elapsed:.0f}s",
            evidence=final_samples,
            checks=final_samples,
        )

    def _log_sampled(self, samples: list[CheckSample]) -> None:
        if all(s.ok for s in samples):
            self._log.debug("probe_cycle_ok", classes={str(s.cls): s.detail for s in samples})
        else:
            self._log.info(
                "probe_cycle",
                classes={str(s.cls): {"ok": s.ok, "detail": s.detail} for s in samples},
            )
