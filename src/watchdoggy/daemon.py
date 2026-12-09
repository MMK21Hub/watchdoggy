from __future__ import annotations

from .clock import Clock
from .engine import Engine
from .logging_utils import EventLog
from .models import Role


class Daemon:
    """Periodic loop: send heartbeats, evaluate monitoring, run primary DDNS.

    Timing uses monotonic seconds from the injected clock, so tests can drive
    it deterministically. Expected errors never escape the loop.
    """

    def __init__(
        self,
        engine: Engine,
        clock: Clock,
        *,
        log: EventLog | None = None,
    ) -> None:
        self.engine = engine
        self.clock = clock
        self.log = log or EventLog()
        self._last_local_check: float | None = None
        self._last_ip_refresh: float | None = None
        interval = max(1.0, engine.config.monitoring.interval_seconds)
        self._local_check_period = interval
        self._ip_refresh_period = max(interval, 60.0)

    def tick(self) -> None:
        """Run one scheduling pass. Safe to call repeatedly."""
        engine = self.engine
        now = self.clock.monotonic()
        self._check_storage_recovery()

        engine.send_heartbeat()
        engine.monitor_cycle()

        if engine.role == Role.PRIMARY:
            engine.ddns_cycle()
        elif engine.role == Role.TAKING_OVER:
            engine.resume_transfer()
        else:
            # Standby/other nodes monitor their own addresses but never write DNS.
            self._refresh_local_addresses(now, force=False)

    def _refresh_local_addresses(self, now: float, *, force: bool) -> None:
        if not force and self._last_ip_refresh is not None and now - self._last_ip_refresh < self._ip_refresh_period:
            return
        self._last_ip_refresh = now
        try:
            observation = self.engine.idiscovery.observe()
            self.engine.refresh_observation(observation)
        except Exception as exc:  # noqa: BLE001
            self.log.warning("address_refresh_error", error=str(exc))

    def _check_storage_recovery(self) -> None:
        if not self.engine.store.degraded:
            return
        if self.engine.store.try_recover():
            self.log.critical("state_storage_recovered", note="failure window reset; fresh window required")
            # After recovery a fresh full failure window is required.
            self.engine.monitor.reset_window()
        else:
            self.log.warning("state_storage_still_degraded", error=self.engine.store.last_error)

    def run(self, stop=None, max_ticks: int | None = None) -> None:
        ticks = 0
        interval = self.engine.config.monitoring.interval_seconds
        while True:
            if stop is not None and stop.is_set():
                return
            try:
                self.tick()
            except Exception as exc:  # noqa: BLE001 - the daemon must keep running
                self.log.error("daemon_tick_error", error=str(exc))
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                return
            if stop is not None:
                if stop.wait(interval):
                    return
            else:
                import time

                time.sleep(interval)
