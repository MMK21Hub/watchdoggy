from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .clock import Clock, utc_iso
from .cloudflare import (
    ABSENT,
    CloudflareClient,
    CloudflareError,
    DesiredRecord,
    RecordChange,
    RemoteRecord,
)
from .config import Config, RecordSpec, Secrets
from .ipdiscovery import IpDiscovery
from .logging_utils import EventLog
from .models import (
    DnsVerification,
    IpFamily,
    IpObservation,
    PeerHeartbeat,
    Role,
)
from .monitor import HeartbeatTracker, RemoteMonitor, TakeoverDecision
from .peer import PeerAuthError, PeerClient
from .probes import LocalChecker, LocalCheckResult
from .state import StateError, StateStore, StoredState, TransferProgress
from .util import nonce


@dataclass
class GuardResult:
    ok: bool
    reason: str = ""
    local: LocalCheckResult | None = None
    observation: IpObservation | None = None
    resolved: dict[str, RemoteRecord | None] | None = None

    def require_observation(self) -> IpObservation:
        """Return the validated IP observation, or raise if the guard lied.

        A passing guard must always carry an observation complete for this
        node's required address families; reaching here without one is a
        programming error, so fail loudly rather than dereferencing ``None``.
        """
        if self.observation is None:
            raise RuntimeError(
                "internal error: a passing preflight guard must carry an IP observation"
            )
        return self.observation


@dataclass
class ActionResult:
    ok: bool
    message: str
    data: dict[str, Any] = field(default_factory=dict)


# Transition reason recorded for bootstraps. The abort path keys off this
# prefix to return to UNINITIALISED rather than STANDBY.
BOOTSTRAP_REASON = "manual:bootstrap"
# Recorded when an operator designates this node STANDBY without touching DNS.
BOOTSTRAP_STANDBY_REASON = "manual:bootstrap:standby"
BOOTSTRAP_TARGETS = ("primary", "standby")


class Engine:
    """Coordinates role state, DDNS, monitoring-driven takeover and CLI actions."""

    def __init__(
        self,
        *,
        config: Config,
        secrets: Secrets,
        clock: Clock,
        store: StateStore,
        idiscovery: IpDiscovery,
        cloudflare: CloudflareClient,
        local_checker: LocalChecker,
        peer_client: PeerClient,
        heartbeats: HeartbeatTracker,
        monitor: RemoteMonitor,
        log: EventLog | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self.config = config
        self.secrets = secrets
        self.clock = clock
        self.store = store
        self.idiscovery = idiscovery
        self.cloudflare = cloudflare
        self.local_checker = local_checker
        self.peer = peer_client
        self.heartbeats = heartbeats
        self.monitor = monitor
        self.log = log or EventLog()
        self._sleep = sleep or _default_sleep
        self.sequence = 0
        self.last_dns_verification = DnsVerification()
        self.last_local_check: LocalCheckResult | None = None
        self.last_reason = ""
        self._transition_lock = False

    # -- state helpers -------------------------------------------------
    @property
    def state(self) -> StoredState:
        return self.store.load()

    @property
    def role(self) -> Role:
        return self.state.role

    def startup(self) -> None:
        state = self.state
        if self.store.needs_operator_recovery:
            # Role/transition could not be loaded: start inert, never guess PRIMARY.
            self.log.critical(
                "state_unrecoverable_at_startup",
                error=self.store.last_error,
                previous_role=str(state.role),
            )
            self._set_role(Role.UNINITIALISED, reason="storage-unrecoverable-at-startup")
            return
        if self.store.degraded:
            self.log.critical(
                "state_storage_degraded_at_startup",
                error=self.store.last_error,
                role=str(state.role),
            )
        if state.role == Role.TAKING_OVER and state.transition.in_progress:
            self.log.warning("resuming_incomplete_transfer", pending=state.transition.pending_records)
        self.log.info("engine_started", role=str(state.role), node_id=state.node_id)

    def _set_role(self, role: Role, *, reason: str = "", transition: TransferProgress | None = None) -> None:
        state = self.state
        if state.role != role:
            self.log.warning("role_changed", old=str(state.role), new=str(role), reason=reason)
        state.role = role
        if transition is not None:
            state.transition = transition
        self.store.save(state)

    def _ownership_blocked(self) -> str | None:
        if self.store.degraded:
            return f"durable storage degraded: {self.store.last_error}"
        if self.store.needs_operator_recovery:
            return "durable storage requires operator recovery"
        return None

    def _common_config_matches_peer(self) -> tuple[bool, str]:
        """Compare local fingerprint to the peer's last known fingerprint.

        Uses the most recent heartbeat (even if stale, as during an outage) and
        falls back to the fingerprint persisted from earlier heartbeats.
        """
        local = self.config.common_fingerprint()
        hb = self.heartbeats.view.heartbeat
        peer_fp = hb.common_fingerprint if hb is not None else self.state.peer_fingerprint
        if not peer_fp:
            return False, "peer common-config fingerprint is not yet known"
        if peer_fp != local:
            return False, "peer common-config fingerprint mismatch"
        return True, ""

    # -- local / DNS checks --------------------------------------------
    def preflight(self) -> GuardResult:
        self.log.debug("preflight_local_start")
        local = self.local_checker.check()
        self.last_local_check = local
        self.log.debug("preflight_local_done", ok=local.ok, detail=local.detail)
        if not local.ok:
            return GuardResult(False, f"local checks failed: {local.detail}", local=local)

        self.log.debug(
            "preflight_public_ip_start",
            required_families=[family.value for family in self.config.required_families],
        )
        observation = self.idiscovery.observe()
        self.log.debug(
            "preflight_public_ip_done",
            ok=observation.complete,
            ipv4=observation.ipv4,
            ipv6=observation.ipv6,
            error=observation.error,
        )
        if not observation.complete:
            return GuardResult(
                False, f"public IP validation failed: {observation.error}", local=local, observation=observation
            )

        self.log.debug("preflight_cloudflare_start", records=len(self.config.cloudflare.records))
        try:
            resolved = self.cloudflare.preflight()
        except CloudflareError as exc:
            self.log.debug("preflight_cloudflare_failed", error=str(exc))
            return GuardResult(False, f"cloudflare preflight failed: {exc}", local=local, observation=observation)
        except Exception as exc:  # noqa: BLE001 - expected network errors never crash
            self.log.debug("preflight_cloudflare_failed", error=str(exc))
            return GuardResult(False, f"cloudflare preflight error: {exc}", local=local, observation=observation)

        self.log.debug("preflight_cloudflare_done")
        return GuardResult(
            True, "preflight ok", local=local, observation=observation, resolved=resolved
        )

    def _record_observation(self, observation: IpObservation) -> None:
        if observation.complete:
            self.store.update(
                ipv4=observation.ipv4,
                ipv6=observation.ipv6,
                ip_observed_at=utc_iso(self.clock.utcnow()),
            )

    def refresh_observation(self, observation: IpObservation) -> None:
        """Public wrapper used by the daemon for standby address refresh."""
        self._record_observation(observation)

    def _missing_required_families(
        self, ipv4: str | None, ipv6: str | None
    ) -> list[str]:
        addresses = {IpFamily.V4: ipv4, IpFamily.V6: ipv6}
        return [
            family.label
            for family in self.config.required_families
            if not addresses[family]
        ]

    def _node_supports_record(self, node_id: str, spec: RecordSpec) -> bool:
        family = IpFamily.from_record_type(spec.type)
        return self.config.node_has_ip_family(node_id, family)

    # -- desired DNS state ---------------------------------------------
    def _node_addresses(self, node_id: str) -> tuple[str | None, str | None]:
        """Best-known public addresses for a node.

        Uses this node's state for the local node and the last received peer
        heartbeat for the peer. A pinned domain keeps its last-known address
        even if that node is currently down (``None`` when never observed).
        """
        if node_id == self.config.node_id:
            state = self.state
            return state.ipv4, state.ipv6
        heartbeat = self.heartbeats.view.heartbeat
        if heartbeat is not None and heartbeat.node_id == node_id:
            return heartbeat.ipv4, heartbeat.ipv6
        return None, None

    def _desired_content(
        self, spec: RecordSpec, *, ipv4: str | None, ipv6: str | None
    ) -> DesiredRecord:
        """The desired state of a record, given this node is taking the primary role.

        Returns the address it should hold, ``ABSENT`` when the serving node
        does not have that address family, or ``None`` when the address is not
        known yet (leave the record untouched).

        ``valid_nodes`` restricts which node may serve the name:
        - ``None`` (no restriction): this node serves it, so it takes our fresh
          ``ipv4``/``ipv6`` — normal failover.
        - a set including this node: same, this node may serve it.
        - a set excluding this node: the name is pinned elsewhere, so it keeps
          that node's last-known address (``None`` if never observed → untouched).
        """
        allowed = spec.valid_nodes
        if allowed is None or self.config.node_id in allowed:
            if not self._node_supports_record(self.config.node_id, spec):
                return ABSENT
            return ipv4 if spec.type == "A" else ipv6
        any_supported = False
        for node_id in allowed:
            if not self._node_supports_record(node_id, spec):
                continue
            any_supported = True
            node_v4, node_v6 = self._node_addresses(node_id)
            content = node_v4 if spec.type == "A" else node_v6
            if content is not None:
                return content
        return None if any_supported else ABSENT

    def _desired_records(
        self, *, ipv4: str | None, ipv6: str | None
    ) -> dict[str, DesiredRecord]:
        """Map every managed record key to the state it should have."""
        return {
            spec.key: self._desired_content(spec, ipv4=ipv4, ipv6=ipv6)
            for spec in self.config.cloudflare.records
        }

    # -- DDNS ----------------------------------------------------------
    def ddns_cycle(self) -> DnsVerification:
        """Primary-only routine DDNS. No API mutation when records match."""
        state = self.state
        if state.role != Role.PRIMARY:
            return DnsVerification(False, "not-primary")
        observation = self.idiscovery.observe()
        self._record_observation(observation)
        if not observation.complete:
            # Never alter either family, and never substitute cached addresses.
            detail = f"skipping DDNS: {observation.error}"
            self.log.warning("ddns_skipped", detail=detail)
            self.last_dns_verification = DnsVerification(False, detail, utc_iso(self.clock.utcnow()))
            return self.last_dns_verification

        try:
            resolved = self.cloudflare.preflight()
            desired = self._desired_records(ipv4=observation.ipv4, ipv6=observation.ipv6)
            changes = self.cloudflare.plan(desired, resolved)
        except CloudflareError as exc:
            detail = f"DDNS preflight/plan failed: {exc}"
            self.log.error("ddns_error", detail=detail)
            self.last_dns_verification = DnsVerification(False, detail, utc_iso(self.clock.utcnow()))
            return self.last_dns_verification

        if not changes:
            self.log.debug("ddns_noop", ipv4=observation.ipv4, ipv6=observation.ipv6)
            self.last_dns_verification = DnsVerification(
                True, "records already match", utc_iso(self.clock.utcnow())
            )
            return self.last_dns_verification

        self.log.info(
            "ddns_updating",
            changes=[
                {
                    "record": c.spec.key,
                    "action": c.action,
                    "from": c.old_content,
                    "to": c.new_content,
                }
                for c in changes
            ],
        )
        verification = self._apply_changes_forward(changes)
        if verification.verified:
            verification = self._confirm_all_records(desired)
        self.last_dns_verification = verification
        self._log_effective_ttls()
        return verification

    def _apply_changes_forward(self, changes: list[RecordChange]) -> DnsVerification:
        applied = 0
        for change in changes:
            try:
                self.cloudflare.update_record(change)
            except CloudflareError as exc:
                self.log.error(
                    "ddns_partial_failure",
                    record=change.spec.key,
                    applied=applied,
                    total=len(changes),
                    error=str(exc),
                )
                detail = f"updated {applied}/{len(changes)} records; {change.spec.key} failed: {exc}"
                return DnsVerification(False, detail, utc_iso(self.clock.utcnow()), self._records_json(changes))
            applied += 1
            self.log.info(
                "ddns_record_updated",
                record=change.spec.key,
                action=change.action,
                content=change.new_content,
                verified=change.verified,
            )
        return DnsVerification(
            True, f"updated {applied} record(s)", utc_iso(self.clock.utcnow()), self._records_json(changes)
        )

    def _records_json(self, changes: list[RecordChange]) -> list[dict[str, Any]]:
        return [
            {
                "record": c.spec.key,
                "action": c.action,
                "old": c.old_content,
                "new": c.new_content,
                "applied": c.applied,
                "verified": c.verified,
            }
            for c in changes
        ]

    def _log_effective_ttls(self) -> None:
        for record, ttl in self.cloudflare.effective_ttl_notes.items():
            self.log.warning(
                "cloudflare_effective_ttl_differs", record=record, effective_ttl=ttl, requested_ttl=self.config.cloudflare.ttl_seconds
            )

    # -- heartbeats ----------------------------------------------------
    def local_heartbeat(self) -> PeerHeartbeat:
        self.sequence += 1
        state = self.state
        return PeerHeartbeat(
            node_id=self.config.node_id,
            role=str(state.role),
            ipv4=state.ipv4,
            ipv6=state.ipv6,
            common_fingerprint=self.config.common_fingerprint(),
            timestamp=utc_iso(self.clock.utcnow()),
            sequence=self.sequence,
            nonce=nonce(),
        )

    def send_heartbeat(self) -> None:
        try:
            self.peer.send_heartbeat(self.local_heartbeat())
        except (PeerAuthError, ValueError, TypeError) as exc:
            self.log.warning("outbound_heartbeat_failed", error=str(exc))

    def on_peer_heartbeat(self, heartbeat: PeerHeartbeat) -> None:
        if heartbeat.node_id != self.config.peer.node_id:
            self.log.warning("peer_heartbeat_wrong_node", node_id=heartbeat.node_id)
            return
        accepted = self.heartbeats.record(heartbeat, self.clock.monotonic())
        if accepted:
            state = self.state
            if state.peer_fingerprint != heartbeat.common_fingerprint:
                self.store.update(peer_fingerprint=heartbeat.common_fingerprint)
            self.log.debug(
                "peer_heartbeat_received",
                role=heartbeat.role,
                ipv4=heartbeat.ipv4,
                ipv6=heartbeat.ipv6,
            )
            if state.role == Role.PRIMARY and heartbeat.role == "PRIMARY":
                self._reconcile_dual_primary()

    # -- automatic takeover --------------------------------------------
    def monitor_cycle(self) -> None:
        if self.role in (Role.UNINITIALISED, Role.CONFLICT, Role.TAKING_OVER):
            # Still receive heartbeats, but never auto-take-over from these states.
            return
        decision = self.monitor.evaluate()
        self._persist_check_snapshot(decision)
        if not decision.triggered:
            return
        self.log.warning(
            "automatic_takeover_triggered", reason=decision.reason, evidence=[e.to_json() for e in decision.evidence]
        )
        self.attempt_automatic_takeover(decision)

    def _persist_check_snapshot(self, decision: TakeoverDecision) -> None:
        try:
            snapshot = {
                "at": utc_iso(self.clock.utcnow()),
                "reason": decision.reason,
                "window_started": self.monitor.window_started,
                "classes": [s.to_json() for s in decision.checks],
            }
            self.store.update(last_check_json=json.dumps(snapshot, sort_keys=True))
        except (StateError, ValueError, TypeError) as exc:
            self.log.warning("check_snapshot_persist_failed", error=str(exc))

    def attempt_automatic_takeover(self, decision: TakeoverDecision) -> ActionResult:
        blocked = self._ownership_blocked()
        if blocked:
            self._abandon_takeover(blocked)
            return ActionResult(False, f"takeover blocked: {blocked}")

        if self.role not in (Role.STANDBY,):
            self._abandon_takeover(f"cannot auto-take-over from {self.role}")
            return ActionResult(False, f"takeover not permitted from {self.role}")

        matches, why = self._common_config_matches_peer()
        if not matches:
            self._abandon_takeover(why)
            return ActionResult(False, f"takeover blocked: {why}")

        guard = self.preflight()
        if not guard.ok:
            self._abandon_takeover(guard.reason)
            return ActionResult(False, f"takeover blocked: {guard.reason}")

        # Re-verify the failure still holds after local guards (fresh sample).
        final = self.monitor.collect()
        if any(s.ok for s in final):
            self._abandon_takeover("remote check recovered during preflight")
            self.monitor.reset_window()
            return ActionResult(False, "takeover abandoned: remote check recovered")

        observation = guard.require_observation()
        return self._begin_takeover(
            ipv4=observation.ipv4,
            ipv6=observation.ipv6,
            reason=f"auto:{decision.reason}",
            forced=False,
            resolved=guard.resolved,
        )

    def _abandon_takeover(self, reason: str) -> None:
        self.log.warning("takeover_abandoned", reason=reason)
        self.last_reason = reason

    def _begin_takeover(
        self,
        *,
        ipv4: str | None,
        ipv6: str | None,
        reason: str,
        forced: bool,
        resolved: dict[str, RemoteRecord | None] | None = None,
    ) -> ActionResult:
        missing = self._missing_required_families(ipv4, ipv6)
        if missing:
            return ActionResult(
                False, f"fresh addresses required for {', '.join(missing)}"
            )
        if self._transition_lock:
            return ActionResult(False, "a role transition is already running")
        self._transition_lock = True
        try:
            # Plan BEFORE committing TAKING_OVER so a Cloudflare failure before
            # any mutation leaves us in the prior role (abort, stay standby).
            # Reuse the records already fetched during preflight.
            try:
                if resolved is None:
                    resolved = self.cloudflare.preflight()
                desired = self._desired_records(ipv4=ipv4, ipv6=ipv6)
                changes = self.cloudflare.plan(desired, resolved)
            except CloudflareError as exc:
                detail = f"transfer blocked, cloudflare unavailable before mutation: {exc}"
                self.log.error("transfer_cloudflare_unavailable", error=str(exc))
                self.last_dns_verification = DnsVerification(False, detail, utc_iso(self.clock.utcnow()))
                return ActionResult(False, detail)

            transition = TransferProgress(
                in_progress=True,
                started_at=utc_iso(self.clock.utcnow()),
                desired_ipv4=ipv4,
                desired_ipv6=ipv6,
                pending_records=[c.spec.key for c in changes],
                reason=reason,
            )
            self._set_role(Role.TAKING_OVER, reason=reason, transition=transition)
            self.log.warning("takeover_started", reason=reason, forced=forced, ipv4=ipv4, ipv6=ipv6)
            return self._converge_transfer(forced=forced, resolved=resolved)
        finally:
            self._transition_lock = False

    @staticmethod
    def _role_before_transfer(transition: TransferProgress) -> Role:
        """The role a transfer returns to if it aborts before any mutation.

        A bootstrap starts from ``UNINITIALISED``; every other transfer
        (takeover, failback, automatic) starts from ``STANDBY``.
        """
        if transition.reason.startswith(BOOTSTRAP_REASON):
            return Role.UNINITIALISED
        return Role.STANDBY

    def _converge_transfer(
        self,
        *,
        forced: bool,
        resolved: dict[str, RemoteRecord | None] | None = None,
    ) -> ActionResult:
        state = self.state
        transition = state.transition
        missing = self._missing_required_families(
            transition.desired_ipv4, transition.desired_ipv6
        )
        if missing:
            return ActionResult(
                False, f"transfer has no desired addresses for {', '.join(missing)}"
            )

        # Desired state is computed offline so the abort check below is exact.
        desired = self._desired_records(
            ipv4=transition.desired_ipv4, ipv6=transition.desired_ipv6
        )
        plannable = sum(1 for value in desired.values() if value is not None)

        # A resumed transfer has no fresh snapshot, so plan from current state.
        try:
            if resolved is None:
                resolved = self.cloudflare.preflight()
            changes = self.cloudflare.plan(desired, resolved)
        except CloudflareError as exc:
            # A resumed transfer (some records already applied forward) must keep
            # TAKING_OVER and retry; a fresh attempt has not mutated anything yet.
            if transition.pending_records and len(transition.pending_records) == plannable:
                self.log.error("transfer_cloudflare_unavailable", error=str(exc))
                aborted_to = self._role_before_transfer(transition)
                self._set_role(
                    aborted_to, reason="transfer-aborted-pre-mutation", transition=TransferProgress()
                )
                return ActionResult(False, f"transfer aborted: cloudflare unavailable before mutation: {exc}")
            self.log.error("transfer_cloudflare_unavailable", error=str(exc))
            verification = DnsVerification(
                False, f"transfer paused, cloudflare unavailable: {exc}", utc_iso(self.clock.utcnow())
            )
            self.last_dns_verification = verification
            return ActionResult(False, verification.detail)

        verification = self._apply_changes_forward(changes)
        if verification.verified:
            # Trust the API responses per change, then read the zone back once.
            verification = self._confirm_all_records(desired)
        self.last_dns_verification = verification
        self._log_effective_ttls()
        if not verification.verified:
            # Stay TAKING_OVER; forward convergence resumes on restart/next attempt.
            self.log.error("transfer_incomplete", detail=verification.detail)
            state = self.state
            state.transition.pending_records = [c.spec.key for c in changes if not c.verified]
            self.store.save(state)
            return ActionResult(False, verification.detail)

        completed = TransferProgress(in_progress=False, started_at=transition.started_at, reason=transition.reason)
        self._set_role(Role.PRIMARY, reason=f"transfer-complete:{transition.reason}", transition=completed)
        self.monitor.reset_window()
        self.log.warning("takeover_complete", reason=transition.reason, forced=forced)
        return ActionResult(True, "takeover complete", {"verification": verification.to_json()})

    def _confirm_all_records(
        self, desired: dict[str, DesiredRecord]
    ) -> DnsVerification:
        try:
            resolved = self.cloudflare.read_records()
            changes = self.cloudflare.plan(desired, resolved)
        except CloudflareError as exc:
            return DnsVerification(False, f"final verification failed: {exc}", utc_iso(self.clock.utcnow()))
        if changes:
            return DnsVerification(
                False,
                "records do not all match desired addresses after applying changes",
                utc_iso(self.clock.utcnow()),
                self._records_json(changes),
            )
        return DnsVerification(True, "all managed records verified", utc_iso(self.clock.utcnow()))

    def resume_transfer(self) -> ActionResult | None:
        state = self.state
        if state.role != Role.TAKING_OVER:
            return None
        blocked = self._ownership_blocked()
        if blocked:
            self.log.error("transfer_resume_blocked", reason=blocked)
            return ActionResult(False, f"transfer resume blocked: {blocked}")
        self.log.warning("resuming_transfer_forward")
        return self._converge_transfer(forced=False)

    # -- manual operations --------------------------------------------
    def bootstrap(self, target: str) -> ActionResult:
        """Establish this node's initial role.

        ``target`` is ``"primary"`` (write the managed DNS records and become
        PRIMARY) or ``"standby"`` (validate the site is ready and become
        STANDBY). Either may be run first; neither contacts the peer.
        """
        if target not in BOOTSTRAP_TARGETS:
            return ActionResult(False, f"unknown bootstrap target {target!r}; use primary or standby")
        state = self.state
        if state.role == Role.TAKING_OVER:
            # A previous bootstrap stopped mid-transfer (e.g. Cloudflare rejected
            # one record). Records already applied stay applied: converge forward
            # from the durable pending list rather than making the operator wipe
            # the database and rewrite every record.
            return self._resume_bootstrap(state)
        if state.role != Role.UNINITIALISED:
            return ActionResult(False, f"bootstrap requires UNINITIALISED state, currently {state.role}")
        blocked = self._ownership_blocked()
        if blocked:
            return ActionResult(False, f"bootstrap blocked: {blocked}")
        guard = self.preflight()
        if not guard.ok:
            return ActionResult(False, f"bootstrap blocked: {guard.reason}")
        observation = guard.require_observation()
        self._record_observation(observation)
        if target == "standby":
            return self._bootstrap_standby()
        return self._begin_takeover(
            ipv4=observation.ipv4,
            ipv6=observation.ipv6,
            reason=BOOTSTRAP_REASON,
            forced=False,
            resolved=guard.resolved,
        )

    def _bootstrap_standby(self) -> ActionResult:
        self._set_role(Role.STANDBY, reason=BOOTSTRAP_STANDBY_REASON, transition=TransferProgress())
        self.monitor.reset_window()
        self.log.warning("bootstrap_complete", target="standby", role=str(self.role))
        return ActionResult(True, "bootstrap complete: node is STANDBY", {"role": str(self.role)})

    def _resume_bootstrap(self, state: StoredState) -> ActionResult:
        """Finish a bootstrap left in ``TAKING_OVER`` by an earlier attempt."""
        if not state.transition.in_progress:
            return ActionResult(
                False,
                "bootstrap cannot resume: TAKING_OVER without an in-progress transfer; "
                "state needs operator recovery",
            )
        self.log.warning(
            "bootstrap_resuming_transfer",
            reason=state.transition.reason,
            pending=state.transition.pending_records,
        )
        result = self.resume_transfer()
        if result is None:
            # Only possible if the role changed underneath us; never guess.
            return ActionResult(False, f"bootstrap resume aborted: role is now {self.role}")
        if result.ok:
            return ActionResult(True, "bootstrap complete", result.data)
        return ActionResult(False, f"bootstrap incomplete: {result.message}", result.data)

    def takeover(
        self,
        *,
        force: bool = False,
        acknowledge_fingerprint: str | None = None,
        reason: str = "manual:takeover",
    ) -> ActionResult:
        state = self.state
        if state.role != Role.STANDBY:
            return ActionResult(False, f"takeover requires STANDBY state, currently {state.role}")
        blocked = self._ownership_blocked()
        if blocked:
            return ActionResult(False, f"takeover blocked: {blocked}")

        matches, why = self._common_config_matches_peer()
        if not matches:
            if not force:
                return ActionResult(False, f"config mismatch blocks takeover ({why}); use --force to acknowledge")
            if acknowledge_fingerprint is None:
                return ActionResult(
                    False, "forced takeover with a config mismatch requires --acknowledge-fingerprint"
                )
            if acknowledge_fingerprint != self.config.common_fingerprint():
                return ActionResult(False, "acknowledged fingerprint does not match local config fingerprint")
            self.log.warning("forced_takeover_with_config_mismatch", detail=why)

        guard = self.preflight()
        if not guard.ok:
            return ActionResult(False, f"takeover blocked: {guard.reason}")

        if not force:
            demote = self._request_peer_demote()
            if not demote.ok:
                return ActionResult(
                    False, f"peer demotion failed: {demote.message}; use --force if the peer is unreachable"
                )

        observation = guard.require_observation()
        self._record_observation(observation)
        return self._begin_takeover(
            ipv4=observation.ipv4,
            ipv6=observation.ipv6,
            reason=reason + (":forced" if force else ""),
            forced=force,
            resolved=guard.resolved,
        )

    def failback(
        self,
        *,
        force: bool = False,
        acknowledge_fingerprint: str | None = None,
    ) -> ActionResult:
        """Manual coordinated transfer back to the original site.

        Runs on the destination node (currently STANDBY) and behaves exactly
        like a takeover, with no special automatic restoration behaviour.
        """
        return self.takeover(
            force=force,
            acknowledge_fingerprint=acknowledge_fingerprint,
            reason="manual:failback",
        )

    def _request_peer_demote(self) -> ActionResult:
        try:
            ack = self.peer.request_demote("takeover")
        except (PeerAuthError, ValueError, TypeError) as exc:
            return ActionResult(False, str(exc))
        role = ack.get("role")
        if role not in ("STANDBY", "DEGRADED", "UNINITIALISED"):
            return ActionResult(False, f"peer reported unexpected role {role!r} after demote")
        self.log.info("peer_demoted", peer_role=role)
        return ActionResult(True, "peer demoted", ack)

    def serve_demote(self, reason: str) -> dict[str, Any]:
        """Peer-requested demotion. Only a PRIMARY demotes itself."""
        state = self.state
        if state.role != Role.PRIMARY:
            self.log.info("demote_request_ignored", role=str(state.role), reason=reason)
            return {"role": str(state.role), "changed": False}
        self.log.warning("demoted_by_peer", reason=reason)
        self.monitor.reset_window()
        self._set_role(Role.STANDBY, reason=f"peer-demote:{reason}", transition=TransferProgress())
        return {"role": str(Role.STANDBY), "changed": True}

    # -- dual-primary reconciliation ----------------------------------
    def _reconcile_dual_primary(self) -> None:
        self.log.warning("dual_primary_detected", peer=self.config.peer.node_id)
        blocked = self._ownership_blocked()
        if blocked:
            self.log.error("dual_primary_storage_blocked", reason=blocked)
            self._set_role(Role.CONFLICT, reason=f"dual-primary:{blocked}")
            return
        try:
            resolved = self.cloudflare.preflight()
        except CloudflareError as exc:
            self.log.error("dual_primary_cannot_read_dns", error=str(exc))
            self._set_role(Role.CONFLICT, reason="dual-primary:dns-unreadable")
            return
        peer_hb = self.heartbeats.view.heartbeat
        if peer_hb is None:
            # We only got here from a peer heartbeat, so a missing one means the
            # peer's stated addresses cannot be trusted for reconciliation.
            self.log.error("dual_primary_no_peer_heartbeat")
            self._set_role(Role.CONFLICT, reason="dual-primary:no-peer-heartbeat")
            return
        peer_addrs = {a.lower() for a in (peer_hb.ipv4, peer_hb.ipv6) if a}
        local_state = self.state
        local_addrs = {a.lower() for a in (local_state.ipv4, local_state.ipv6) if a}
        # Records pinned to a single node by design say nothing about who owns
        # the shared ingress; only unrestricted (failover) records are evidence.
        shared_names = {
            s.name for s in self.config.cloudflare.records if s.valid_nodes is None
        }
        records = [
            r for r in resolved.values() if r is not None and r.name in shared_names
        ]
        contents = {r.content.lower() for r in records}
        if not contents:
            # Every managed record is pinned; ownership cannot be inferred here.
            self.log.warning("dual_primary_all_records_pinned", action="require-operator")
            self._set_role(Role.CONFLICT, reason="dual-primary:all-records-pinned")
            return
        if contents and contents.issubset(peer_addrs):
            self.log.warning("dual_primary_peer_owns_dns", action="demote-self")
            self._set_role(Role.STANDBY, reason="dual-primary:peer-owns-dns")
            return
        if contents and contents.issubset(local_addrs):
            self.log.warning("dual_primary_local_owns_dns", action="hold-primary")
            return
        self.log.error("dual_primary_conflict", contents=sorted(contents))
        self._set_role(Role.CONFLICT, reason="dual-primary:ambiguous-dns")

    # -- status --------------------------------------------------------
    def status(self) -> dict[str, Any]:
        state = self.state
        hb = self.heartbeats.view
        last_checks = _parse_check_snapshot(state.last_check_json)
        return {
            "node_id": state.node_id,
            "name": self.config.name,
            "role": str(state.role),
            "transition": state.transition.to_json(),
            "degraded": self.store.degraded,
            "storage": {
                "degraded": self.store.degraded,
                "in_memory_only": self.store.in_memory_only,
                "needs_operator_recovery": self.store.needs_operator_recovery,
                "last_error": self.store.last_error,
            },
            "ip": {"ipv4": state.ipv4, "ipv6": state.ipv6, "observed_at": state.ip_observed_at},
            "peer": {
                "node_id": self.config.peer.node_id,
                "heartbeat": hb.to_json(),
                "config_matches": self._common_config_matches_peer()[0],
            },
            "last_checks": last_checks,
            "local_check": None
            if self.last_local_check is None
            else {
                "caddy_ok": self.last_local_check.caddy_ok,
                "internet_ok": self.last_local_check.internet_ok,
                "detail": self.last_local_check.detail,
            },
            "last_dns_verification": self.last_dns_verification.to_json(),
            "last_reason": self.last_reason,
            "config_fingerprint": self.config.common_fingerprint(),
            "now": utc_iso(self.clock.utcnow()),
        }


def _parse_check_snapshot(raw: str) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _default_sleep(seconds: float) -> None:
    import time

    time.sleep(seconds)
