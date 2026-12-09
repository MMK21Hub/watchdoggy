from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .clock import utc_iso
from .models import Role

SCHEMA_VERSION = 1


class StateError(Exception):
    """Durable state could not be read or written."""


@dataclass
class TransferProgress:
    """Persisted progress for a role transition, so a restart resumes forward."""

    in_progress: bool = False
    started_at: str | None = None
    desired_ipv4: str | None = None
    desired_ipv6: str | None = None
    pending_records: list[str] = field(default_factory=list)
    reason: str = ""

    def to_json(self) -> dict[str, Any]:
        return {
            "in_progress": self.in_progress,
            "started_at": self.started_at,
            "desired_ipv4": self.desired_ipv4,
            "desired_ipv6": self.desired_ipv6,
            "pending_records": list(self.pending_records),
            "reason": self.reason,
        }

    @staticmethod
    def from_json(data: Any) -> "TransferProgress":
        if not isinstance(data, dict):
            return TransferProgress()
        try:
            return TransferProgress(
                in_progress=bool(data.get("in_progress", False)),
                started_at=_opt(data.get("started_at")),
                desired_ipv4=_opt(data.get("desired_ipv4")),
                desired_ipv6=_opt(data.get("desired_ipv6")),
                pending_records=[str(x) for x in data.get("pending_records") or []],
                reason=str(data.get("reason") or ""),
            )
        except (TypeError, ValueError):
            return TransferProgress()


def _opt(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text or None


@dataclass
class StoredState:
    node_id: str
    role: Role = Role.UNINITIALISED
    transition: TransferProgress = field(default_factory=TransferProgress)
    ipv4: str | None = None
    ipv6: str | None = None
    ip_observed_at: str | None = None
    config_fingerprint: str = ""
    peer_fingerprint: str = ""
    last_check_json: str = ""
    updated_at: str | None = None

    def copy(self) -> "StoredState":
        return StoredState(
            node_id=self.node_id,
            role=self.role,
            transition=TransferProgress.from_json(self.transition.to_json()),
            ipv4=self.ipv4,
            ipv6=self.ipv6,
            ip_observed_at=self.ip_observed_at,
            config_fingerprint=self.config_fingerprint,
            peer_fingerprint=self.peer_fingerprint,
            last_check_json=self.last_check_json,
            updated_at=self.updated_at,
        )


class StateStore:
    """Durable operational state with a safe in-memory degradation mode.

    Reads are served from the last known good snapshot. Writes fall back to
    memory when SQLite fails, and the store reports ``degraded`` so callers
    can block ownership changes. Recovery reopens the database and rewrites
    the latest snapshot.
    """

    def __init__(self, path: Path, *, memory_fallback: bool = True) -> None:
        self._path = Path(path)
        self._memory_fallback = memory_fallback
        self._conn: sqlite3.Connection | None = None
        self._snapshot: StoredState | None = None
        # The peer API serves requests on other threads and persists heartbeat
        # fingerprints, so all state access is serialised behind a re-entrant lock.
        self._lock = threading.RLock()
        self._degraded = False
        self._last_error = ""
        self._needs_recovery = False
        self._ever_open = False

    # -- lifecycle -----------------------------------------------------
    def initialize(self, node_id: str, config_fingerprint: str) -> None:
        with self._lock:
            self._initialize_locked(node_id, config_fingerprint)

    def _initialize_locked(self, node_id: str, config_fingerprint: str) -> None:
        self._open()
        self._ever_open = True
        if self._conn is None:
            # Could not even open storage (e.g. disk full, permission denied).
            # Continue in memory, inert, and require recovery before any change.
            self._snapshot = StoredState(
                node_id=node_id,
                role=Role.UNINITIALISED,
                config_fingerprint=config_fingerprint,
                updated_at=utc_iso(),
            )
            return
        loaded = self._read_state()
        if loaded is None:
            self._snapshot = StoredState(
                node_id=node_id,
                role=Role.UNINITIALISED,
                config_fingerprint=config_fingerprint,
                updated_at=utc_iso(),
            )
            if not self._needs_recovery:
                # A genuinely empty but valid database: legitimately fresh.
                self._write(self._snapshot)
            return
        if loaded.node_id and loaded.node_id != node_id:
            raise StateError(
                f"database node_id {loaded.node_id!r} does not match configured node_id {node_id!r}"
            )
        loaded.node_id = node_id
        # A fingerprint change is expected on config edits; record the new one.
        if loaded.config_fingerprint != config_fingerprint:
            loaded.config_fingerprint = config_fingerprint
            loaded.updated_at = utc_iso()
            self._write(loaded)
        self._snapshot = loaded

    @property
    def degraded(self) -> bool:
        return self._degraded

    @property
    def needs_operator_recovery(self) -> bool:
        return self._needs_recovery

    @property
    def last_error(self) -> str:
        return self._last_error

    @property
    def in_memory_only(self) -> bool:
        return self._conn is None and self._snapshot is not None

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None

    # -- reads / writes ------------------------------------------------
    def load(self) -> StoredState:
        with self._lock:
            if self._snapshot is None:
                if self._needs_recovery and self._memory_fallback:
                    snapshot = StoredState(node_id="", role=Role.UNINITIALISED)
                    self._snapshot = snapshot
                    return snapshot.copy()
                raise StateError("state store not initialized")
            return self._snapshot.copy()

    def save(self, state: StoredState) -> None:
        with self._lock:
            state.updated_at = utc_iso()
            self._snapshot = state.copy()
            if self._conn is None:
                # We are in memory-fallback mode; nothing durable to do.
                return
            try:
                self._write(state)
                if self._degraded:
                    self._degraded = False
                    self._last_error = ""
            except (sqlite3.Error, OSError, StateError) as exc:
                self._enter_degraded(f"state write failed: {exc}")

    def update(self, **changes: Any) -> StoredState:
        with self._lock:
            state = self.load()
            for key, value in changes.items():
                if not hasattr(state, key):
                    raise AttributeError(f"unknown state field {key!r}")
                setattr(state, key, value)
            self.save(state)
            return state

    def try_recover(self) -> bool:
        """Attempt to restore durable storage. Returns True when healthy."""
        with self._lock:
            if not self._degraded and self._conn is not None:
                return True
            try:
                self._close_locked()
                self._open()
                if self._snapshot is not None:
                    self._write(self._snapshot)
                self._degraded = False
                self._last_error = ""
                return True
            except (sqlite3.Error, OSError, StateError) as exc:
                self._enter_degraded(f"state recovery failed: {exc}")
                return False

    def try_recover_if_degraded(self) -> bool:
        """Recover storage only while degraded. Returns current health."""
        with self._lock:
            if not self._degraded:
                return self._conn is not None
            return self.try_recover()

    def _close_locked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            self._conn = None

    # -- internals -----------------------------------------------------
    def _enter_degraded(self, reason: str) -> None:
        self._degraded = True
        self._last_error = reason
        try:
            if self._conn is not None:
                self._conn.close()
        except sqlite3.Error:
            pass
        self._conn = None

    def _open(self) -> None:
        try:
            if self._path.parent and not self._path.parent.exists():
                self._path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                self._path, timeout=5.0, isolation_level=None, check_same_thread=False
            )
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    schema_version INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    transition_json TEXT NOT NULL,
                    ipv4 TEXT,
                    ipv6 TEXT,
                    ip_observed_at TEXT,
                    config_fingerprint TEXT NOT NULL,
                    peer_fingerprint TEXT NOT NULL DEFAULT '',
                    last_check_json TEXT NOT NULL DEFAULT '',
                    updated_at TEXT NOT NULL
                )
                """
            )
            columns = {row[1] for row in conn.execute("PRAGMA table_info(state)")}
            if "peer_fingerprint" not in columns:
                conn.execute("ALTER TABLE state ADD COLUMN peer_fingerprint TEXT NOT NULL DEFAULT ''")
            if "last_check_json" not in columns:
                conn.execute("ALTER TABLE state ADD COLUMN last_check_json TEXT NOT NULL DEFAULT ''")
            self._conn = conn
        except (sqlite3.Error, OSError) as exc:
            if not self._memory_fallback:
                raise StateError(f"cannot open state database {self._path}: {exc}") from exc
            self._enter_degraded(f"cannot open state database {self._path}: {exc}")
            # If the file exists but cannot be read as SQLite, it is corrupt and
            # must never be treated as a fresh node.
            self._needs_recovery = self._path.exists()

    def _read_state(self) -> StoredState | None:
        """Return stored state, or None when the DB has no row.

        A read failure (corrupt file, bad schema, invalid role) sets
        ``_needs_recovery`` so callers go inert rather than guessing.
        """
        if self._conn is None:
            return None
        try:
            row = self._conn.execute(
                "SELECT schema_version, node_id, role, transition_json, ipv4, ipv6,"
                " ip_observed_at, config_fingerprint, peer_fingerprint, last_check_json, updated_at"
                " FROM state WHERE id = 1"
            ).fetchone()
        except sqlite3.Error as exc:
            self._needs_recovery = True
            self._last_error = f"cannot read state database: {exc}"
            if not self._memory_fallback:
                raise StateError(f"cannot read state database: {exc}") from exc
            self._enter_degraded(f"cannot read state database: {exc}")
            return None
        if row is None:
            return None
        (
            schema_version,
            node_id,
            role,
            transition_json,
            ipv4,
            ipv6,
            ip_observed_at,
            fingerprint,
            peer_fingerprint,
            last_check_json,
            updated_at,
        ) = row
        if int(schema_version) != SCHEMA_VERSION:
            raise StateError(f"unsupported state schema version {schema_version}")
        try:
            role_value = Role(str(role))
        except ValueError as exc:
            raise StateError(f"stored role {role!r} is invalid") from exc
        try:
            transition_raw = json.loads(transition_json or "{}")
        except json.JSONDecodeError:
            transition_raw = {}
        return StoredState(
            node_id=str(node_id),
            role=role_value,
            transition=TransferProgress.from_json(transition_raw),
            ipv4=_opt(ipv4),
            ipv6=_opt(ipv6),
            ip_observed_at=_opt(ip_observed_at),
            config_fingerprint=str(fingerprint),
            peer_fingerprint=str(peer_fingerprint or ""),
            last_check_json=str(last_check_json or ""),
            updated_at=_opt(updated_at),
        )

    def _write(self, state: StoredState) -> None:
        if self._conn is None:
            raise StateError("no database connection")
        try:
            with self._conn:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute(
                    """
                    INSERT INTO state (id, schema_version, node_id, role, transition_json,
                                       ipv4, ipv6, ip_observed_at, config_fingerprint,
                                       peer_fingerprint, last_check_json, updated_at)
                    VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        schema_version=excluded.schema_version,
                        node_id=excluded.node_id,
                        role=excluded.role,
                        transition_json=excluded.transition_json,
                        ipv4=excluded.ipv4,
                        ipv6=excluded.ipv6,
                        ip_observed_at=excluded.ip_observed_at,
                        config_fingerprint=excluded.config_fingerprint,
                        peer_fingerprint=excluded.peer_fingerprint,
                        last_check_json=excluded.last_check_json,
                        updated_at=excluded.updated_at
                    """,
                    (
                        SCHEMA_VERSION,
                        state.node_id,
                        str(state.role),
                        json.dumps(state.transition.to_json(), sort_keys=True),
                        state.ipv4,
                        state.ipv6,
                        state.ip_observed_at,
                        state.config_fingerprint,
                        state.peer_fingerprint,
                        state.last_check_json,
                        state.updated_at or utc_iso(),
                    ),
                )
                self._conn.execute("COMMIT")
        except sqlite3.Error:
            try:
                self._conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise

    def __enter__(self) -> "StateStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
