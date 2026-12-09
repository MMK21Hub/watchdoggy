from __future__ import annotations

import sqlite3

from watchdoggy.models import Role
from watchdoggy.state import StateStore, StoredState, TransferProgress


def test_roundtrip_persists_role_and_transition(tmp_path):
    path = tmp_path / "s.db"
    store = StateStore(path)
    store.initialize("surrey", "fp")
    store.save(
        StoredState(
            node_id="surrey",
            role=Role.TAKING_OVER,
            transition=TransferProgress(in_progress=True, desired_ipv4="9.9.9.9", desired_ipv6="2606:4700::1"),
            ipv4="9.9.9.9",
            ipv6="2606:4700::1",
            config_fingerprint="fp",
        )
    )
    store.close()

    reopened = StateStore(path)
    reopened.initialize("surrey", "fp")
    state = reopened.load()
    assert state.role == Role.TAKING_OVER
    assert state.transition.in_progress
    assert state.transition.desired_ipv4 == "9.9.9.9"
    reopened.close()


def test_node_id_mismatch_rejected(tmp_path):
    path = tmp_path / "s.db"
    store = StateStore(path)
    store.initialize("surrey", "fp")
    store.close()
    other = StateStore(path)
    try:
        other.initialize("lboro", "fp")
        raise AssertionError("expected mismatch")
    except Exception as exc:
        assert "does not match" in str(exc)
    finally:
        other.close()


def test_write_failure_degrades_but_keeps_memory(tmp_path, monkeypatch):
    path = tmp_path / "s.db"
    store = StateStore(path)
    store.initialize("surrey", "fp")

    # Force a write failure on the real connection.
    def boom(*_a, **_k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(store, "_write", boom)
    store.update(role=Role.PRIMARY)
    assert store.degraded
    # Memory copy preserved the attempted change.
    assert store.load().role == Role.PRIMARY


def test_recovery_rewrites_latest_snapshot(tmp_path, monkeypatch):
    path = tmp_path / "s.db"
    store = StateStore(path)
    store.initialize("surrey", "fp")
    real_write = store._write

    def boom(*a, **k):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(store, "_write", boom)
    store.update(role=Role.PRIMARY)
    assert store.degraded
    # Restore the real writer and recover: latest snapshot persists.
    monkeypatch.setattr(store, "_write", real_write)
    assert store.try_recover()
    assert not store.degraded
    store.close()

    reopened = StateStore(path)
    reopened.initialize("surrey", "fp")
    assert reopened.load().role == Role.PRIMARY
    reopened.close()


def test_unopenable_database_is_in_memory_and_inert(tmp_path):
    # A directory where a file is expected makes sqlite fail to open.
    bogus = tmp_path / "notafile"
    bogus.mkdir()
    store = StateStore(bogus, memory_fallback=True)
    store.initialize("surrey", "fp")
    assert store.degraded
    assert store.in_memory_only
    assert store.load().role == Role.UNINITIALISED


def test_corrupt_database_requires_operator_recovery(tmp_path):
    path = tmp_path / "corrupt.db"
    path.write_bytes(b"this is not a sqlite database at all" * 100)
    store = StateStore(path, memory_fallback=True)
    store.initialize("surrey", "fp")
    # Corruption must never be guessed as fresh/primary.
    assert store.needs_operator_recovery
    assert store.load().role == Role.UNINITIALISED


def test_autoincrement_not_needed_single_row(tmp_path):
    path = tmp_path / "s.db"
    store = StateStore(path)
    store.initialize("surrey", "fp")
    store.update(role=Role.STANDBY)
    store.update(role=Role.PRIMARY)
    assert store.load().role == Role.PRIMARY
    store.close()
