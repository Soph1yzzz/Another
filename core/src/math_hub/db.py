"""SQLite (WAL) persistence layer with transactional integrity and schema setup."""

from __future__ import annotations

import hashlib
import secrets
import json
import os
import sqlite3
import time
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .db_schema import SCHEMA_SQL, migrate as _migrate_schema


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _rotate_legacy_credentials(conn: sqlite3.Connection) -> None:
    for actor in ("gpt", "neon", "human", "trusted-lean4-verifier"):
        # Public default credentials shipped with v2.0 cannot be trusted.
        old = "local-" + ("verifier" if actor == "trusted-lean4-verifier" else actor)
        conn.execute("UPDATE actors SET token_hash=? WHERE actor_id=? AND token_hash=?", (hashlib.sha256(secrets.token_bytes(32)).hexdigest(), actor, sha256_text(old)))


class HubDatabase:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        from .tx_observe import Timed, _ROOT
        observe = self.db_path.absolute() == _ROOT / "data" / "research_hub.db"
        conn = sqlite3.connect(
            self.db_path.absolute().as_uri(), uri=True,
            factory=Timed if observe else sqlite3.Connection,
            timeout=15.0,
            isolation_level=None,
            check_same_thread=False,
        )
        if observe: conn._begin()
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 10000;")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            from . import team, adversarial, finalization, another, scheduling, exclusive_resources
            conn.executescript(SCHEMA_SQL + adversarial.SCHEMA + team.SCHEMA + finalization.SCHEMA + another.SCHEMA + scheduling.SCHEMA + exclusive_resources.SCHEMA)
            # Rebuild this single table on legacy databases. Referencing table names
            # stay unchanged; foreign_key_check before commit protects old records.
            conn.execute("PRAGMA foreign_keys=OFF")
            conn.execute("BEGIN IMMEDIATE")
            try:
                _migrate_schema(
                    conn, rotate_legacy_credentials=_rotate_legacy_credentials
                )
                from .semantic_quorum import freeze_previous_policy
                freeze_previous_policy(conn)
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        finally:
            conn.close()

    @contextmanager
    def read_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN DEFERRED")
            yield conn
        finally:
            if conn.in_transaction: conn.rollback()
            conn.close()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        measure = os.environ.get("MATH_HUB_TX_TIMING") == "1"
        started = time.monotonic()
        acquired = committed = None
        try:
            conn.execute("BEGIN IMMEDIATE;")
            acquired = time.monotonic()
            yield conn
            conn.execute("COMMIT;")
            committed = time.monotonic()
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()
            if measure:
                end = time.monotonic()
                try:
                    print(json.dumps({"metric":"db_write_tx","begin_wait_s":round((acquired or end)-started,6),
                                      "hold_s":round((committed or end)-acquired,6) if acquired is not None else None,
                                      "committed":committed is not None}),file=sys.stderr,flush=True)
                except OSError:
                    pass

    @contextmanager
    def prepared_write_tx(self, prepare, publish, *, retries=1, require_prepared=False,
                          conflict="NEXT_SNAPSHOT_CHANGED", retry_spread_ms=0, read_until=None):
        """Speculatively prepare advisory data without holding the writer lock.

        A version change discards all prepared results. After bounded retry,
        run the original writer path. Never replay a caller's mutation.
        """
        conn = self._connect()
        started=time.monotonic(); prep_s=wait_s=0.0; discarded=0; acquired=None; committed=False
        try:
            attempt = 0
            while True:
                # Desynchronize competing readers after rollback, outside any
                # transaction. Only preparation repeats, never a mutation.
                if attempt and read_until is not None and require_prepared:
                    # Only speculative reads. After rollback no lock or snapshot is held.
                    # Next already reserves commit and response outside read_until.
                    # Let one fresh read use a quieter interval after a slow first
                    # snapshot. Later retries must fit an observed average pass.
                    left = read_until - time.monotonic()
                    mean = prep_s / attempt
                    delay = min(0.35, 0.025 * attempt, mean)
                    if left <= delay or (attempt > 1 and left - delay <= mean):
                        break
                    time.sleep(delay)
                elif attempt and retry_spread_ms:
                    time.sleep(secrets.randbelow(retry_spread_ms * attempt) / 1000)
                before = conn.execute("PRAGMA data_version").fetchone()[0]
                conn.execute("PRAGMA query_only=ON")
                conn.execute("BEGIN DEFERRED")
                tick=time.monotonic()
                try:
                    prepared = prepare(conn)
                finally:
                    prep_s+=time.monotonic()-tick
                    conn.rollback()
                    conn.execute("PRAGMA query_only=OFF")
                tick=time.monotonic()
                conn.execute("BEGIN IMMEDIATE")
                acquired=time.monotonic(); wait_s+=acquired-tick
                if conn.execute("PRAGMA data_version").fetchone()[0] == before:
                    publish(conn, prepared)
                    break
                discarded+=1
                conn.rollback()
                acquired=None
                attempt+=1
                if attempt>retries and (read_until is None or not require_prepared):
                    break
            if acquired is None:
                if require_prepared:
                    from .models import ConflictError
                    raise ConflictError(f"{conflict}: no mutation made; check keyed receipt before retry")
                tick=time.monotonic()
                conn.execute("BEGIN IMMEDIATE")
                acquired=time.monotonic(); wait_s+=acquired-tick
            yield conn
            conn.commit()
            committed=True
        finally:
            if conn.in_transaction:
                conn.rollback()
            conn.close()
            if os.environ.get("MATH_HUB_TX_TIMING")=="1":
                try:
                    print(json.dumps({"metric":"db_prepared_write_tx","prepare_s":round(prep_s,6),"discarded":discarded,"begin_wait_s":round(wait_s,6),"hold_s":round(time.monotonic()-acquired,6) if acquired is not None else None,"committed":committed}),file=sys.stderr,flush=True)
                except OSError: pass

    def record_event(
        self,
        conn: sqlite3.Connection,
        *,
        problem_id: str | None,
        entity_type: str,
        entity_id: str,
        event_type: str,
        payload: dict[str, Any],
        actor_id: str,
        session_id: str,
    ) -> int:
        cur = conn.execute(
            """
            INSERT INTO events (problem_id, entity_type, entity_id, event_type, payload_json, actor_id, session_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                problem_id,
                entity_type,
                entity_id,
                event_type,
                canonical_json(payload),
                actor_id,
                session_id,
                utc_now(),
            ),
        )
        return int(cur.lastrowid)


def default_db_path() -> Path:
    env = os.environ.get("MATH_HUB_DB")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[2] / "data" / "research_hub.db"
