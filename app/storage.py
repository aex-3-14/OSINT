"""Thread-safe stdlib SQLite WAL + FTS5 persistence layer for local OSINT data.

Stores structured JSON payloads per (collection, id) with indexed sort keys and
full-text search (FTS5 with automatic LIKE fallback when FTS5 is unavailable).
One-time migration from legacy JSON files is tracked in `meta` so clearing a
collection persists across restarts without resurrecting old JSON records.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
import builtins
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .platform_utils import IS_WINDOWS, load_json_safe

_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_\u00C0-\u024F\u0400-\u04FF\u0600-\u06FF\u3040-\u9FFF]+")


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe_fts_query(raw: str) -> str:
    clipped = str(raw or "").strip()[:500]
    tokens = [t[:64] for t in _FTS_TOKEN_RE.findall(clipped) if len(t) >= 2]
    if not tokens:
        return ""
    return " AND ".join(f'"{t}"*' for t in tokens[:8])


class SQLiteStore:
    """Thread-safe SQLite WAL document store with FTS5 full-text indexing."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self.has_fts = False
        self._init_schema()
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        if IS_WINDOWS:
            return
        for suffix in ("", "-wal", "-shm"):
            p = Path(f"{self.path}{suffix}")
            if p.exists():
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=15000")
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA temp_store=MEMORY")
            self._conn.execute("PRAGMA cache_size=-16000")
            try:
                self._conn.execute("PRAGMA mmap_size=67108864")
            except sqlite3.OperationalError:
                pass
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS records (
                    collection TEXT NOT NULL,
                    id TEXT NOT NULL,
                    sort_key TEXT NOT NULL DEFAULT '',
                    payload TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (collection, id)
                );
                CREATE INDEX IF NOT EXISTS idx_records_coll_sort
                    ON records(collection, sort_key DESC);
                """
            )
            try:
                self._conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS records_fts USING fts5(
                        collection UNINDEXED,
                        id UNINDEXED,
                        title,
                        body,
                        tokenize='unicode61'
                    )
                    """
                )
                self.has_fts = True
            except sqlite3.OperationalError:
                self.has_fts = False
            self._conn.commit()

    def _get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else None

    def _set_meta(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    def _upsert_fts(self, collection: str, record_id: str, title: str, body: str) -> None:
        if not self.has_fts:
            return
        self._conn.execute("DELETE FROM records_fts WHERE collection = ? AND id = ?", (collection, record_id))
        self._conn.execute(
            "INSERT INTO records_fts(collection, id, title, body) VALUES(?, ?, ?, ?)",
            (collection, record_id, str(title or "")[:500], str(body or "")[:50_000]),
        )

    def _write_record_unlocked(
        self,
        collection: str,
        record_id: str,
        data: dict[str, Any],
        *,
        sort_key: str,
        title: str,
        body: str,
        now: str,
    ) -> None:
        payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        self._conn.execute(
            """
            INSERT INTO records(collection, id, sort_key, payload, updated_at)
            VALUES(?, ?, ?, ?, ?)
            ON CONFLICT(collection, id) DO UPDATE SET
                sort_key = excluded.sort_key,
                payload = excluded.payload,
                updated_at = excluded.updated_at
            """,
            (collection, record_id, str(sort_key or ""), payload, now),
        )
        self._upsert_fts(collection, record_id, title, body)

    def _rollback_quietly(self) -> None:
        if self._conn.in_transaction:
            try:
                self._conn.rollback()
            except sqlite3.Error:
                pass

    def migrate_json_if_needed(
        self,
        collection: str,
        json_path: Path,
        *,
        id_fn: Callable[[dict[str, Any]], str],
        sort_fn: Callable[[dict[str, Any]], str] | None = None,
        text_fn: Callable[[dict[str, Any]], tuple[str, str]] | None = None,
    ) -> int:
        """One-time migration from legacy JSON list file into SQLite; tracks completion in `meta`."""
        flag_key = f"migrated:{collection}"
        with self._lock:
            if self._get_meta(flag_key) is not None:
                return 0
            raw = load_json_safe(json_path, []) if json_path.exists() else []
            items: list[tuple[str, dict[str, Any], str, str, str]] = []
            if isinstance(raw, list):
                for entry in raw:
                    if not isinstance(entry, dict):
                        continue
                    rid = str(id_fn(entry) or "").strip()
                    if not rid:
                        continue
                    skey = str(sort_fn(entry) or "") if sort_fn else ""
                    title, body = text_fn(entry) if text_fn else (rid, "")
                    items.append((rid, entry, skey, title, body))
            now = _now_iso()
            try:
                for record_id, data, sort_key, title, body in items:
                    self._write_record_unlocked(
                        collection,
                        record_id,
                        data,
                        sort_key=sort_key,
                        title=title,
                        body=body,
                        now=now,
                    )
                self._set_meta(flag_key, "1")
                self._conn.commit()
            except BaseException:
                self._rollback_quietly()
                raise
            return len(items)

    def put(
        self,
        collection: str,
        record_id: str,
        data: dict[str, Any],
        *,
        sort_key: str = "",
        title: str = "",
        body: str = "",
    ) -> None:
        now = _now_iso()
        with self._lock:
            try:
                self._write_record_unlocked(
                    collection,
                    record_id,
                    data,
                    sort_key=sort_key,
                    title=title,
                    body=body,
                    now=now,
                )
                self._conn.commit()
            except BaseException:
                self._rollback_quietly()
                raise

    def put_many(self, collection: str, items: list[tuple[str, dict[str, Any], str, str, str]]) -> None:
        if not items:
            return
        now = _now_iso()
        with self._lock:
            try:
                for record_id, data, sort_key, title, body in items:
                    self._write_record_unlocked(
                        collection,
                        record_id,
                        data,
                        sort_key=sort_key,
                        title=title,
                        body=body,
                        now=now,
                    )
                self._conn.commit()
            except BaseException:
                self._rollback_quietly()
                raise

    def get(self, collection: str, record_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM records WHERE collection = ? AND id = ?",
                (collection, record_id),
            ).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row["payload"])
            return data if isinstance(data, dict) else None
        except json.JSONDecodeError:
            return None

    def list(self, collection: str, *, limit: int = 500) -> list[dict[str, Any]]:
        lim = max(1, min(10_000, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload FROM records WHERE collection = ? ORDER BY sort_key DESC, updated_at DESC LIMIT ?",
                (collection, lim),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                data = json.loads(r["payload"])
                if isinstance(data, dict):
                    out.append(data)
            except json.JSONDecodeError:
                continue
        return out

    def count(self, collection: str) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM records WHERE collection = ?", (collection,)).fetchone()
        return int(row["c"]) if row else 0

    def delete(self, collection: str, record_id: str) -> bool:
        with self._lock:
            try:
                cur = self._conn.execute("DELETE FROM records WHERE collection = ? AND id = ?", (collection, record_id))
                if self.has_fts:
                    self._conn.execute("DELETE FROM records_fts WHERE collection = ? AND id = ?", (collection, record_id))
                self._conn.commit()
                return cur.rowcount > 0
            except BaseException:
                self._rollback_quietly()
                raise

    def clear(self, collection: str) -> int:
        with self._lock:
            try:
                cur = self._conn.execute("DELETE FROM records WHERE collection = ?", (collection,))
                if self.has_fts:
                    self._conn.execute("DELETE FROM records_fts WHERE collection = ?", (collection,))
                self._set_meta(f"migrated:{collection}", "1")
                self._conn.commit()
                return cur.rowcount
            except BaseException:
                self._rollback_quietly()
                raise

    def search(
        self,
        query: str,
        *,
        collections: builtins.list[str] | None = None,
        limit: int = 50,
    ) -> builtins.list[dict[str, Any]]:
        q_raw = str(query or "").strip()
        if not q_raw:
            return []
        lim = max(1, min(500, int(limit)))
        colls: builtins.list[str] = [c for c in (collections or []) if c]
        with self._lock:
            if self.has_fts:
                fts_q = _safe_fts_query(q_raw)
                if fts_q:
                    params: list[Any] = [fts_q]
                    where_coll = ""
                    if colls:
                        placeholders = ",".join("?" for _ in colls)
                        where_coll = f" AND f.collection IN ({placeholders})"
                        params.extend(colls)
                    params.append(lim)
                    try:
                        rows = self._conn.execute(
                            f"""
                            SELECT f.collection, f.id, f.title, r.sort_key
                            FROM records_fts f
                            INNER JOIN records r ON r.collection = f.collection AND r.id = f.id
                            WHERE records_fts MATCH ? {where_coll}
                            ORDER BY bm25(records_fts), r.sort_key DESC
                            LIMIT ?
                            """,  # nosec B608
                            params,
                        ).fetchall()
                        return [
                            {
                                "collection": str(r["collection"]),
                                "id": str(r["id"]),
                                "title": str(r["title"] or ""),
                                "sort_key": str(r["sort_key"] or ""),
                            }
                            for r in rows
                        ]
                    except sqlite3.OperationalError:
                        pass

            # Fallback substring search when FTS5 is absent or query has only punctuation.
            escaped_q = q_raw.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like_pat = f"%{escaped_q}%"
            params_fb: list[Any] = [like_pat]
            where_coll_fb = ""
            if colls:
                placeholders = ",".join("?" for _ in colls)
                where_coll_fb = f" AND collection IN ({placeholders})"
                params_fb.extend(colls)
            params_fb.append(lim)
            rows = self._conn.execute(
                f"""
                SELECT collection, id, sort_key
                FROM records
                WHERE LOWER(payload) LIKE ? ESCAPE '\\' {where_coll_fb}
                ORDER BY sort_key DESC
                LIMIT ?
                """,  # nosec B608
                params_fb,
            ).fetchall()
            return [
                {
                    "collection": str(r["collection"]),
                    "id": str(r["id"]),
                    "title": str(r["id"]),
                    "sort_key": str(r["sort_key"] or ""),
                }
                for r in rows
            ]

    def vacuum(self) -> None:
        """Checkpoint WAL and compact free database pages after destructive clears/resets."""
        with self._lock:
            try:
                if self._conn.in_transaction:
                    return
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._conn.execute("VACUUM")
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._restrict_permissions()
            except sqlite3.Error:
                pass

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
