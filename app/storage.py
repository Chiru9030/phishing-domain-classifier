from __future__ import annotations

import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any


class ClassificationStore:
    """SQLite WAL archive for classified domains, feature explanations, and operator events."""

    def __init__(self, data_dir: str) -> None:
        Path(data_dir).mkdir(parents=True, exist_ok=True)
        self.db_path = os.path.join(data_dir, "phishing_classifier.db")
        self._lock = Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA foreign_keys=ON;
                PRAGMA busy_timeout=5000;

                CREATE TABLE IF NOT EXISTS domain_classifications (
                    id TEXT PRIMARY KEY,
                    raw_input TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    phishing_probability REAL NOT NULL,
                    entropy REAL NOT NULL,
                    matched_brand TEXT NOT NULL DEFAULT '',
                    punycode_flag INTEGER NOT NULL DEFAULT 0,
                    features_json TEXT NOT NULL,
                    drivers_json TEXT NOT NULL,
                    external_intel_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_cls_created ON domain_classifications(created_at DESC);

                CREATE TABLE IF NOT EXISTS classifier_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def ping(self) -> None:
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    def save_result(self, entry: dict[str, Any]) -> dict[str, Any]:
        rec_id = "cls-" + secrets.token_hex(6)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO domain_classifications (
                    id, raw_input, hostname, verdict, phishing_probability, entropy,
                    matched_brand, punycode_flag, features_json, drivers_json,
                    external_intel_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec_id,
                    entry["raw_input"],
                    entry["hostname"],
                    entry["verdict"],
                    float(entry["phishing_probability"]),
                    float(entry["features"]["shannon_entropy"]),
                    entry.get("matched_brand", ""),
                    1 if entry["features"]["is_punycode"] else 0,
                    json.dumps(entry["features"]),
                    json.dumps(entry["risk_drivers"]),
                    json.dumps(entry.get("external_intel", {})),
                    now,
                ),
            )
            self._conn.commit()
        return {**entry, "id": rec_id, "created_at": now}

    def list_results(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, raw_input, hostname, verdict, phishing_probability, entropy,
                       matched_brand, punycode_flag, features_json, drivers_json,
                       external_intel_json, created_at
                FROM domain_classifications ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["features"] = json.loads(d.pop("features_json"))
                d["risk_drivers"] = json.loads(d.pop("drivers_json"))
                d["external_intel"] = json.loads(d.pop("external_intel_json"))
                d["punycode_flag"] = bool(d["punycode_flag"])
                out.append(d)
            return out

    def record_event(self, actor: str, action: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO classifier_events (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
                (actor, action, detail, datetime.now(timezone.utc).isoformat()),
            )
            self._conn.commit()

    def list_events(self, limit: int = 25) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, actor, action, detail, created_at FROM classifier_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
