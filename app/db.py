import hashlib
import hmac
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from app import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,          -- links the input row and output row of one request
    timestamp TEXT NOT NULL,           -- ISO 8601 UTC
    direction TEXT NOT NULL CHECK (direction IN ('input', 'output')),
    action TEXT NOT NULL CHECK (action IN ('allowed', 'redacted', 'blocked')),
    attack_type TEXT,                  -- prompt_injection | secret_leak | pii | NULL
    risk_score REAL,
    scan_latency_ms REAL,
    llm_latency_ms REAL,               -- only filled on output rows
    snippet_hash TEXT,                 -- HMAC-SHA256 of the text
    snippet_preview TEXT               -- sanitized, <= 80 chars, empty if blocked
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(timestamp);
"""


@contextmanager
def _conn():
    conn = sqlite3.connect(config.DB_PATH, timeout=5)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with _conn() as c:
        c.execute("PRAGMA journal_mode=WAL")  # allows reads while writing
        c.executescript(SCHEMA)


def _hmac(text: str) -> str:
    return hmac.new(config.LOG_HASH_KEY.encode(), text.encode(), hashlib.sha256).hexdigest()


def log_event(request_id, direction, action, attack_type, risk_score, scan_ms, llm_ms, text) -> None:
    preview = "" if action == "blocked" else text[:80].replace("\n", " ")
    with _conn() as c:
        c.execute(
            "INSERT INTO audit ("
            "request_id, timestamp, direction, action, attack_type, "
            "risk_score, scan_latency_ms, llm_latency_ms, snippet_hash, snippet_preview"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                request_id,
                datetime.now(timezone.utc).isoformat(),
                direction,
                action,
                attack_type,
                risk_score,
                round(scan_ms, 2),
                None if llm_ms is None else round(llm_ms, 2),
                _hmac(text),
                preview,
            ),
        )