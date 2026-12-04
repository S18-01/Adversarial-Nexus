import sqlite3
import json
import os
from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

ROOT = Path(__file__).resolve().parents[2]
DB_PATH = Path(os.getenv(
    "NEXUS_DB_PATH",
    str(ROOT / "nexus.db")
))

def connect():
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row

    db.execute("""
        CREATE TABLE IF NOT EXISTS security_runs (
            run_id TEXT PRIMARY KEY,
            scenario TEXT NOT NULL,
            status TEXT NOT NULL,
            duration_ms REAL NOT NULL,
            created_at TEXT NOT NULL,
            evidence TEXT NOT NULL
        )
    """)

    db.commit()
    return db

def save_run(result):
    with closing(connect()) as db:
        db.execute("""
            INSERT OR REPLACE INTO security_runs
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            result["run_id"],
            result["scenario"],
            result["detection"]["status"],
            result["duration_ms"],
            datetime.now(timezone.utc).isoformat(),
            json.dumps(result)
        ))
        db.commit()

def analytics():
    with closing(connect()) as db:
        row = db.execute("""
            SELECT
                COUNT(*) AS total_runs,
                COALESCE(SUM(
                    CASE WHEN status = 'DETECTED'
                    THEN 1 ELSE 0 END
                ), 0) AS detected,
                COALESCE(AVG(duration_ms), 0)
                    AS average_latency_ms
            FROM security_runs
        """).fetchone()

        return {
            "total_runs": row["total_runs"],
            "detected": row["detected"],
            "average_latency_ms": round(
                row["average_latency_ms"], 2
            )
        }

def history():
    with closing(connect()) as db:
        rows = db.execute("""
            SELECT run_id, scenario, status,
                   duration_ms, created_at
            FROM security_runs
            ORDER BY created_at DESC
            LIMIT 50
        """).fetchall()

        return [dict(row) for row in rows]

# Prevent uncontrolled database growth in public mode
import os

_original_save_run = save_run

def save_run(result):
    if os.getenv("PUBLIC_DEMO", "false").lower() == "true":
        return

    return _original_save_run(result)
