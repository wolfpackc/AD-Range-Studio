from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "ad_range.db"
_LOCK = threading.RLock()


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS scenarios (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            seed TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            completed INTEGER NOT NULL DEFAULT 0,
            state_json TEXT NOT NULL
        )
        """)
        conn.execute("""
        CREATE TABLE IF NOT EXISTS checkpoints (
            id TEXT PRIMARY KEY,
            scenario_id TEXT NOT NULL,
            label TEXT NOT NULL,
            created_at TEXT NOT NULL,
            state_json TEXT NOT NULL,
            FOREIGN KEY(scenario_id) REFERENCES scenarios(id) ON DELETE CASCADE
        )
        """)
        conn.commit()


def create_scenario_record(name: str, difficulty: str, seed: str, state: dict[str, Any]) -> dict[str, Any]:
    scenario_id = uuid.uuid4().hex[:12]
    now = utcnow()
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO scenarios(id,name,difficulty,seed,created_at,updated_at,completed,state_json) VALUES(?,?,?,?,?,?,?,?)",
            (scenario_id, name, difficulty, seed, now, now, 0, json.dumps(state)),
        )
        conn.commit()
    return get_scenario_record(scenario_id)


def list_scenarios() -> list[dict[str, Any]]:
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT id,name,difficulty,seed,created_at,updated_at,completed,state_json FROM scenarios ORDER BY updated_at DESC").fetchall()
    out = []
    for r in rows:
        state = json.loads(r["state_json"])
        objectives = state.get("objectives", [])
        completed = sum(1 for o in objectives if o.get("completed"))
        progress = int((completed / len(objectives)) * 100) if objectives else 0
        info = state.get("scenario_info", {})
        out.append({
            "id": r["id"], "name": r["name"], "difficulty": r["difficulty"], "seed": r["seed"],
            "created_at": r["created_at"], "updated_at": r["updated_at"], "completed": bool(r["completed"]),
            "progress": progress, "host_count": info.get("host_count", len(state.get("definition", {}).get("hosts", {}))),
            "intent": info.get("intent", "mixed"), "generation_mode": info.get("generation_mode", "legacy"),
        })
    return out


def get_scenario_record(scenario_id: str) -> dict[str, Any]:
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM scenarios WHERE id=?", (scenario_id,)).fetchone()
    if not row:
        raise KeyError(scenario_id)
    return {
        "id": row["id"], "name": row["name"], "difficulty": row["difficulty"], "seed": row["seed"],
        "created_at": row["created_at"], "updated_at": row["updated_at"], "completed": bool(row["completed"]),
        "state": json.loads(row["state_json"]),
    }


def save_state(scenario_id: str, state: dict[str, Any], *, completed: bool | None = None) -> dict[str, Any]:
    now = utcnow()
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        if completed is None:
            conn.execute("UPDATE scenarios SET state_json=?,updated_at=? WHERE id=?", (json.dumps(state), now, scenario_id))
        else:
            conn.execute("UPDATE scenarios SET state_json=?,updated_at=?,completed=? WHERE id=?", (json.dumps(state), now, int(completed), scenario_id))
        conn.commit()
    return get_scenario_record(scenario_id)


def update_meta(scenario_id: str, *, name: str | None = None) -> None:
    if name is None:
        return
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE scenarios SET name=?,updated_at=? WHERE id=?", (name, utcnow(), scenario_id))
        conn.commit()


def delete_scenario(scenario_id: str) -> None:
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM checkpoints WHERE scenario_id=?", (scenario_id,))
        conn.execute("DELETE FROM scenarios WHERE id=?", (scenario_id,))
        conn.commit()


def create_checkpoint(scenario_id: str, label: str) -> dict[str, Any]:
    record = get_scenario_record(scenario_id)
    checkpoint_id = uuid.uuid4().hex[:12]
    now = utcnow()
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO checkpoints(id,scenario_id,label,created_at,state_json) VALUES(?,?,?,?,?)",
            (checkpoint_id, scenario_id, label, now, json.dumps(record["state"])),
        )
        conn.commit()
    return {"id": checkpoint_id, "scenario_id": scenario_id, "label": label, "created_at": now}


def list_checkpoints(scenario_id: str) -> list[dict[str, Any]]:
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT id,label,created_at FROM checkpoints WHERE scenario_id=? ORDER BY created_at DESC", (scenario_id,)).fetchall()
    return [dict(r) for r in rows]


def restore_checkpoint(scenario_id: str, checkpoint_id: str) -> dict[str, Any]:
    with _LOCK, sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT state_json FROM checkpoints WHERE id=? AND scenario_id=?", (checkpoint_id, scenario_id)).fetchone()
    if not row:
        raise KeyError(checkpoint_id)
    state = json.loads(row["state_json"])
    return save_state(scenario_id, deepcopy(state))
