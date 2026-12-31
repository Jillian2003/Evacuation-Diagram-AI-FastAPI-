from __future__ import annotations

import json
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


_LOCK = threading.Lock()


def _utc_now_iso() -> str:
    return datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def load_history(history_path: Path) -> List[Dict[str, Any]]:
    """Load analysis history entries.

    Returns newest-first list. If the file doesn't exist or is invalid, returns [].
    """

    if not history_path.exists():
        return []
    try:
        raw = history_path.read_text(encoding="utf-8")
        data = json.loads(raw or "[]")
        if isinstance(data, list):
            return [e for e in data if isinstance(e, dict)]
    except Exception:
        return []
    return []


def save_history(history_path: Path, entries: List[Dict[str, Any]]) -> None:
    with _LOCK:
        _atomic_write_json(history_path, entries)


def add_entry(history_path: Path, entry: Dict[str, Any], max_entries: int = 50) -> None:
    """Add a new entry (newest-first) and persist to disk."""

    with _LOCK:
        entries = load_history(history_path)
        entries.insert(0, entry)
        entries = entries[: max(1, int(max_entries))]
        _atomic_write_json(history_path, entries)


def get_entry(history_path: Path, entry_id: str) -> Optional[Dict[str, Any]]:
    entries = load_history(history_path)
    for e in entries:
        if str(e.get("id")) == str(entry_id):
            return e
    return None


def delete_entry(history_path: Path, entry_id: str) -> None:
    with _LOCK:
        entries = load_history(history_path)
        entries = [e for e in entries if str(e.get("id")) != str(entry_id)]
        _atomic_write_json(history_path, entries)


def make_entry(*,
    entry_id: str,
    campus_name: str,
    building_name: str,
    title: str | None = None,
    category: str,
    notes: str | None = None,
    created_by: str | None = None,
    sensitive: bool = False,
    image_url: str,
    pdf_path: str,
    detections: Dict[str, Any],
    risk: Dict[str, Any],
    deficiencies: List[str],
) -> Dict[str, Any]:
    """Create a JSON-serializable analysis history entry."""

    return {
        "id": entry_id,
        "timestamp": _utc_now_iso(),
        "campus_name": campus_name,
        "building_name": building_name,
        "title": title or building_name,
        "category": category,
        "notes": notes or "",
        "created_by": (created_by or "").strip(),
        "sensitive": bool(sensitive),
        "risk_score": int(risk.get("risk_score", 0)),
        "compliance_percentage": int(risk.get("compliance_percentage", 0)),
        "risk_level": str(risk.get("risk_level", "")),
        "image_url": image_url,
        "pdf_path": pdf_path,
        "detections": detections,
        "risk": risk,
        "deficiencies": deficiencies,
    }
