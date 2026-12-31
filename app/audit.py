from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi.requests import Request  # type: ignore


_AUDIT_LOGGER_NAME = "evacuation_ai.audit"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _env_str(name: str, default: str = "") -> str:
    return str(os.getenv(name, default) or "").strip()


def get_audit_logger(base_dir: Path) -> logging.Logger:
    """Get a configured audit logger.

    Writes JSON lines to AUDIT_LOG_PATH (default: <project>/audit.log) with rotation.
    """

    logger = logging.getLogger(_AUDIT_LOGGER_NAME)
    if getattr(logger, "_audit_configured", False):  # type: ignore[attr-defined]
        return logger

    logger.setLevel(logging.INFO)
    logger.propagate = False

    log_path = _env_str("AUDIT_LOG_PATH", str(base_dir / "audit.log"))
    max_bytes = int(_env_str("AUDIT_LOG_MAX_BYTES", "1048576") or "1048576")  # 1MB
    backup_count = int(_env_str("AUDIT_LOG_BACKUP_COUNT", "3") or "3")

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    handler = RotatingFileHandler(
        filename=str(path),
        maxBytes=max(64 * 1024, max_bytes),
        backupCount=max(1, backup_count),
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

    setattr(logger, "_audit_configured", True)  # type: ignore[attr-defined]
    return logger


@dataclass(frozen=True)
class AuditContext:
    user: str
    ip: str
    path: str
    method: str


def audit_context(request: Request, user: Optional[str]) -> AuditContext:
    ip = (getattr(getattr(request, "client", None), "host", "") or "unknown").strip()
    return AuditContext(
        user=(user or "anonymous"),
        ip=ip,
        path=str(getattr(getattr(request, "url", None), "path", "") or ""),
        method=str(getattr(request, "method", "") or ""),
    )


def audit_event(
    *,
    logger: logging.Logger,
    request: Request,
    user: Optional[str],
    action: str,
    outcome: str,
    target: Optional[Dict[str, Any]] = None,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Write a single audit event as a JSON line.

    Notes:
    - Do NOT log secrets (passwords, API keys, raw file contents).
    - Keep details small.
    """

    ctx = audit_context(request, user)
    payload: Dict[str, Any] = {
        "ts": _utc_now_iso(),
        "action": str(action or ""),
        "outcome": str(outcome or ""),
        "user": ctx.user,
        "ip": ctx.ip,
        "path": ctx.path,
        "method": ctx.method,
    }

    if target:
        payload["target"] = target
    if details:
        payload["details"] = details

    try:
        logger.info(json.dumps(payload, ensure_ascii=False))
    except Exception:
        # Audit logging should never take down the app.
        return
