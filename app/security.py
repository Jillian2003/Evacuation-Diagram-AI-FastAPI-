from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set, Tuple

from passlib.context import CryptContext
from dotenv import load_dotenv  # type: ignore


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


CSRF_SESSION_KEY = "csrf_token"
USER_SESSION_KEY = "user"
ROLES_SESSION_KEY = "roles"


ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_VIEWER = "viewer"


class AuthConfigError(RuntimeError):
    pass


def _env(name: str, default: str = "") -> str:
    # Dev convenience: reload .env so credential changes take effect without relying on file watcher.
    # In production, set real environment variables and set ALLOW_DOTENV=0.
    if (os.getenv("ALLOW_DOTENV", "1") or "").strip() in ("1", "true", "True"):
        base_dir = Path(__file__).resolve().parent.parent
        load_dotenv(dotenv_path=base_dir / ".env", override=True, interpolate=False)
    return str(os.getenv(name, default) or "").strip()


def get_session_secret_key() -> str:
    key = _env("SESSION_SECRET_KEY")
    if key:
        return key

    # Dev-friendly fallback: sessions will reset each restart.
    # In production, set SESSION_SECRET_KEY.
    return secrets.token_urlsafe(48)


def is_authenticated(session: dict) -> bool:
    return bool(session.get(USER_SESSION_KEY))


def get_current_user(session: dict) -> Optional[str]:
    u = session.get(USER_SESSION_KEY)
    return str(u) if u else None


def get_current_roles(session: dict) -> Set[str]:
    raw = session.get(ROLES_SESSION_KEY, [])
    if isinstance(raw, str):
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        return {p.lower() for p in parts}
    if isinstance(raw, list):
        out: Set[str] = set()
        for v in raw:
            if isinstance(v, str) and v.strip():
                out.add(v.strip().lower())
        return out
    return set()


def has_role(session: dict, role: str) -> bool:
    r = (role or "").strip().lower()
    if not r:
        return False
    return r in get_current_roles(session)


def login(session: dict, username: str, roles: Optional[Iterable[str]] = None) -> None:
    session[USER_SESSION_KEY] = username
    if roles is None:
        roles = _default_roles_for_legacy_user()
    session[ROLES_SESSION_KEY] = sorted({str(r).strip().lower() for r in (roles or []) if str(r).strip()})
    # Rotate CSRF token on login
    session[CSRF_SESSION_KEY] = secrets.token_urlsafe(32)


def logout(session: dict) -> None:
    session.pop(USER_SESSION_KEY, None)
    session.pop(ROLES_SESSION_KEY, None)
    session.pop(CSRF_SESSION_KEY, None)


def get_csrf_token(session: dict) -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return str(token)


def validate_csrf(session: dict, provided_token: str) -> bool:
    expected = str(session.get(CSRF_SESSION_KEY) or "")
    provided = str(provided_token or "")
    if not expected or not provided:
        return False
    return hmac.compare_digest(expected, provided)


def verify_credentials(username: str, password: str) -> bool:
    return authenticate_user(username, password) is not None


def _default_roles_for_legacy_user() -> Set[str]:
    # Default to admin so the app remains usable with the legacy single-user env vars.
    raw = _env("APP_USER_ROLES", ROLE_ADMIN)
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    return set(parts) if parts else {ROLE_ADMIN}


def _parse_users_json(raw: str) -> Dict[str, Dict[str, Any]]:
    """Parse APP_USERS_JSON.

    Supported shapes:
    - List of objects: [{"username": "alice", "password_hash": "...", "roles": ["admin"]}, ...]
    - Dict keyed by username: {"alice": {"password_hash": "...", "roles": ["admin"]}, ...}
    """

    data = json.loads(raw)
    out: Dict[str, Dict[str, Any]] = {}

    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            u = str(item.get("username") or "").strip()
            if not u:
                continue
            out[u] = dict(item)
        return out

    if isinstance(data, dict):
        for k, v in data.items():
            if not isinstance(v, dict):
                continue
            u = str(k or "").strip()
            if not u:
                continue
            merged = dict(v)
            merged.setdefault("username", u)
            out[u] = merged
        return out

    return {}


def authenticate_user(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Authenticate and return a minimal identity dict on success.

    Identity shape:
    {"username": str, "roles": set[str]}

    Backward compatible:
    - If APP_USERS_JSON is set, it becomes the source of truth.
    - Otherwise, falls back to APP_USERNAME + APP_PASSWORD_HASH/APP_PASSWORD.
    """

    u_in = (username or "").strip()
    p_in = str(password or "")
    if not u_in or not p_in:
        return None

    users_raw = _env("APP_USERS_JSON")
    if users_raw:
        try:
            users = _parse_users_json(users_raw)
        except Exception:
            return None
        record = users.get(u_in)
        if not record:
            return None

        pw_hash = str(record.get("password_hash") or "").strip()
        if not pw_hash:
            return None
        try:
            if not pwd_context.verify(p_in, pw_hash):
                return None
        except Exception:
            return None

        roles_raw = record.get("roles")
        roles: Set[str] = set()
        if isinstance(roles_raw, list):
            roles = {str(r).strip().lower() for r in roles_raw if str(r).strip()}
        elif isinstance(roles_raw, str):
            roles = {r.strip().lower() for r in roles_raw.split(",") if r.strip()}
        if not roles:
            roles = {ROLE_VIEWER}

        return {"username": u_in, "roles": roles}

    # --- Legacy single-user mode ---
    expected_user = _env("APP_USERNAME", "admin")
    if not hmac.compare_digest(u_in, expected_user):
        return None

    pw_hash = _env("APP_PASSWORD_HASH")
    if pw_hash:
        try:
            if not pwd_context.verify(p_in, pw_hash):
                return None
        except Exception:
            return None
        return {"username": u_in, "roles": _default_roles_for_legacy_user()}

    pw_plain = _env("APP_PASSWORD")
    if not pw_plain:
        return None

    if not hmac.compare_digest(p_in, pw_plain):
        return None
    return {"username": u_in, "roles": _default_roles_for_legacy_user()}


def credentials_configured() -> bool:
    return bool(_env("APP_USERS_JSON") or _env("APP_PASSWORD_HASH") or _env("APP_PASSWORD"))


def can_view_entry(*, username: str, roles: Set[str], entry: Dict[str, Any]) -> bool:
    # Sensitive entries: only admin or the owner.
    is_sensitive = bool(entry.get("sensitive") is True)
    owner = str(entry.get("created_by") or "").strip()

    if ROLE_ADMIN in roles:
        return True

    if is_sensitive:
        return bool(owner and username and hmac.compare_digest(owner, username))

    # Non-sensitive: any authenticated user can view.
    return True


def can_reanalyze_entry(*, username: str, roles: Set[str], entry: Dict[str, Any]) -> bool:
    if ROLE_ADMIN in roles:
        return True
    if ROLE_ANALYST not in roles:
        return False
    owner = str(entry.get("created_by") or "").strip()
    return bool(owner and username and hmac.compare_digest(owner, username))


def can_delete_entry(*, username: str, roles: Set[str], entry: Dict[str, Any]) -> bool:
    if ROLE_ADMIN in roles:
        return True
    if ROLE_ANALYST not in roles:
        return False
    owner = str(entry.get("created_by") or "").strip()
    return bool(owner and username and hmac.compare_digest(owner, username))


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after_seconds: int


class SlidingWindowRateLimiter:
    """Simple in-memory sliding window limiter.

    Notes:
    - Resets on server restart.
    - Good enough for a single-process demo; for multi-worker, use Redis.
    """

    def __init__(self, max_requests: int, window_seconds: int):
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}

    def check(self, key: str) -> RateLimitResult:
        now = time.time()
        cutoff = now - self.window_seconds

        with self._lock:
            hits = self._hits.get(key, [])
            hits = [t for t in hits if t >= cutoff]

            if len(hits) >= self.max_requests:
                oldest = min(hits) if hits else now
                retry_after = int(max(1.0, (oldest + self.window_seconds) - now))
                self._hits[key] = hits
                return RateLimitResult(allowed=False, remaining=0, retry_after_seconds=retry_after)

            hits.append(now)
            self._hits[key] = hits
            remaining = max(0, self.max_requests - len(hits))
            return RateLimitResult(allowed=True, remaining=remaining, retry_after_seconds=0)


# --- Upload validation helpers ---


def sniff_file_kind(header: bytes) -> Optional[str]:
    h = header or b""

    if h.startswith(b"%PDF-"):
        return "pdf"

    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"

    if len(h) >= 3 and h[0:3] == b"\xff\xd8\xff":
        return "jpeg"

    if h.startswith(b"GIF87a") or h.startswith(b"GIF89a"):
        return "gif"

    # WEBP is a RIFF container: 'RIFF'....'WEBP'
    if len(h) >= 12 and h[0:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "webp"

    return None


def kind_to_extension(kind: str) -> str:
    k = (kind or "").lower().strip()
    if k == "pdf":
        return ".pdf"
    if k == "png":
        return ".png"
    if k == "jpeg":
        return ".jpg"
    if k == "gif":
        return ".gif"
    if k == "webp":
        return ".webp"
    return ""


def safe_filename(name: str) -> str:
    # Prevent path traversal and strip weird separators.
    n = (name or "").replace("\\", "_").replace("/", "_")
    return Path(n).name


def resolve_under(base_dir: Path, untrusted_name: str) -> Path:
    base = base_dir.resolve()
    name = Path(str(untrusted_name or "")).name
    candidate = (base / name).resolve()
    if candidate == base or base not in candidate.parents:
        raise ValueError("Invalid path")
    return candidate


def enforce_pdf_page_limit(pdf_path: Path, max_pages: int) -> None:
    max_pages = max(1, int(max_pages))
    try:
        import fitz  # type: ignore
    except Exception as exc:
        raise RuntimeError("PDF checks require PyMuPDF (fitz)") from exc

    doc = fitz.open(str(pdf_path))
    try:
        pages = int(getattr(doc, "page_count", 0) or 0)
        if pages < 1:
            raise ValueError("PDF has no pages")
        if pages > max_pages:
            raise ValueError(f"PDF has {pages} pages (max allowed is {max_pages})")
    finally:
        doc.close()


def save_upload_streaming(
    *,
    src_file,  # UploadFile.file (file-like)
    dest_path: Path,
    max_bytes: int,
) -> Tuple[str, int]:
    """Stream an uploaded file to disk with a hard byte limit.

    Returns (kind, bytes_written).
    """

    max_bytes = max(1, int(max_bytes))
    dest_path.parent.mkdir(parents=True, exist_ok=True)

    total = 0
    first = src_file.read(8192)
    if not first:
        raise ValueError("Empty upload")

    kind = sniff_file_kind(first)
    if not kind:
        raise ValueError("Unsupported or unknown file type")

    with dest_path.open("wb") as out:
        out.write(first)
        total += len(first)
        if total > max_bytes:
            raise ValueError("Upload exceeds maximum allowed size")

        while True:
            chunk = src_file.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Upload exceeds maximum allowed size")

    return kind, total
