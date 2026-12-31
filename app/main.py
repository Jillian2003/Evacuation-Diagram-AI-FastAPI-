from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from uuid import uuid4

from urllib.parse import quote

import os

from dotenv import load_dotenv  # type: ignore

from fastapi import FastAPI, UploadFile, File, Form # type: ignore
from fastapi import HTTPException  # type: ignore
from fastapi.requests import Request # type: ignore
from fastapi.responses import FileResponse, HTMLResponse # type: ignore
from fastapi.templating import Jinja2Templates # type: ignore
from fastapi.responses import RedirectResponse # type: ignore

from fastapi.middleware.cors import CORSMiddleware  # type: ignore

from starlette.middleware.trustedhost import TrustedHostMiddleware  # type: ignore
from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware  # type: ignore
from starlette.middleware.base import BaseHTTPMiddleware  # type: ignore
from starlette.middleware.sessions import SessionMiddleware  # type: ignore

from .vision import OpenAIAuthError, analyze_image
from .compliance_engine import evaluate_compliance
from .risk_engine import calculate_risk
from .pdf_generator import generate_pdf
from .history_store import add_entry, delete_entry, get_entry, load_history, make_entry
from .pdf_to_image import render_pdf_first_page_to_png

from .malware_scanner import MalwareScanError, scan_file
from .audit import audit_event, get_audit_logger
from .security import (
    SlidingWindowRateLimiter,
    authenticate_user,
    can_delete_entry,
    can_reanalyze_entry,
    can_view_entry,
    credentials_configured,
    enforce_pdf_page_limit,
    get_csrf_token,
    get_current_user,
    get_current_roles,
    get_session_secret_key,
    is_authenticated,
    kind_to_extension,
    login,
    logout,
    resolve_under,
    safe_filename,
    save_upload_streaming,
    validate_csrf,
)

BASE_DIR = Path(__file__).resolve().parent.parent

# Treat .env as development-only by default. In production, prefer real environment variables.
if (os.getenv("ALLOW_DOTENV", "1") or "").strip() in ("1", "true", "True"):
    load_dotenv(dotenv_path=BASE_DIR / ".env", override=True, interpolate=False)

UPLOAD_DIR = BASE_DIR / "uploads"
REPORTS_DIR = BASE_DIR / "reports"
HISTORY_PATH = BASE_DIR / "analysis_history.json"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Evacuation Diagram AI Analysis")

logger = logging.getLogger("evacuation_ai")
audit_logger = get_audit_logger(BASE_DIR)


def _env_int(name: str, default: int) -> int:
    try:
        return int((__import__("os").getenv(name) or str(default)).strip())
    except Exception:
        return int(default)


def _env_str(name: str, default: str = "") -> str:
    try:
        return str((__import__("os").getenv(name) or default)).strip()
    except Exception:
        return default


MAX_UPLOAD_BYTES = _env_int("MAX_UPLOAD_BYTES", 8 * 1024 * 1024)  # 8 MB
MAX_PDF_PAGES = _env_int("MAX_PDF_PAGES", 2)

ANALYZE_LIMIT = _env_int("ANALYZE_RATE_LIMIT", 10)
ANALYZE_WINDOW_SECONDS = _env_int("ANALYZE_RATE_WINDOW_SECONDS", 10 * 60)
_analyze_limiter = SlidingWindowRateLimiter(max_requests=ANALYZE_LIMIT, window_seconds=ANALYZE_WINDOW_SECONDS)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        response = await call_next(request)

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")

        # Minimal CSP that supports Tailwind CDN + inline scripts used by templates.
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "object-src 'none'; "
            "img-src 'self' data:; "
            "style-src 'self' https://cdn.tailwindcss.com 'unsafe-inline'; "
            "script-src 'self' https://cdn.tailwindcss.com 'unsafe-inline'",
        )

        return response


class AuthRequiredMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        # Allow login endpoints without an existing session.
        if request.url.path in ("/login",):
            return await call_next(request)

        # Allow favicon to 404 without redirect loops.
        if request.url.path == "/favicon.ico":
            return await call_next(request)

        session = request.scope.get("session", {})
        if not is_authenticated(session):
            return _redirect_to_login(request)

        return await call_next(request)


_force_https = _env_str("FORCE_HTTPS", "0") in ("1", "true", "True")
app.add_middleware(SecurityHeadersMiddleware)


allowed_hosts_raw = _env_str("ALLOWED_HOSTS", "localhost,127.0.0.1")
allowed_hosts = [h.strip() for h in allowed_hosts_raw.split(",") if h.strip()]
if allowed_hosts:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

if _force_https:
    app.add_middleware(HTTPSRedirectMiddleware)

# Default: no cross-origin access. If you need an API client, set CORS_ALLOW_ORIGINS.
cors_raw = _env_str("CORS_ALLOW_ORIGINS", "")
cors_origins = [o.strip() for o in cors_raw.split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"] if cors_origins else [],
)

# Require auth for UI + endpoints.
app.add_middleware(AuthRequiredMiddleware)

# Sessions must run before any middleware/routes that access request.session.
# Starlette applies middleware in reverse order, so SessionMiddleware needs to be added last.
app.add_middleware(SessionMiddleware, secret_key=get_session_secret_key(), https_only=_force_https, same_site="lax")

templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def _base_context(request: Request) -> Dict[str, Any]:
    session = request.scope.get("session", {})
    roles = sorted(get_current_roles(session))
    return {
        "csrf_token": get_csrf_token(session),
        "current_user": get_current_user(session),
        "current_roles": roles,
    }


def _redirect_to_login(request: Request) -> RedirectResponse:
    next_url = request.url.path
    if request.url.query:
        next_url = f"{next_url}?{request.url.query}"
    return RedirectResponse(url=f"/login?next={quote(next_url)}", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: Optional[str] = None):
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "title": "Sign in",
            "next_url": next or "",
            **_base_context(request),
        },
    )


@app.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    csrf_token: str = Form(""),
    next: str = Form(""),
):
    session = request.scope.get("session", {})
    if not validate_csrf(session, csrf_token):
        audit_event(
            logger=audit_logger,
            request=request,
            user=get_current_user(session),
            action="login",
            outcome="denied_csrf",
        )
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "title": "Sign in",
                "next_url": next or "",
                "error": "Security check failed (CSRF). Please try again.",
                **_base_context(request),
            },
            status_code=403,
        )

    if not credentials_configured():
        audit_event(
            logger=audit_logger,
            request=request,
            user=username.strip() or None,
            action="login",
            outcome="server_not_configured",
        )
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "title": "Sign in",
                "next_url": next or "",
                "error": "Login is not configured on the server. Set APP_PASSWORD (dev) or APP_PASSWORD_HASH (recommended) in .env and restart.",
                **_base_context(request),
            },
            status_code=503,
        )

    ident = authenticate_user(username.strip(), password)
    if not ident:
        audit_event(
            logger=audit_logger,
            request=request,
            user=username.strip() or None,
            action="login",
            outcome="failed",
        )
        return templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "title": "Sign in",
                "next_url": next or "",
                "error": "Invalid username or password.",
                **_base_context(request),
            },
            status_code=401,
        )

    login(session, str(ident.get("username") or username.strip()), roles=ident.get("roles"))
    audit_event(
        logger=audit_logger,
        request=request,
        user=str(ident.get("username") or username.strip()),
        action="login",
        outcome="success",
        details={"roles": sorted(list(ident.get("roles") or []))},
    )
    dest = (next or "").strip() or "/"
    if not dest.startswith("/"):
        dest = "/"
    return RedirectResponse(url=dest, status_code=303)


@app.post("/logout")
async def logout_submit(request: Request, csrf_token: str = Form("")) -> RedirectResponse:
    session = request.scope.get("session", {})
    if not validate_csrf(session, csrf_token):
        audit_event(
            logger=audit_logger,
            request=request,
            user=get_current_user(session),
            action="logout",
            outcome="denied_csrf",
        )
        return RedirectResponse(url="/", status_code=303)
    audit_event(
        logger=audit_logger,
        request=request,
        user=get_current_user(session),
        action="logout",
        outcome="success",
    )
    logout(session)
    return RedirectResponse(url="/login", status_code=303)


def _find_entry_for_upload(filename: str) -> Optional[Dict[str, Any]]:
    name = safe_filename(filename)
    for e in load_history(HISTORY_PATH):
        url = str(e.get("image_url") or "")
        if url == f"/uploads/{name}":
            return e
    return None


def _find_entry_for_report(filename: str) -> Optional[Dict[str, Any]]:
    name = safe_filename(filename)
    for e in load_history(HISTORY_PATH):
        url = str(e.get("pdf_path") or "")
        if url == f"/reports/{name}":
            return e
    return None


@app.get("/uploads/{filename}")
async def protected_upload(request: Request, filename: str) -> FileResponse:
    entry = _find_entry_for_upload(filename)
    if not entry:
        raise HTTPException(status_code=404, detail="Not found")

    session = request.scope.get("session", {})
    user = get_current_user(session) or ""
    roles = get_current_roles(session)
    if not can_view_entry(username=user, roles=roles, entry=entry):
        audit_event(
            logger=audit_logger,
            request=request,
            user=user or None,
            action="download_upload",
            outcome="denied",
            target={"entry_id": str(entry.get("id") or ""), "filename": safe_filename(filename)},
        )
        raise HTTPException(status_code=403, detail="Forbidden")

    path = resolve_under(UPLOAD_DIR, safe_filename(filename))
    if not path.exists():
        raise HTTPException(status_code=404, detail="Not found")

    audit_event(
        logger=audit_logger,
        request=request,
        user=user or None,
        action="download_upload",
        outcome="success",
        target={"entry_id": str(entry.get("id") or ""), "filename": path.name},
    )
    return FileResponse(path, headers={"Cache-Control": "private, no-store"})


@app.get("/reports/{filename}")
async def protected_report(request: Request, filename: str) -> FileResponse:
    entry = _find_entry_for_report(filename)
    if not entry:
        raise HTTPException(status_code=404, detail="Not found")

    session = request.scope.get("session", {})
    user = get_current_user(session) or ""
    roles = get_current_roles(session)
    if not can_view_entry(username=user, roles=roles, entry=entry):
        audit_event(
            logger=audit_logger,
            request=request,
            user=user or None,
            action="download_report",
            outcome="denied",
            target={"entry_id": str(entry.get("id") or ""), "filename": safe_filename(filename)},
        )
        raise HTTPException(status_code=403, detail="Forbidden")

    path = resolve_under(REPORTS_DIR, safe_filename(filename))
    if not path.exists():
        raise HTTPException(status_code=404, detail="Not found")

    audit_event(
        logger=audit_logger,
        request=request,
        user=user or None,
        action="download_report",
        outcome="success",
        target={"entry_id": str(entry.get("id") or ""), "filename": path.name},
    )
    return FileResponse(
        path,
        media_type="application/pdf",
        filename=Path(path).name,
        headers={"Cache-Control": "private, no-store"},
    )


CATEGORIES = [
    {"value": "academic", "label": "Academic"},
    {"value": "residential", "label": "Residential"},
    {"value": "other", "label": "Other"},
]


BUILDINGS = [
    {"name": "Academic Building A", "category": "academic"},
    {"name": "Academic Building B", "category": "academic"},
    {"name": "Residential Building A", "category": "residential"},
]


_CATEGORY_LABEL = {c["value"]: c["label"] for c in CATEGORIES}


def _buildings_with_labels():
    return [
        {
            **b,
            "category_label": _CATEGORY_LABEL.get(b["category"], b["category"]),
        }
        for b in BUILDINGS
    ]


def _parse_ts(ts: str) -> Optional[datetime]:
    try:
        raw = (ts or "").strip()
        if raw.endswith("Z"):
            raw = raw[:-1]
        return datetime.fromisoformat(raw)
    except Exception:
        return None


def _risk_group(risk_level: str) -> str:
    rl = (risk_level or "").strip().upper()
    if rl == "LOW":
        return "Low"
    if rl == "MODERATE":
        return "Moderate"
    return "High"


def _risk_badge_class(risk_level: str) -> str:
    group = _risk_group(risk_level)
    if group == "Low":
        return "badge-good"
    if group == "Moderate":
        return "badge-warn"
    return "badge-bad"


def _compliance_badge_class(compliance_percentage: int) -> str:
    cp = int(compliance_percentage or 0)
    if cp >= 80:
        return "badge-good"
    if cp >= 60:
        return "badge-warn"
    return "badge-bad"


def _building_type(category: str) -> str:
    c = (category or "").strip().lower()
    if c == "academic":
        return "Academic"
    if c == "residential":
        return "Residential"
    return "Other"


def _analysis_view(entry: Dict[str, Any]) -> Dict[str, Any]:
    risk_score = int(entry.get("risk_score", 0) or 0)
    compliance_percentage = int(entry.get("compliance_percentage", 0) or 0)
    risk_level = str(entry.get("risk_level", "") or "")

    ts = _parse_ts(str(entry.get("timestamp", "") or ""))
    date_display = ts.strftime("%b %d, %Y %H:%M") if ts else ""
    date_ymd = ts.strftime("%Y-%m-%d") if ts else ""

    title = str(entry.get("title") or entry.get("building_name") or "Untitled")
    notes = str(entry.get("notes") or "").strip()

    view = {
        "id": str(entry.get("id") or ""),
        "title": title,
        "notes": notes,
        "category": str(entry.get("category") or ""),
        "building_type": _building_type(str(entry.get("category") or "")),
        "risk_score": risk_score,
        "risk_label": risk_level.title() if risk_level else "Unknown",
        "risk_group": _risk_group(risk_level),
        "risk_badge_class": _risk_badge_class(risk_level),
        "compliance_percentage": compliance_percentage,
        "compliance_badge_class": _compliance_badge_class(compliance_percentage),
        "date_display": date_display,
        "date_ymd": date_ymd,
        "image_url": entry.get("image_url"),
        "pdf_path": entry.get("pdf_path"),
        "created_by": str(entry.get("created_by") or ""),
        "sensitive": bool(entry.get("sensitive") is True),
    }
    return view


def _decorate_permissions(view: Dict[str, Any], entry: Dict[str, Any], username: str, roles: set[str]) -> Dict[str, Any]:
    v = dict(view)
    v["can_delete"] = can_delete_entry(username=username, roles=roles, entry=entry)
    v["can_reanalyze"] = can_reanalyze_entry(username=username, roles=roles, entry=entry)
    v["can_view"] = can_view_entry(username=username, roles=roles, entry=entry)
    return v


_CHECKLIST_META: Dict[str, Dict[str, str]] = {
    "primary_routes": {"item": "Primary routes", "category": "Routes", "hint": "Show primary evacuation routes clearly."},
    "assembly_point": {"item": "Assembly point", "category": "Routes", "hint": "Include a designated assembly point or area."},
    "ada_routes": {"item": "ADA routes", "category": "Accessibility", "hint": "Mark accessible routes/egress paths."},
    "fire_extinguishers": {"item": "Fire extinguishers", "category": "Fire safety", "hint": "Mark extinguisher locations."},
    "fire_alarms": {"item": "Fire alarms", "category": "Fire safety", "hint": "Mark alarm pull stations or alarm equipment."},
    "first_aid": {"item": "First aid", "category": "Medical", "hint": "Mark first aid kit locations."},
    "aed": {"item": "AED", "category": "Medical", "hint": "Mark AED locations."},
    "hazmat_areas": {"item": "Hazardous areas", "category": "Hazards", "hint": "Mark hazardous material or restricted areas."},
    "legend": {"item": "Legend", "category": "Map clarity", "hint": "Include a legend/key for symbols."},
    "minor_labeling": {"item": "Minor labeling", "category": "Map clarity", "hint": "Include labeling for rooms, exits, and key areas."},
}


def _checklist_rows(detections: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    det = detections or {}

    for key, meta in _CHECKLIST_META.items():
        status = str(det.get(key, "uncertain") or "uncertain").lower()
        if status == "present":
            status_label = "Pass"
            status_badge_class = "badge-good"
            notes = "Detected on the diagram."
        elif status == "missing":
            status_label = "Fail"
            status_badge_class = "badge-bad"
            notes = meta.get("hint", "Not shown on the diagram.")
        else:
            status_label = "Partial"
            status_badge_class = "badge-warn"
            notes = "Possibly present, but not clear."  # keep simple + friendly

        rows.append(
            {
                "item": meta.get("item", key),
                "category": meta.get("category", ""),
                "status": status,
                "status_label": status_label,
                "status_badge_class": status_badge_class,
                "notes": notes,
            }
        )

    return rows


def _top_issues(risk: Dict[str, Any], detections: Dict[str, Any], limit: int = 6) -> List[Dict[str, Any]]:
    priority = (risk or {}).get("priority_ranking") or []
    penalty = (risk or {}).get("penalty_breakdown") or {}
    det = detections or {}

    issues: List[Dict[str, Any]] = []
    for item in priority:
        element = str((item or {}).get("element") or "")
        if not element:
            continue

        weight = int((item or {}).get("weight") or 0)
        status = str(det.get(element, "uncertain") or "uncertain").lower()

        if weight >= 5:
            severity = "High"
            severity_badge_class = "badge-bad"
        elif weight >= 4:
            severity = "Medium"
            severity_badge_class = "badge-warn"
        else:
            severity = "Low"
            severity_badge_class = "badge-neutral"

        meta = _CHECKLIST_META.get(element, {})
        label = meta.get("item", element.replace("_", " ").title())
        cat = meta.get("category", "")

        if status == "missing":
            explanation = f"{label} is not shown on the diagram."
        else:
            explanation = f"{label} is unclear or only partially shown."

        impact_points = penalty.get(element)
        try:
            impact_points = int(round(float(impact_points))) if impact_points is not None else None
        except Exception:
            impact_points = None

        issues.append(
            {
                "category": cat or label,
                "severity": severity,
                "severity_badge_class": severity_badge_class,
                "explanation": explanation,
                "impact_points": impact_points,
            }
        )

    return issues[: max(0, int(limit))]


def _critical_issues_count(detections: Dict[str, Any]) -> int:
    det = detections or {}
    count = 0
    for key in ("primary_routes", "assembly_point", "ada_routes", "fire_extinguishers", "fire_alarms"):
        if str(det.get(key, "uncertain") or "uncertain").lower() != "present":
            count += 1
    return count


def _history_summary(entries: List[Dict[str, Any]]) -> str:
    total = len(entries)
    if total == 0:
        return "0 analyses total"

    lows = 0
    moderates = 0
    highs = 0
    for e in entries:
        g = _risk_group(str(e.get("risk_level", "") or ""))
        if g == "Low":
            lows += 1
        elif g == "Moderate":
            moderates += 1
        else:
            highs += 1
    return f"{total} analyses total – {highs} High risk – {moderates} Moderate – {lows} Low"


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    session = request.scope.get("session", {})
    username = get_current_user(session) or ""
    roles = get_current_roles(session)

    history = load_history(HISTORY_PATH)
    visible_entries = [e for e in history if can_view_entry(username=username, roles=roles, entry=e)]
    analyses = [_decorate_permissions(_analysis_view(e), e, username, roles) for e in visible_entries]
    return templates.TemplateResponse(
        "analyses.html",
        {
            "request": request,
            "title": "Analyses",
            "analyses": analyses,
            "summary": _history_summary(visible_entries),
            **_base_context(request),
        },
    )


@app.get("/analyses", response_class=HTMLResponse)
async def analyses_page(request: Request):
    return await home(request)


@app.get("/new", response_class=HTMLResponse)
async def new_analysis(request: Request):
    return templates.TemplateResponse(
        "new_analysis.html",
        {
            "request": request,
            "title": "New Analysis",
            "categories": CATEGORIES,
            "place_name_default": "Sample Campus Dataset",
            "form": {"title": "", "category": "academic", "notes": ""},
            **_base_context(request),
        },
    )


@app.get("/classic", response_class=HTMLResponse)
async def classic_home(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "categories": CATEGORIES,
            "place_name_default": "Sample Campus Dataset",
            **_base_context(request),
        },
    )


@app.get("/reset")
async def reset() -> RedirectResponse:
    return RedirectResponse(url="/", status_code=303)


@app.get("/history/{entry_id}", response_class=HTMLResponse)
async def load_history_entry(request: Request, entry_id: str):
    entry = get_entry(HISTORY_PATH, entry_id)

    if not entry:
        return templates.TemplateResponse(
            "analysis_detail.html",
            {
                "request": request,
                "title": "Analysis not found",
                "breadcrumb": [{"label": "Analyses", "href": "/"}, {"label": "Not found", "href": None}],
                "analysis": {
                    "id": entry_id,
                    "title": "Analysis not found",
                    "notes": "",
                    "risk_score": 0,
                    "risk_label": "Unknown",
                    "risk_badge_class": "badge-neutral",
                    "compliance_percentage": 0,
                    "compliance_badge_class": "badge-neutral",
                    "building_type": "Other",
                    "date_display": "",
                    "image_url": None,
                    "pdf_path": None,
                },
                "overview": {"critical_issues_count": 0},
                "deficiencies": [],
                "top_issues": [],
                "checklist_rows": [],
                "error": "History entry not found.",
                **_base_context(request),
            },
        )

    detections = entry.get("detections") or {}
    risk = entry.get("risk") or {}

    session = request.scope.get("session", {})
    username = get_current_user(session) or ""
    roles = get_current_roles(session)
    if not can_view_entry(username=username, roles=roles, entry=entry):
        audit_event(
            logger=audit_logger,
            request=request,
            user=username or None,
            action="view_history",
            outcome="denied",
            target={"entry_id": str(entry_id)},
        )
        return templates.TemplateResponse(
            "analysis_detail.html",
            {
                "request": request,
                "title": "Access denied",
                "breadcrumb": [{"label": "Analyses", "href": "/"}, {"label": "Denied", "href": None}],
                "analysis": {
                    "id": entry_id,
                    "title": "Access denied",
                    "notes": "",
                    "risk_score": 0,
                    "risk_label": "Unknown",
                    "risk_badge_class": "badge-neutral",
                    "compliance_percentage": 0,
                    "compliance_badge_class": "badge-neutral",
                    "building_type": "Other",
                    "date_display": "",
                    "image_url": None,
                    "pdf_path": None,
                    "can_delete": False,
                    "can_reanalyze": False,
                    "sensitive": False,
                },
                "overview": {"critical_issues_count": 0},
                "deficiencies": [],
                "top_issues": [],
                "checklist_rows": [],
                "error": "You do not have permission to view this analysis.",
                **_base_context(request),
            },
            status_code=403,
        )

    audit_event(
        logger=audit_logger,
        request=request,
        user=username or None,
        action="view_history",
        outcome="success",
        target={"entry_id": str(entry_id)},
    )

    analysis = _decorate_permissions(_analysis_view(entry), entry, username, roles)
    analysis["building_type"] = _building_type(str(entry.get("category") or ""))

    return templates.TemplateResponse(
        "analysis_detail.html",
        {
            "request": request,
            "title": analysis.get("title"),
            "breadcrumb": [{"label": "Analyses", "href": "/"}, {"label": analysis.get("title"), "href": None}],
            "analysis": analysis,
            "overview": {"critical_issues_count": _critical_issues_count(detections)},
            "deficiencies": entry.get("deficiencies") or [],
            "top_issues": _top_issues(risk, detections, limit=6),
            "checklist_rows": _checklist_rows(detections),
            **_base_context(request),
        },
    )


@app.post("/history/{entry_id}/delete")
async def delete_history_entry(request: Request, entry_id: str, csrf_token: str = Form("")) -> RedirectResponse:
    session = request.scope.get("session", {})
    if not validate_csrf(session, csrf_token):
        audit_event(
            logger=audit_logger,
            request=request,
            user=get_current_user(session),
            action="delete_history",
            outcome="denied_csrf",
            target={"entry_id": str(entry_id)},
        )
        return RedirectResponse(url=f"/history/{entry_id}", status_code=303)

    entry = get_entry(HISTORY_PATH, entry_id)
    if not entry:
        return RedirectResponse(url="/", status_code=303)

    username = get_current_user(session) or ""
    roles = get_current_roles(session)
    if not can_delete_entry(username=username, roles=roles, entry=entry):
        audit_event(
            logger=audit_logger,
            request=request,
            user=username or None,
            action="delete_history",
            outcome="denied",
            target={"entry_id": str(entry_id)},
        )
        history = load_history(HISTORY_PATH)
        visible_entries = [e for e in history if can_view_entry(username=username, roles=roles, entry=e)]
        analyses = [_decorate_permissions(_analysis_view(e), e, username, roles) for e in visible_entries]
        return templates.TemplateResponse(
            "analyses.html",
            {
                "request": request,
                "title": "Analyses",
                "analyses": analyses,
                "summary": _history_summary(visible_entries),
                "error": "You do not have permission to delete that analysis.",
                **_base_context(request),
            },
            status_code=403,
        )

    # Collect candidate artifacts for cleanup.
    img_url = str(entry.get("image_url") or "")
    pdf_url = str(entry.get("pdf_path") or "")
    img_name = img_url.split("/uploads/", 1)[1] if img_url.startswith("/uploads/") else ""
    pdf_name = pdf_url.split("/reports/", 1)[1] if pdf_url.startswith("/reports/") else ""
    img_name = safe_filename(img_name)
    pdf_name = safe_filename(pdf_name)

    delete_entry(HISTORY_PATH, entry_id)
    audit_event(
        logger=audit_logger,
        request=request,
        user=username or None,
        action="delete_history",
        outcome="success",
        target={"entry_id": str(entry_id)},
    )

    # Best-effort artifact cleanup if no other entry references them.
    remaining = load_history(HISTORY_PATH)
    if img_name and not any(str(e.get("image_url") or "") == f"/uploads/{img_name}" for e in remaining):
        try:
            resolve_under(UPLOAD_DIR, img_name).unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
    if pdf_name and not any(str(e.get("pdf_path") or "") == f"/reports/{pdf_name}" for e in remaining):
        try:
            resolve_under(REPORTS_DIR, pdf_name).unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass

    return RedirectResponse(url="/", status_code=303)


@app.post("/history/{entry_id}/reanalyze", response_class=HTMLResponse)
async def reanalyze_history_entry(request: Request, entry_id: str, csrf_token: str = Form("")):
    session = request.scope.get("session", {})
    if not validate_csrf(session, csrf_token):
        audit_event(
            logger=audit_logger,
            request=request,
            user=get_current_user(session),
            action="reanalyze_history",
            outcome="denied_csrf",
            target={"entry_id": str(entry_id)},
        )
        return RedirectResponse(url=f"/history/{entry_id}", status_code=303)

    entry = get_entry(HISTORY_PATH, entry_id)
    if not entry:
        return RedirectResponse(url="/", status_code=303)

    username = get_current_user(session) or ""
    roles = get_current_roles(session)
    if not can_reanalyze_entry(username=username, roles=roles, entry=entry):
        audit_event(
            logger=audit_logger,
            request=request,
            user=username or None,
            action="reanalyze_history",
            outcome="denied",
            target={"entry_id": str(entry_id)},
        )
        return RedirectResponse(url=f"/history/{entry_id}", status_code=303)

    client_ip = (getattr(getattr(request, "client", None), "host", "") or "unknown").strip()
    rl_key = f"reanalyze:{username}:{client_ip}"
    rl = _analyze_limiter.check(rl_key)
    if not rl.allowed:
        audit_event(
            logger=audit_logger,
            request=request,
            user=username or None,
            action="reanalyze_history",
            outcome="rate_limited",
            target={"entry_id": str(entry_id)},
            details={"retry_after_seconds": rl.retry_after_seconds},
        )
        return RedirectResponse(url=f"/history/{entry_id}", status_code=303)

    image_url = str(entry.get("image_url") or "")
    if not image_url.startswith("/uploads/"):
        return RedirectResponse(url=f"/history/{entry_id}", status_code=303)

    filename = image_url.split("/uploads/", 1)[1]
    file_path = resolve_under(UPLOAD_DIR, safe_filename(filename))
    if not file_path.exists():
        return RedirectResponse(url=f"/history/{entry_id}", status_code=303)

    category = str(entry.get("category") or "other")
    place_name = str(entry.get("campus_name") or "Sample Campus Dataset")
    title = str(entry.get("title") or entry.get("building_name") or "Untitled")
    notes = str(entry.get("notes") or "")
    sensitive = bool(entry.get("sensitive") is True)

    try:
        vision_results = analyze_image(str(file_path))
        deficiencies = evaluate_compliance(vision_results)
        risk_dict = calculate_risk(vision_results, category)
    except OpenAIAuthError as exc:
        audit_event(
            logger=audit_logger,
            request=request,
            user=username or None,
            action="reanalyze_history",
            outcome="failed_openai_auth",
            target={"entry_id": str(entry_id)},
        )
        detections = entry.get("detections") or {}
        risk = entry.get("risk") or {}
        analysis = _analysis_view(entry)
        analysis["building_type"] = _building_type(str(entry.get("category") or ""))
        return templates.TemplateResponse(
            "analysis_detail.html",
            {
                "request": request,
                "title": analysis.get("title"),
                "breadcrumb": [{"label": "Analyses", "href": "/"}, {"label": analysis.get("title"), "href": None}],
                "analysis": analysis,
                "overview": {"critical_issues_count": _critical_issues_count(detections)},
                "deficiencies": entry.get("deficiencies") or [],
                "top_issues": _top_issues(risk, detections, limit=6),
                "checklist_rows": _checklist_rows(detections),
                "error": str(exc),
                **_base_context(request),
            },
        )
    except Exception as exc:
        logger.exception("Re-analysis failed")
        audit_event(
            logger=audit_logger,
            request=request,
            user=username or None,
            action="reanalyze_history",
            outcome="failed",
            target={"entry_id": str(entry_id)},
        )
        detections = entry.get("detections") or {}
        risk = entry.get("risk") or {}
        analysis = _analysis_view(entry)
        analysis["building_type"] = _building_type(str(entry.get("category") or ""))
        return templates.TemplateResponse(
            "analysis_detail.html",
            {
                "request": request,
                "title": analysis.get("title"),
                "breadcrumb": [{"label": "Analyses", "href": "/"}, {"label": analysis.get("title"), "href": None}],
                "analysis": analysis,
                "overview": {"critical_issues_count": _critical_issues_count(detections)},
                "deficiencies": entry.get("deficiencies") or [],
                "top_issues": _top_issues(risk, detections, limit=6),
                "checklist_rows": _checklist_rows(detections),
                "error": "Re-analysis failed. Please check the server logs.",
                **_base_context(request),
            },
        )

    pdf_path = generate_pdf(
        place_name=place_name,
        building_name=title,
        floor="",
        category=category,
        vision_results=vision_results,
        deficiencies=deficiencies,
        risk=risk_dict,
    )

    history_entry_id = uuid4().hex
    add_entry(
        HISTORY_PATH,
        make_entry(
            entry_id=history_entry_id,
            campus_name=place_name,
            building_name=title,
            title=title,
            category=category,
            notes=notes,
            created_by=username,
            sensitive=sensitive,
            image_url=image_url,
            pdf_path=pdf_path,
            detections=vision_results,
            risk=risk_dict,
            deficiencies=deficiencies,
        ),
    )

    audit_event(
        logger=audit_logger,
        request=request,
        user=username or None,
        action="reanalyze_history",
        outcome="success",
        target={"source_entry_id": str(entry_id), "new_entry_id": str(history_entry_id)},
    )

    return RedirectResponse(url=f"/history/{history_entry_id}", status_code=303)


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(
    request: Request,
    place_name: str = Form("Sample Campus Dataset"),
    csrf_token: str = Form(""),
    title: Optional[str] = Form(None),
    building_name: Optional[str] = Form(None),
    floor: str = Form(""),
    category: Optional[str] = Form(None),
    notes: str = Form(""),
    sensitive: str = Form(""),
    file: Optional[UploadFile] = File(None),
):
    session = request.scope.get("session", {})
    if not validate_csrf(session, csrf_token):
        audit_event(
            logger=audit_logger,
            request=request,
            user=get_current_user(session),
            action="analyze",
            outcome="denied_csrf",
        )
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": title or "", "category": (category or "academic"), "notes": notes},
                "error": "Security check failed (CSRF). Please try again.",
                **_base_context(request),
            },
            status_code=403,
        )

    client_ip = (getattr(getattr(request, "client", None), "host", "") or "unknown").strip()
    user = get_current_user(session) or "unknown"
    rl_key = f"analyze:{user}:{client_ip}"
    rl = _analyze_limiter.check(rl_key)
    if not rl.allowed:
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="analyze",
            outcome="rate_limited",
            details={"retry_after_seconds": rl.retry_after_seconds},
        )
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": title or "", "category": (category or "academic"), "notes": notes},
                "error": f"Too many requests. Try again in ~{rl.retry_after_seconds}s.",
                **_base_context(request),
            },
            status_code=429,
        )

    effective_category = (category or "academic").strip().lower() or "academic"

    effective_title = (title or building_name or "").strip()
    if not effective_title:
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="analyze",
            outcome="rejected",
            details={"reason": "missing_title"},
        )
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": "", "category": effective_category, "notes": notes},
                "error": "Title is required.",
                **_base_context(request),
            },
        )

    if not file:
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="analyze",
            outcome="rejected",
            details={"reason": "missing_file"},
        )
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": effective_title, "category": effective_category, "notes": notes},
                "error": "Please choose a PDF or image file.",
                **_base_context(request),
            },
        )

    # Save uploaded file (streamed, size-limited, and type-validated by signature)
    upload_id = uuid4().hex
    tmp_path = UPLOAD_DIR / f"{upload_id}.tmp"
    final_path: Optional[Path] = None

    try:
        kind, _bytes_written = save_upload_streaming(src_file=file.file, dest_path=tmp_path, max_bytes=MAX_UPLOAD_BYTES)
        ext = kind_to_extension(kind)
        if not ext:
            raise ValueError("Unsupported file type")
        final_path = UPLOAD_DIR / f"{upload_id}{ext}"
        tmp_path.replace(final_path)

        # Optional malware scan (can be off/optional/required based on env)
        scan_file(final_path)

        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="upload",
            outcome="success",
            details={"kind": kind, "bytes": int(_bytes_written), "stored_as": final_path.name},
        )

    except MalwareScanError as exc:
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="upload",
            outcome="rejected_malware",
            details={"reason": str(exc)[:200]},
        )
        try:
            tmp_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
        try:
            if final_path:
                final_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": effective_title, "category": effective_category, "notes": notes},
                "error": str(exc),
                **_base_context(request),
            },
            status_code=400,
        )
    except Exception as exc:
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="upload",
            outcome="rejected",
            details={"reason": "invalid_type_or_size"},
        )
        try:
            tmp_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
        try:
            if final_path:
                final_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": effective_title, "category": effective_category, "notes": notes},
                "error": "Unsupported file type or file too large.",
                **_base_context(request),
            },
            status_code=400,
        )

    analysis_path = final_path
    image_url = f"/uploads/{final_path.name}"

    sensitive_flag = str(sensitive or "").strip().lower() in ("1", "true", "on", "yes")

    # If PDF, enforce page count and convert to PNG for the vision pipeline.
    if (analysis_path.suffix or "").lower() == ".pdf":
        try:
            enforce_pdf_page_limit(analysis_path, MAX_PDF_PAGES)
        except Exception as exc:
            audit_event(
                logger=audit_logger,
                request=request,
                user=user,
                action="upload",
                outcome="rejected_pdf",
                details={"reason": str(exc)[:200]},
            )
            try:
                analysis_path.unlink(missing_ok=True)  # type: ignore[arg-type]
            except Exception:
                pass
            return templates.TemplateResponse(
                "new_analysis.html",
                {
                    "request": request,
                    "title": "New Analysis",
                    "categories": CATEGORIES,
                    "place_name_default": place_name,
                    "form": {"title": effective_title, "category": effective_category, "notes": notes},
                    "error": f"That PDF is not allowed: {exc}",
                    **_base_context(request),
                },
                status_code=400,
            )

        png_name = f"{uuid4().hex}.png"
        png_path = UPLOAD_DIR / png_name
        try:
            render_pdf_first_page_to_png(analysis_path, png_path)
            scan_file(png_path)
        except MalwareScanError as exc:
            audit_event(
                logger=audit_logger,
                request=request,
                user=user,
                action="upload",
                outcome="rejected_malware",
                details={"reason": str(exc)[:200]},
            )
            try:
                analysis_path.unlink(missing_ok=True)  # type: ignore[arg-type]
            except Exception:
                pass
            try:
                png_path.unlink(missing_ok=True)  # type: ignore[arg-type]
            except Exception:
                pass
            return templates.TemplateResponse(
                "new_analysis.html",
                {
                    "request": request,
                    "title": "New Analysis",
                    "categories": CATEGORIES,
                    "place_name_default": place_name,
                    "form": {"title": effective_title, "category": effective_category, "notes": notes},
                    "error": str(exc),
                    **_base_context(request),
                },
                status_code=400,
            )
        except Exception as exc:
            audit_event(
                logger=audit_logger,
                request=request,
                user=user,
                action="upload",
                outcome="failed_pdf_render",
            )
            try:
                analysis_path.unlink(missing_ok=True)  # type: ignore[arg-type]
            except Exception:
                pass
            try:
                png_path.unlink(missing_ok=True)  # type: ignore[arg-type]
            except Exception:
                pass
            return templates.TemplateResponse(
                "new_analysis.html",
                {
                    "request": request,
                    "title": "New Analysis",
                    "categories": CATEGORIES,
                    "place_name_default": place_name,
                    "form": {"title": effective_title, "category": effective_category, "notes": notes},
                    "error": "Could not read that PDF.",
                    **_base_context(request),
                },
                status_code=400,
            )

        # Keep the rendered image as the analysis artifact; delete the PDF.
        try:
            analysis_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass

        analysis_path = png_path
        image_url = f"/uploads/{png_name}"

    # Vision analysis -> structured checklist
    try:
        vision_results = analyze_image(str(analysis_path))
    except OpenAIAuthError as exc:
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="analyze",
            outcome="failed_openai_auth",
        )
        # Clean up the uploaded file; analysis didn't succeed
        try:
            analysis_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": effective_title, "category": effective_category, "notes": notes},
                "error": str(exc),
                **_base_context(request),
            },
        )
    except Exception as exc:
        logger.exception("Analysis failed")
        audit_event(
            logger=audit_logger,
            request=request,
            user=user,
            action="analyze",
            outcome="failed",
        )
        try:
            analysis_path.unlink(missing_ok=True)  # type: ignore[arg-type]
        except Exception:
            pass
        return templates.TemplateResponse(
            "new_analysis.html",
            {
                "request": request,
                "title": "New Analysis",
                "categories": CATEGORIES,
                "place_name_default": place_name,
                "form": {"title": effective_title, "category": effective_category, "notes": notes},
                "error": "Analysis failed. Please check the server logs.",
                **_base_context(request),
            },
        )

    # Compliance + risk
    deficiencies = evaluate_compliance(vision_results)
    risk_dict = calculate_risk(vision_results, effective_category)

    pdf_path = generate_pdf(
        place_name=place_name,
        building_name=effective_title,
        floor=floor,
        category=effective_category,
        vision_results=vision_results,
        deficiencies=deficiencies,
        risk=risk_dict,
    )

    history_entry_id = uuid4().hex
    add_entry(
        HISTORY_PATH,
        make_entry(
            entry_id=history_entry_id,
            campus_name=place_name,
            building_name=effective_title,
            title=effective_title,
            category=effective_category,
            notes=notes,
            created_by=user,
            sensitive=sensitive_flag,
            image_url=image_url,
            pdf_path=pdf_path,
            detections=vision_results,
            risk=risk_dict,
            deficiencies=deficiencies,
        ),
    )

    audit_event(
        logger=audit_logger,
        request=request,
        user=user,
        action="analyze",
        outcome="success",
        target={"entry_id": str(history_entry_id)},
        details={"sensitive": bool(sensitive_flag), "category": effective_category},
    )

    return RedirectResponse(url=f"/history/{history_entry_id}", status_code=303)
