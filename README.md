# Evacuation Diagram AI (FastAPI)

A secure FastAPI web application that analyzes evacuation diagrams and helps users review building safety elements. Upload an image or PDF, and the application uses AI vision to identify whether key evacuation features are present, uncertain, or missing.

## Project Overview

Evacuation Diagram AI was designed to transform a visual evacuation map into a structured assessment. The system calculates a risk score, produces compliance-oriented notes, saves the analysis, and generates a downloadable PDF report.

The application is suitable for demonstration and research in AI-assisted building safety analysis. Its results are screening and review aids; they do not replace qualified fire, safety, accessibility, or code inspections.

### Key Features

- Secure login and role-based access control
- Image and PDF upload with file validation and size limits
- AI vision analysis of emergency evacuation features
- Risk and compliance scoring
- Plain-language deficiency notes
- PDF report generation
- Saved analysis history and re-analysis support
- Protection for sensitive analyses and private uploads/reports
- Optional ClamAV malware scanning
- CSRF protection, security headers, rate limiting, and audit logging

### Analysis Workflow

1. A user signs in and creates a new analysis.
2. The application validates and saves an evacuation diagram image or PDF.
3. AI vision evaluates items such as primary routes, assembly points, accessible routes, extinguishers, alarms, first aid equipment, AEDs, and labels.
4. The risk engine assigns penalties and calculates an overall risk score.
5. The compliance engine generates clear deficiency notes.
6. A PDF report is generated and the result is saved in analysis history.
## Screenshots

### Login

The application requires authentication before users can access analyses or reports.

![Login page](screenshots/Login.png)

### Analysis Upload

Create a new analysis, enter building details, mark it as sensitive if needed, and upload an image or PDF.

![New analysis upload page](screenshots/Upload.png)

### Analysis Results

Review the diagram, findings, risk score, compliance score, and critical issues for a saved analysis.

![Analysis detail and findings](screenshots/Dashboard.png)

### Generated PDF Report

Download a generated PDF report with the executive summary, priority ranking, penalties, and regulatory references.

![Generated PDF report](screenshots/Report.png)

## Prerequisites

- Windows + PowerShell
- Python 3.12

## First-time setup (after clone)

From the project root (the folder containing `requirements.txt`):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create a `.env` file in the project root:

```dotenv
OPENAI_API_KEY=your_key_here

# --- Security settings (recommended) ---
# Required: session signing key (random string; keep secret)
SESSION_SECRET_KEY=replace_with_a_long_random_value

# Required: login credentials (choose ONE approach)
APP_USERNAME=admin

# Option A (recommended): bcrypt password hash
APP_PASSWORD_HASH=$2b$12$...

# Optional (recommended for demonstrating RBAC in class): multi-user JSON config
# If APP_USERS_JSON is set, it overrides APP_USERNAME/APP_PASSWORD*.
# Example:
# APP_USERS_JSON=[
#   {"username":"admin","password_hash":"$2b$12$...","roles":["admin"]},
#   {"username":"analyst","password_hash":"$2b$12$...","roles":["analyst"]},
#   {"username":"viewer","password_hash":"$2b$12$...","roles":["viewer"]}
# ]

# Option B (dev-only): plaintext password
# APP_PASSWORD=change_me

# Optional (legacy single-user mode only): comma-separated roles for APP_USERNAME
# APP_USER_ROLES=admin

# Upload hardening
MAX_UPLOAD_BYTES=8388608
MAX_PDF_PAGES=2

# Rate limiting (per user+IP) for /analyze
ANALYZE_RATE_LIMIT=10
ANALYZE_RATE_WINDOW_SECONDS=600

# Host protection
ALLOWED_HOSTS=localhost,127.0.0.1

# Optional: force HTTPS + secure cookies (set to 1 only behind HTTPS)
# FORCE_HTTPS=1

# Optional: CORS (only needed if you call the API cross-origin)
# CORS_ALLOW_ORIGINS=https://your-frontend.example

# Optional malware scanning (ClamAV)
# MALWARE_SCAN_MODE=off|optional|required
# CLAMSCAN_PATH=C:\Program Files\ClamAV\clamscan.exe
# Optional: directory containing ClamAV signature databases (daily.cvd, main.cvd, bytecode.cvd)
# If you download definitions into a local folder (recommended for Windows dev), point the app at it:
# CLAMAV_DB_DIR=clamav_db
```

Notes:
- Do **not** wrap the key in quotes.
- If you change `.env`, restart the server.

Roles:
- `admin`: can view/delete/re-analyze all analyses (including sensitive ones)
- `analyst`: can create analyses; can delete/re-analyze only their own
- `viewer`: can only view non-sensitive analyses

Sensitive analyses:
- When creating a new analysis, you can mark it “Sensitive”.
- Sensitive entries are only visible to the creator (and admins), and downloads of their uploads/reports are protected.

### Generating a password hash (recommended)

This project supports bcrypt hashes via `passlib`. From your venv:

```powershell
.\.venv\Scripts\python.exe -c "from passlib.context import CryptContext; ctx=CryptContext(schemes=['bcrypt']); print(ctx.hash('your_password_here'))"
```

Paste the output into `APP_PASSWORD_HASH`.

### Generating a session secret (recommended)

```powershell
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

Paste the output into `SESSION_SECRET_KEY`.

## Quick start: run + login (most common confusion)

For local development, the simplest setup is to use `APP_PASSWORD` (plaintext) so you can log in immediately.

1) Create `.env` in the project root (minimal working example)

```dotenv
OPENAI_API_KEY=your_key_here

# You MUST set login credentials or login will always fail
APP_USERNAME=admin
APP_PASSWORD=change_me_now

# Required for sessions (any long random string)
SESSION_SECRET_KEY=replace_with_a_long_random_value
```

2) Start the server

```powershell
cd "<path-to>\evacuation_ai"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

3) Open the site and log in

- Visit `http://127.0.0.1:8000/` (you will be redirected to `/login`)
- Username = `APP_USERNAME`
- Password = `APP_PASSWORD` (or the password that matches `APP_PASSWORD_HASH`)

If login keeps failing: make sure you set **either** `APP_PASSWORD` **or** `APP_PASSWORD_HASH` in `.env`.

## Run the app (GUI)

Start the server:

```powershell
cd "<path-to>\evacuation_ai"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

Open the UI in your browser:

- http://127.0.0.1:8000/

### One command (PowerShell)

```powershell
cd "<path-to>\evacuation_ai"; Start-Process "http://127.0.0.1:8000/"; .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```

Stop the server with `Ctrl+C` in the terminal running Uvicorn.

## What the terminal logs mean

When you run Uvicorn you’ll usually see logs like:

- `Started server process ...` / `Application startup complete.`
  - The web server is running and waiting for requests.
- `--reload` / `StatReload detected changes ... Reloading...`
  - Dev mode: Uvicorn watches files and restarts automatically when you edit code.
- `127.0.0.1:xxxxx - "GET / HTTP/1.1" 200 OK`
  - A browser requested a page; `200` means success.
- `"GET /favicon.ico" 404 Not Found`
  - Normal: your browser asked for a favicon that isn’t provided.
- `"POST /analyze" 500 Internal Server Error`
  - Something crashed while processing your upload.
  - The stack trace printed after this is the real error.

## Troubleshooting

### "Internal Server Error" after uploading

Check the Uvicorn terminal output (it prints the actual exception).

Common causes:
- **Invalid API key**: OpenAI returns `401` / `invalid_api_key`.
  - Fix: update `OPENAI_API_KEY` in `.env` and restart the server.
- **Dependencies missing**:
  - Fix: re-run `pip install -r requirements.txt` inside `.venv`.
- **Port already in use**:
  - Fix: change `--port 8000` to another port (e.g. `--port 8001`).

## Project layout

- `app/main.py` – FastAPI routes and upload handling
- `app/vision.py` – OpenAI vision request + JSON parsing
- `app/risk_engine.py` – Risk scoring
- `app/compliance_engine.py` – Compliance notes
- `app/pdf_generator.py` – PDF report generation
- `templates/` – HTML UI templates
- `uploads/` – Saved uploaded images (served at `/uploads/...`)
- `reports/` – Generated PDF reports (served at `/reports/...`)

Security note: `/uploads/...` and `/reports/...` are now protected routes (not public static files).

## Security tooling (optional)

- Dev dependencies: see `requirements-dev.txt`
- Run Bandit:
  - `bandit -r app`
- Run pip-audit:
  - `pip-audit`
