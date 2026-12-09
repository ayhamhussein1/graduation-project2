# Penetration Testing Toolkit

A local, single-user academic web application for **explicitly authorized isolated laboratory assessments**, developed for **CY492 — Graduation Project II** at Jordan University of Science and Technology (JUST).

The application uses **Flask**, **SQLite / SQLAlchemy (Alembic)**, **Celery / Redis**, and **Jinja2** for the web interface, persistence, and asynchronous job execution. **Nmap**, **Nikto**, **SQLMap**, and **Hydra** run as isolated external assessment engines, and **ReportLab** generates standalone PDF reports alongside printable HTML reports.

## Key Features
- **Offline Dark UI & Strict CSP:** High-contrast dark operations interface with zero external CDN dependencies and strict Content Security Policy enforcement.
- **Explicit Allowlist Enforcement:** Rejects unauthorized external targets before any scanner process is spawned.
- **Asynchronous Scan Execution:** Durable Celery/Redis job queue with live output polling, cancellation, timeout caps, and SHA-256 evidence hashing.
- **Multi-Scan Reporting:** Aggregated findings review and standalone printable HTML/PDF report export.

## Quick Start (Kali Linux — Full Lab Execution)

Run from the project root as a non-root user:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.lock
.venv/bin/python -m scripts.local_runtime start
.venv/bin/python -m scripts.local_runtime status
```

Open **http://127.0.0.1:5000** in your browser and sign in with your local operator account.

To stop all services cleanly:
```bash
.venv/bin/python -m scripts.local_runtime stop
```

## Quick Start (Windows — Local UI Preview Only)

To preview the UI templates, dark theme, and layout locally on Windows without Redis, Celery, or Linux namespaces:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.lock
.venv\Scripts\python.exe run_windows_ui.py --seed-synthetic
```

Open **http://127.0.0.1:5000/login** and use the generated `preview_user` credentials printed in the console.

## Running Tests

```bash
.venv/bin/python -m pytest -q
```
