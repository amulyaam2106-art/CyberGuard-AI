# Deploying CyberGuard AI on Render

This guide documents how to deploy **CyberGuard AI – AI-Based API Attack Detection and Protection System** as a Render Web Service.

---

## 1. Production Entry Point & Gunicorn Configuration

`app.py` exposes the Flask application factory `create_app()`. The production WSGI entry point for Gunicorn is:

```bash
gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 "app:create_app()"
```

- **Why `--workers 1 --threads 4`?**
  - SQLite (`DATABASE_PATH`) and the in-memory sliding-window `TrafficRateTracker` in `gateway/middleware.py` share consistent state across threads inside a single worker without multi-process SQLite write contention or split rate-limit counters.
  - `--timeout 120` allows ample headroom for ML model loading (or optional retraining) on cold start.

---

## 2. Exact Render Service Commands

When creating a **Web Service** on Render (Python 3 runtime):

- **Root Directory:** *(leave blank if repo root, or set to the project folder path)*
- **Build Command:**
  ```bash
  pip install -r requirements.txt
  ```
- **Start Command:**
  ```bash
  gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 "app:create_app()"
  ```
- **Health Check Path:**
  ```text
  /health
  ```

---

## 3. Required Environment Variables

Set these in **Render Dashboard -> Environment -> Environment Variables**:

| Variable | Required | Example / Notes |
| --- | --- | --- |
| `SECRET_KEY` | **Yes** | Cryptographically random 32+ byte string (use Render's *Generate* button). |
| `JWT_SECRET_KEY` | **Yes** | Independent cryptographically random 32+ byte string for JWT signing. |
| `ADMIN_USERNAME` | **Yes** | Secure administrator login username (do **not** use `admin`). |
| `ADMIN_PASSWORD` | **Yes** | Strong administrator password (14+ characters). |
| `DATABASE_PATH` | **Recommended** | `/var/data/api_security.db` (if using a Render Persistent Disk mounted at `/var/data`). Defaults to `data/api_security.db` if omitted. |
| `SESSION_COOKIE_SECURE` | Optional | Automatically `true` on Render (`RENDER=true`) for HTTPS cookies. |
| `API_USER_USERNAME` | Optional | Set only if you want an optional non-admin API user seeded for `/api/auth/login`. |
| `API_USER_PASSWORD` | Optional | Strong password corresponding to `API_USER_USERNAME`. |
| `PYTHON_VERSION` | Optional | `3.12.10` (recommended to match local environment). |

> **Important:** The application enforces `SECRET_KEY`, `JWT_SECRET_KEY`, `ADMIN_USERNAME`, and `ADMIN_PASSWORD` at startup and refuses to boot in production with missing or hardcoded credentials.

---

## 4. Persistent SQLite Storage on Render

Render's default container filesystem is **ephemeral** (resets on deploy or instance restart).

- To persist API traffic logs, security alerts, and blocked IPs across restarts:
  1. Attach a **Persistent Disk** in Render (e.g., **Mount Path:** `/var/data`, **Size:** `1 GB`).
  2. Set `DATABASE_PATH=/var/data/api_security.db`.
- `app.py` and `database/db.py` automatically create the directory and initialize all SQLite tables on startup (`init_db`).

---

## 5. Pre-Trained ML Model Artifacts Included

`ml/detector.py` loads the following serialized artifacts from `ml/models/` (tracked in Git via `.gitignore` exceptions):

- `ml/models/random_forest.joblib`
- `ml/models/decision_tree.joblib`
- `ml/models/isolation_forest.joblib`
- `ml/models/scaler.joblib`
- `ml/models/label_encoder.joblib`
- `ml/models/model_metrics.json`
- `data/api_requests_dataset.csv`

---

## 6. Local Verification Before Pushing

Run locally with environment variables set (never commit `.env`):

```powershell
$env:SECRET_KEY="local-dev-secret-change-me"
$env:JWT_SECRET_KEY="local-jwt-secret-change-me"
$env:ADMIN_USERNAME="soc_admin"
$env:ADMIN_PASSWORD="StrongLocalPassword!2026"
.\.venv\Scripts\python.exe -m pytest -v
```
