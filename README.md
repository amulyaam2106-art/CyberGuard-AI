# AI-Based API Attack Detection and Protection System (CyberGuard AI)

An intelligent cybersecurity gateway and Security Operations Center (SOC) dashboard built with **Python, Flask, Scikit-learn, SQLite, Bootstrap 5, and Chart.js**. It monitors API requests at the gateway middleware level, analyzes request features using an ensemble of **Random Forest**, **Decision Tree**, and **Isolation Forest**, automatically mitigates threats (blocking, rate limiting, temporary user restriction, IP auto-banning), and presents real-time analytics to administrators.

---

## Project Structure

```text
ai-api-security-system/
├── app.py                              # Flask application factory, ProxyFix & error handlers
├── config.py                           # Environment-driven security, ML & DB configuration
├── requirements.txt                    # Python dependencies (including gunicorn)
├── RENDER_DEPLOYMENT.md                # Render build, start & environment variable guide
├── .gitignore                          # Excludes venv, caches, .env, keys & local DB files
├── database/
│   ├── __init__.py
│   └── db.py                           # SQLite schema, logging, alerts, IP blocks & reports
├── ml/
│   ├── __init__.py
│   ├── feature_extractor.py            # HTTP/API request feature engineering (17 features)
│   ├── dataset_generator.py            # Labeled synthetic API traffic & attack dataset builder
│   ├── train_models.py                 # Trains Random Forest, Decision Tree & Isolation Forest
│   ├── detector.py                     # Ensemble inference engine with advisory confidence
│   └── models/                         # Serialized .joblib models & model_metrics.json
├── gateway/
│   ├── __init__.py
│   └── middleware.py                   # API Gateway before/after hooks, rate limiter & JWT guard
├── routes/
│   ├── __init__.py
│   ├── auth_routes.py                  # Admin SOC login + /api/auth/login JWT endpoint
│   ├── protected_api_routes.py         # Protected business APIs (/api/v1/*)
│   └── dashboard_routes.py             # 6 SOC pages + telemetry, simulation & report APIs
├── simulator/
│   ├── __init__.py
│   └── attack_simulator.py             # Safe local-only traffic & attack simulator
├── templates/                          # Enterprise Blue Bootstrap 5 SOC templates
├── static/
│   ├── css/cyber.css
│   └── js/soc.js
├── postman/
│   └── AI_API_Security_Collection.json # Ready-to-import Postman test suite
├── data/
│   └── api_requests_dataset.csv        # Sample labeled dataset
└── tests/
    └── test_security_system.py         # Automated pytest suite
```

---

## Setup & Run Locally in VS Code

1. **Create and Activate a Virtual Environment**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(On macOS/Linux: `source .venv/bin/activate`)*

2. **Install Dependencies**
   ```powershell
   python -m pip install -r requirements.txt
   ```

3. **Configure Required Environment Variables**
   Set strong secrets and admin credentials in your terminal (or a local `.env` file excluded by `.gitignore`):
   ```powershell
   $env:SECRET_KEY="<your-random-flask-secret>"
   $env:JWT_SECRET_KEY="<your-random-jwt-secret>"
   $env:ADMIN_USERNAME="<your-admin-username>"
   $env:ADMIN_PASSWORD="<your-strong-admin-password>"
   ```

4. **Run the Application**
   ```powershell
   python app.py
   ```
   Open your browser to **http://127.0.0.1:5000** (or `http://0.0.0.0:$PORT`).

---

## Render Deployment

See [RENDER_DEPLOYMENT.md](RENDER_DEPLOYMENT.md) for the complete Render Web Service build command, Gunicorn start command (`gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 "app:create_app()"`), environment variables, and Persistent Disk setup.

---

## Testing & Safe Demonstration

### 1. Run Automated Pytest Suite
```powershell
pytest -v
```

### 2. Run Safe Local Attack Simulator (UI or CLI)
- **In the Dashboard:** Go to **AI Attack Detection** (`/detection`) and click **Run All Scenarios**.
- **Via CLI (against running local server):**
  ```powershell
  python -m simulator.attack_simulator --url http://127.0.0.1:5000 --scenario all
  ```

### 3. Test with Postman
Import `postman/AI_API_Security_Collection.json` into Postman and populate the collection variables (`base_url`, `api_user_username`, `api_user_password`).

---

## Important Security & ML Caveat

- **Advisory AI Predictions:** Machine Learning predictions and confidence scores are probabilistic indicators, **not** guaranteed proof of an attack.
- **Safe Testing Only:** All included simulation utilities strictly target local loopback endpoints (`127.0.0.1` / `localhost`). Never run simulated attack tools against external systems.
