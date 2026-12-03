"""Comprehensive test suite for AI-Based API Attack Detection and Protection System."""

import os
import sys

import pytest

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app
from config import Config
from database.db import generate_security_report, get_alerts, get_blocked_ips, get_recent_logs
from gateway.middleware import rate_tracker
from ml.detector import AttackDetector
from ml.train_models import train_and_save_models


@pytest.fixture()
def test_env(tmp_path):
    """Isolated temporary SQLite DB and trained ML models for deterministic testing."""
    db_file = str(tmp_path / "test_security.db")
    dataset_file = str(tmp_path / "test_dataset.csv")
    model_dir = str(tmp_path / "models")

    metrics = train_and_save_models(
        dataset_path=dataset_file,
        model_dir=model_dir,
        force_regenerate_dataset=True,
    )

    Config.DATABASE_PATH = db_file
    Config.MODEL_DIR = model_dir
    rate_tracker.clear_all()

    app = create_app({"TESTING": True, "DATABASE_PATH": db_file, "MODEL_DIR": model_dir})
    return app, db_file, model_dir, metrics


def test_ml_models_trained_with_high_accuracy(test_env):
    _, _, model_dir, metrics = test_env
    assert metrics["random_forest"]["accuracy"] >= 90.0
    assert metrics["decision_tree"]["accuracy"] >= 85.0
    assert metrics["isolation_forest"]["anomaly_detection_rate"] >= 70.0

    detector = AttackDetector(model_dir=model_dir)
    sqli_pred = detector.predict({
        "method": "GET",
        "url": "/api/v1/search?q=' UNION SELECT username, password FROM users --",
        "endpoint": "/api/v1/search",
        "query_params": "q=' UNION SELECT username, password FROM users --",
        "payload": "",
        "headers": {"User-Agent": "sqlmap/1.8"},
        "requests_per_min": 4,
        "failed_auth_count": 0,
    })
    assert sqli_pred["predicted_label"] == "SQL Injection"
    assert sqli_pred["is_malicious"] is True
    assert sqli_pred["confidence_score"] >= 65.0
    assert "not guaranteed proof" in sqli_pred["advisory_note"].lower()

    normal_pred = detector.predict({
        "method": "GET",
        "url": "/api/v1/products?category=security",
        "endpoint": "/api/v1/products",
        "query_params": "category=security",
        "payload": "",
        "headers": {"User-Agent": "Mozilla/5.0", "Authorization": "Bearer sample.jwt.token"},
        "requests_per_min": 2,
        "failed_auth_count": 0,
    })
    assert normal_pred["predicted_label"] == "Normal Traffic"
    assert normal_pred["is_malicious"] is False


def test_legitimate_traffic_and_jwt_flow(test_env):
    app, db_file, _, _ = test_env
    client = app.test_client()

    # Public catalog request succeeds
    resp = client.get(
        "/api/v1/products?category=security",
        headers={"User-Agent": "Mozilla/5.0", "X-Simulated-Client-IP": "10.0.0.10"},
    )
    assert resp.status_code == 200
    assert resp.get_json()["count"] >= 1

    # Protected endpoint without token fails with 401
    unauth = client.get("/api/v1/users", headers={"X-Simulated-Client-IP": "10.0.0.10"})
    assert unauth.status_code == 401

    # Login via API to obtain JWT
    login_resp = client.post(
        "/api/auth/login",
        json={"username": Config.DEFAULT_DEMO_USER, "password": Config.DEFAULT_DEMO_PASSWORD},
        headers={"User-Agent": "PostmanRuntime/7.42.0", "X-Simulated-Client-IP": "10.0.0.10"},
    )
    assert login_resp.status_code == 200
    token = login_resp.get_json()["access_token"]

    # Access protected endpoint with valid JWT
    users_resp = client.get(
        "/api/v1/users",
        headers={"Authorization": f"Bearer {token}", "User-Agent": "PostmanRuntime/7.42.0", "X-Simulated-Client-IP": "10.0.0.10"},
    )
    assert users_resp.status_code == 200
    assert users_resp.get_json()["requested_by"] == Config.DEFAULT_DEMO_USER

    logs = get_recent_logs(limit=10, ip_filter="10.0.0.10", db_path=db_file)
    assert len(logs) >= 3


def test_sqli_and_xss_blocked_and_logged(test_env):
    app, db_file, _, _ = test_env
    client = app.test_client()

    sqli_resp = client.get(
        "/api/v1/search?q=' UNION SELECT username, password FROM users --",
        headers={"User-Agent": "sqlmap/1.8", "X-Simulated-Client-IP": "192.168.50.10"},
    )
    assert sqli_resp.status_code == 403
    assert sqli_resp.get_json()["predicted_label"] == "SQL Injection"

    xss_resp = client.get(
        "/api/v1/search?q=<script>alert('XSS')</script>",
        headers={"User-Agent": "Mozilla/5.0", "X-Simulated-Client-IP": "192.168.50.11"},
    )
    assert xss_resp.status_code == 403
    assert xss_resp.get_json()["predicted_label"] == "XSS Attack"

    alerts = get_alerts(db_path=db_file)
    attack_types = {a["attack_type"] for a in alerts}
    assert "SQL Injection" in attack_types
    assert "XSS Attack" in attack_types


def test_brute_force_and_auto_ip_blocking(test_env):
    app, db_file, _, _ = test_env
    client = app.test_client()
    attacker_ip = "203.0.113.99"

    statuses = []
    for idx in range(7):
        resp = client.post(
            "/api/auth/login",
            json={"username": "apiuser", "password": f"wrong_{idx}"},
            headers={"User-Agent": "Hydra/9.5", "X-Simulated-Client-IP": attacker_ip},
        )
        statuses.append(resp.status_code)

    # First few fail with 401, then gateway blocks with 429 and eventually 403 IP-Blocked
    assert 401 in statuses or 403 in statuses
    assert any(code in (403, 429) for code in statuses[-2:])

    blocked = get_blocked_ips(db_path=db_file)
    assert any(b["ip_address"] == attacker_ip for b in blocked)


def test_rate_limiting_api_abuse(test_env):
    app, db_file, _, _ = test_env
    client = app.test_client()
    bot_ip = "198.51.100.55"

    codes = []
    for i in range(Config.RATE_LIMIT_MAX_REQUESTS + 3):
        r = client.get(
            f"/api/v1/products?page={i}",
            headers={"User-Agent": "Go-http-client/1.1", "X-Simulated-Client-IP": bot_ip},
        )
        codes.append(r.status_code)

    assert 429 in codes
    report = generate_security_report(period="daily", db_path=db_file)
    assert report["malicious_requests"] >= 1


def test_admin_dashboard_pages_and_ip_management(test_env):
    app, db_file, _, _ = test_env
    client = app.test_client()

    # Unauthenticated access redirects to /login
    anon = client.get("/")
    assert anon.status_code == 302

    # Admin login
    login = client.post(
        "/login",
        data={"username": Config.DEFAULT_ADMIN_USER, "password": Config.DEFAULT_ADMIN_PASSWORD},
        follow_redirects=False,
    )
    assert login.status_code == 302

    # All 6 authenticated dashboard pages load successfully
    for route in ("/", "/traffic", "/detection", "/blocked-ips", "/alerts", "/reports"):
        page = client.get(route)
        assert page.status_code == 200

    # Manual IP block & unblock API
    blk = client.post(
        "/api/dashboard/blocked-ips",
        json={"ip_address": "192.0.2.200", "reason": "Unit test block"},
    )
    assert blk.status_code == 201
    assert any(b["ip_address"] == "192.0.2.200" for b in get_blocked_ips(db_path=db_file))

    unblk = client.post("/api/dashboard/blocked-ips/unblock", json={"ip_address": "192.0.2.200"})
    assert unblk.status_code == 200
    assert unblk.get_json()["unblocked"] is True
