"""Centralized configuration for the AI-Based API Attack Detection and Protection System."""

import os
import secrets
import sys
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "ml", "models")
DB_PATH = os.path.join(DATA_DIR, "api_security.db")
DATASET_PATH = os.path.join(DATA_DIR, "api_requests_dataset.csv")

_RUNNING_PYTEST = "PYTEST_CURRENT_TEST" in os.environ or "pytest" in sys.modules
_IS_RENDER_OR_PROD = (
    os.environ.get("RENDER", "").lower() == "true"
    or os.environ.get("FLASK_ENV", "").lower() == "production"
    or os.environ.get("APP_ENV", "").lower() == "production"
)


def _env_or_test_ephemeral(var_name: str, length: int = 32) -> str | None:
    """Read a secret/credential from the environment; only generate ephemeral values under pytest."""
    val = os.environ.get(var_name)
    if val:
        return val
    if _RUNNING_PYTEST:
        return secrets.token_urlsafe(length)
    return None


class Config:
    """Application configuration settings."""

    DEBUG = False
    TESTING = False

    SECRET_KEY = _env_or_test_ephemeral("SECRET_KEY", 32)
    JWT_SECRET_KEY = _env_or_test_ephemeral("JWT_SECRET_KEY", 32)
    JWT_ALGORITHM = "HS256"
    JWT_EXPIRATION_MINUTES = 60

    DATABASE_PATH = os.environ.get("DATABASE_PATH", DB_PATH)
    DATASET_PATH = os.environ.get("DATASET_PATH", DATASET_PATH)
    MODEL_DIR = os.environ.get("MODEL_DIR", MODEL_DIR)

    # Administrator credentials must be supplied via environment variables in production
    DEFAULT_ADMIN_USER = os.environ.get("ADMIN_USERNAME") or ("test_admin" if _RUNNING_PYTEST else None)
    DEFAULT_ADMIN_PASSWORD = _env_or_test_ephemeral("ADMIN_PASSWORD", 18)

    # Optional API test user (seeded only when both env vars are explicitly configured, or under pytest)
    DEFAULT_DEMO_USER = os.environ.get("API_USER_USERNAME") or ("test_apiuser" if _RUNNING_PYTEST else None)
    DEFAULT_DEMO_PASSWORD = _env_or_test_ephemeral("API_USER_PASSWORD", 18)

    # Rate Limiting & Automatic Protection Thresholds
    RATE_LIMIT_WINDOW_SECONDS = 60
    RATE_LIMIT_MAX_REQUESTS = 40          # requests per IP per minute before rate limit triggers
    AUTH_BRUTE_FORCE_THRESHOLD = 5        # failed auth attempts in window before brute-force trigger
    AUTO_BLOCK_VIOLATION_THRESHOLD = 3    # malicious detections before auto-blocking IP
    AUTO_BLOCK_DURATION_MINUTES = 30
    TEMP_RESTRICT_DURATION_MINUTES = 15

    # AI Detection Confidence Thresholds (0.0 - 1.0)
    BLOCK_CONFIDENCE_THRESHOLD = 0.65     # block immediately if malicious prediction >= 65%
    ALERT_CONFIDENCE_THRESHOLD = 0.50     # generate alert if malicious prediction >= 50%

    # Session configuration
    PERMANENT_SESSION_LIFETIME = timedelta(hours=4)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = (
        os.environ.get("SESSION_COOKIE_SECURE", "").lower() == "true"
        if "SESSION_COOKIE_SECURE" in os.environ
        else _IS_RENDER_OR_PROD
    )

    # Protected API path prefixes monitored & protected by the gateway middleware
    PROTECTED_API_PREFIXES = ("/api/",)
    # Gateway excludes internal dashboard telemetry routes from blocking admin UI actions
    GATEWAY_EXEMPT_PREFIXES = ("/api/dashboard/", "/static/", "/login", "/logout", "/health")

    @classmethod
    def validate_required_env(cls, is_testing: bool = False) -> None:
        """Ensure mandatory secrets and admin credentials are present outside test mode."""
        if is_testing:
            return
        missing = []
        if not cls.SECRET_KEY:
            missing.append("SECRET_KEY")
        if not cls.JWT_SECRET_KEY:
            missing.append("JWT_SECRET_KEY")
        if not cls.DEFAULT_ADMIN_USER:
            missing.append("ADMIN_USERNAME")
        if not cls.DEFAULT_ADMIN_PASSWORD:
            missing.append("ADMIN_PASSWORD")
        if missing:
            raise RuntimeError(
                "Missing required environment variables for CyberGuard AI startup: "
                + ", ".join(missing)
                + ". Configure these in Render Environment Variables (or local .env)."
            )
