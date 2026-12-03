"""SQLite database management, schema initialization, and data access helpers."""

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from werkzeug.security import generate_password_hash

from config import Config


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format (seconds precision)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Create a configured SQLite connection with row dictionary access."""
    target_path = db_path or Config.DATABASE_PATH
    os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)
    conn = sqlite3.connect(target_path, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_session(db_path: Optional[str] = None):
    """Context manager handling transaction commit/rollback and connection closure."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[str] = None) -> None:
    """Initialize all database tables and seed default admin & demo API user."""
    with db_session(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS api_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                username TEXT,
                method TEXT NOT NULL,
                url TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                headers TEXT NOT NULL,
                query_params TEXT,
                payload_preview TEXT,
                response_code INTEGER NOT NULL,
                latency_ms REAL NOT NULL DEFAULT 0.0,
                predicted_label TEXT NOT NULL,
                confidence_score REAL NOT NULL,
                anomaly_score REAL NOT NULL DEFAULT 0.0,
                is_malicious INTEGER NOT NULL DEFAULT 0,
                action_taken TEXT NOT NULL,
                detection_details TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_api_logs_ts ON api_logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_api_logs_ip ON api_logs(ip_address);
            CREATE INDEX IF NOT EXISTS idx_api_logs_label ON api_logs(predicted_label);

            CREATE TABLE IF NOT EXISTS blocked_ips (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                blocked_by TEXT NOT NULL DEFAULT 'AI-Gateway',
                blocked_at TEXT NOT NULL,
                expires_at TEXT,
                is_active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS restricted_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                restricted_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                confidence_score REAL NOT NULL,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                log_id INTEGER,
                FOREIGN KEY (log_id) REFERENCES api_logs(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
            """
        )

        # Seed administrator and optional API user from environment configuration
        now = utc_now_iso()
        if Config.DEFAULT_ADMIN_USER and Config.DEFAULT_ADMIN_PASSWORD:
            existing_admin = conn.execute(
                "SELECT id FROM users WHERE username = ?", (Config.DEFAULT_ADMIN_USER,)
            ).fetchone()
            if not existing_admin:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
                    (
                        Config.DEFAULT_ADMIN_USER,
                        generate_password_hash(Config.DEFAULT_ADMIN_PASSWORD),
                        "admin",
                        now,
                    ),
                )

        if Config.DEFAULT_DEMO_USER and Config.DEFAULT_DEMO_PASSWORD:
            existing_user = conn.execute(
                "SELECT id FROM users WHERE username = ?", (Config.DEFAULT_DEMO_USER,)
            ).fetchone()
            if not existing_user:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
                    (
                        Config.DEFAULT_DEMO_USER,
                        generate_password_hash(Config.DEFAULT_DEMO_PASSWORD),
                        "user",
                        now,
                    ),
                )


def get_user_by_username(username: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Fetch a user record by username."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def log_api_request(
    ip_address: str,
    method: str,
    url: str,
    endpoint: str,
    headers: Dict[str, Any],
    response_code: int,
    latency_ms: float,
    predicted_label: str,
    confidence_score: float,
    anomaly_score: float,
    is_malicious: bool,
    action_taken: str,
    username: Optional[str] = None,
    query_params: str = "",
    payload_preview: str = "",
    detection_details: Optional[Dict[str, Any]] = None,
    db_path: Optional[str] = None,
) -> int:
    """Persist an API request log entry and return its row ID."""
    # Redact sensitive Authorization header values before storing
    safe_headers = {}
    for k, v in headers.items():
        if k.lower() in ("authorization", "cookie", "x-api-key"):
            safe_headers[k] = f"{str(v)[:14]}...[REDACTED]" if v else ""
        else:
            safe_headers[k] = str(v)[:250]

    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO api_logs (
                timestamp, ip_address, username, method, url, endpoint, headers,
                query_params, payload_preview, response_code, latency_ms,
                predicted_label, confidence_score, anomaly_score, is_malicious,
                action_taken, detection_details
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                ip_address,
                username,
                method,
                url[:500],
                endpoint[:250],
                json.dumps(safe_headers),
                query_params[:500],
                payload_preview[:500],
                int(response_code),
                round(float(latency_ms), 2),
                predicted_label,
                round(float(confidence_score), 2),
                round(float(anomaly_score), 4),
                1 if is_malicious else 0,
                action_taken,
                json.dumps(detection_details or {}),
            ),
        )
        return int(cur.lastrowid)


def create_alert(
    attack_type: str,
    severity: str,
    ip_address: str,
    endpoint: str,
    confidence_score: float,
    description: str,
    log_id: Optional[int] = None,
    db_path: Optional[str] = None,
) -> int:
    """Insert a new security alert."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts (
                timestamp, attack_type, severity, ip_address, endpoint,
                confidence_score, description, status, log_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'Open', ?)
            """,
            (
                utc_now_iso(),
                attack_type,
                severity,
                ip_address,
                endpoint[:250],
                round(float(confidence_score), 2),
                description[:500],
                log_id,
            ),
        )
        return int(cur.lastrowid)


def is_ip_blocked(ip_address: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Check if an IP address is currently actively blocked (respecting expiry)."""
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM blocked_ips WHERE ip_address = ? AND is_active = 1",
            (ip_address,),
        ).fetchone()
        if not row:
            return None
        record = dict(row)
        if record.get("expires_at"):
            if record["expires_at"] <= utc_now_iso():
                conn.execute(
                    "UPDATE blocked_ips SET is_active = 0 WHERE id = ?",
                    (record["id"],),
                )
                return None
        return record


def block_ip(
    ip_address: str,
    reason: str,
    attack_type: str = "Manual Block",
    blocked_by: str = "AI-Gateway",
    duration_minutes: Optional[int] = None,
    db_path: Optional[str] = None,
) -> None:
    """Block an IP address (upsert active block)."""
    now_dt = datetime.now(timezone.utc)
    expires_at = (
        (now_dt + timedelta(minutes=duration_minutes)).strftime("%Y-%m-%d %H:%M:%S")
        if duration_minutes
        else None
    )
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO blocked_ips (ip_address, reason, attack_type, blocked_by, blocked_at, expires_at, is_active)
            VALUES (?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(ip_address) DO UPDATE SET
                reason = excluded.reason,
                attack_type = excluded.attack_type,
                blocked_by = excluded.blocked_by,
                blocked_at = excluded.blocked_at,
                expires_at = excluded.expires_at,
                is_active = 1
            """,
            (ip_address, reason, attack_type, blocked_by, now_dt.strftime("%Y-%m-%d %H:%M:%S"), expires_at),
        )


def unblock_ip(ip_address: str, db_path: Optional[str] = None) -> bool:
    """Deactivate a block on an IP address."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            "UPDATE blocked_ips SET is_active = 0 WHERE ip_address = ? AND is_active = 1",
            (ip_address,),
        )
        return cur.rowcount > 0


def restrict_user(
    username: str,
    reason: str,
    duration_minutes: int = Config.TEMP_RESTRICT_DURATION_MINUTES,
    db_path: Optional[str] = None,
) -> None:
    """Temporarily restrict a suspicious user account."""
    now_dt = datetime.now(timezone.utc)
    expires_at = (now_dt + timedelta(minutes=duration_minutes)).strftime("%Y-%m-%d %H:%M:%S")
    with db_session(db_path) as conn:
        conn.execute(
            """
            INSERT INTO restricted_users (username, reason, restricted_at, expires_at, is_active)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(username) DO UPDATE SET
                reason = excluded.reason,
                restricted_at = excluded.restricted_at,
                expires_at = excluded.expires_at,
                is_active = 1
            """,
            (username, reason, now_dt.strftime("%Y-%m-%d %H:%M:%S"), expires_at),
        )


def is_user_restricted(username: str, db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Check if a username is currently temporarily restricted."""
    if not username:
        return None
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM restricted_users WHERE username = ? AND is_active = 1",
            (username,),
        ).fetchone()
        if not row:
            return None
        record = dict(row)
        if record["expires_at"] <= utc_now_iso():
            conn.execute("UPDATE restricted_users SET is_active = 0 WHERE id = ?", (record["id"],))
            return None
        return record


def lift_user_restriction(username: str, db_path: Optional[str] = None) -> bool:
    """Lift a temporary restriction for a user."""
    with db_session(db_path) as conn:
        cur = conn.execute(
            "UPDATE restricted_users SET is_active = 0 WHERE username = ? AND is_active = 1",
            (username,),
        )
        return cur.rowcount > 0


def count_recent_malicious_by_ip(ip_address: str, minutes: int = 10, db_path: Optional[str] = None) -> int:
    """Count malicious detections from an IP within the last N minutes."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")
    with db_session(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM api_logs WHERE ip_address = ? AND is_malicious = 1 AND timestamp >= ?",
            (ip_address, cutoff),
        ).fetchone()
        return int(row["cnt"]) if row else 0


def get_dashboard_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Compute summary statistics and chart series for the dashboard."""
    with db_session(db_path) as conn:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total_requests,
                SUM(CASE WHEN is_malicious = 0 THEN 1 ELSE 0 END) AS safe_requests,
                SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_requests,
                SUM(CASE WHEN action_taken IN ('Blocked', 'Rate-Limited', 'IP-Blocked', 'Rejected') THEN 1 ELSE 0 END) AS blocked_requests,
                AVG(latency_ms) AS avg_latency
            FROM api_logs
            """
        ).fetchone()

        blocked_ip_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM blocked_ips WHERE is_active = 1"
        ).fetchone()["cnt"]

        open_alerts_cnt = conn.execute(
            "SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'Open'"
        ).fetchone()["cnt"]

        attack_dist_rows = conn.execute(
            """
            SELECT predicted_label, COUNT(*) AS cnt
            FROM api_logs
            GROUP BY predicted_label
            ORDER BY cnt DESC
            """
        ).fetchall()

        # Recent timeline grouped by minute (last 20 buckets)
        timeline_rows = conn.execute(
            """
            SELECT
                substr(timestamp, 1, 16) AS bucket,
                SUM(CASE WHEN is_malicious = 0 THEN 1 ELSE 0 END) AS safe_cnt,
                SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_cnt
            FROM api_logs
            GROUP BY bucket
            ORDER BY bucket DESC
            LIMIT 20
            """
        ).fetchall()
        timeline = [dict(r) for r in reversed(timeline_rows)]

        severity_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
        ).fetchall()

    return {
        "total_requests": int(totals["total_requests"] or 0),
        "safe_requests": int(totals["safe_requests"] or 0),
        "malicious_requests": int(totals["malicious_requests"] or 0),
        "blocked_requests": int(totals["blocked_requests"] or 0),
        "avg_latency_ms": round(float(totals["avg_latency"] or 0.0), 2),
        "active_blocked_ips": int(blocked_ip_cnt or 0),
        "open_alerts": int(open_alerts_cnt or 0),
        "attack_distribution": [dict(r) for r in attack_dist_rows],
        "timeline": timeline,
        "severity_distribution": [dict(r) for r in severity_rows],
    }


def get_recent_logs(
    limit: int = 100,
    label_filter: Optional[str] = None,
    ip_filter: Optional[str] = None,
    malicious_only: bool = False,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Query recent API traffic logs with optional filters."""
    clauses = []
    params: List[Any] = []
    if label_filter and label_filter != "All":
        clauses.append("predicted_label = ?")
        params.append(label_filter)
    if ip_filter:
        clauses.append("ip_address LIKE ?")
        params.append(f"%{ip_filter.strip()}%")
    if malicious_only:
        clauses.append("is_malicious = 1")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)

    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM api_logs {where_sql} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def get_blocked_ips(include_inactive: bool = False, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve blocked IP records."""
    sql = "SELECT * FROM blocked_ips"
    if not include_inactive:
        sql += " WHERE is_active = 1"
    sql += " ORDER BY id DESC"
    with db_session(db_path) as conn:
        return [dict(r) for r in conn.execute(sql).fetchall()]


def get_restricted_users(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve currently active restricted user records."""
    now = utc_now_iso()
    with db_session(db_path) as conn:
        conn.execute("UPDATE restricted_users SET is_active = 0 WHERE expires_at <= ? AND is_active = 1", (now,))
        rows = conn.execute(
            "SELECT * FROM restricted_users WHERE is_active = 1 ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def get_alerts(status_filter: Optional[str] = None, severity_filter: Optional[str] = None, limit: int = 100, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Retrieve security alerts."""
    clauses = []
    params: List[Any] = []
    if status_filter and status_filter != "All":
        clauses.append("status = ?")
        params.append(status_filter)
    if severity_filter and severity_filter != "All":
        clauses.append("severity = ?")
        params.append(severity_filter)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM alerts {where_sql} ORDER BY id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


def update_alert_status(alert_id: int, status: str, db_path: Optional[str] = None) -> bool:
    """Update an alert's status (Open, Acknowledged, Resolved)."""
    if status not in ("Open", "Acknowledged", "Resolved"):
        return False
    with db_session(db_path) as conn:
        cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
        return cur.rowcount > 0


def generate_security_report(period: str = "daily", db_path: Optional[str] = None) -> Dict[str, Any]:
    """Generate a daily (24h) or weekly (7d) security summary report."""
    days = 7 if period == "weekly" else 1
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with db_session(db_path) as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total_requests,
                SUM(CASE WHEN is_malicious = 0 THEN 1 ELSE 0 END) AS safe_requests,
                SUM(CASE WHEN is_malicious = 1 THEN 1 ELSE 0 END) AS malicious_requests,
                SUM(CASE WHEN action_taken != 'Allowed' THEN 1 ELSE 0 END) AS blocked_or_restricted,
                AVG(confidence_score) AS avg_confidence
            FROM api_logs
            WHERE timestamp >= ?
            """,
            (cutoff,),
        ).fetchone()

        by_type = conn.execute(
            """
            SELECT predicted_label, COUNT(*) AS count, AVG(confidence_score) AS avg_confidence
            FROM api_logs
            WHERE timestamp >= ? AND is_malicious = 1
            GROUP BY predicted_label
            ORDER BY count DESC
            """,
            (cutoff,),
        ).fetchall()

        top_ips = conn.execute(
            """
            SELECT ip_address, COUNT(*) AS attack_count, MAX(timestamp) AS last_seen
            FROM api_logs
            WHERE timestamp >= ? AND is_malicious = 1
            GROUP BY ip_address
            ORDER BY attack_count DESC
            LIMIT 10
            """,
            (cutoff,),
        ).fetchall()

        top_endpoints = conn.execute(
            """
            SELECT endpoint, COUNT(*) AS attack_count
            FROM api_logs
            WHERE timestamp >= ? AND is_malicious = 1
            GROUP BY endpoint
            ORDER BY attack_count DESC
            LIMIT 10
            """,
            (cutoff,),
        ).fetchall()

        alert_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM alerts WHERE timestamp >= ?",
            (cutoff,),
        ).fetchone()["cnt"]

    return {
        "period": "Weekly (Last 7 Days)" if days == 7 else "Daily (Last 24 Hours)",
        "generated_at": utc_now_iso(),
        "since": cutoff,
        "total_requests": int(summary["total_requests"] or 0),
        "safe_requests": int(summary["safe_requests"] or 0),
        "malicious_requests": int(summary["malicious_requests"] or 0),
        "blocked_or_restricted": int(summary["blocked_or_restricted"] or 0),
        "avg_confidence": round(float(summary["avg_confidence"] or 0.0), 2),
        "alerts_generated": int(alert_count or 0),
        "attacks_by_type": [
            {
                "attack_type": r["predicted_label"],
                "count": int(r["count"]),
                "avg_confidence": round(float(r["avg_confidence"] or 0.0), 2),
            }
            for r in by_type
        ],
        "top_attacker_ips": [dict(r) for r in top_ips],
        "top_targeted_endpoints": [dict(r) for r in top_endpoints],
    }
