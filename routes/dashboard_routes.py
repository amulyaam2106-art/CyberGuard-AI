"""Admin dashboard web views and JSON telemetry/management endpoints."""

import csv
import io
import os
import time

import psutil
from flask import Blueprint, Response, current_app, jsonify, redirect, render_template, request, session, url_for

from config import Config
from database.db import (
    block_ip,
    generate_security_report,
    get_alerts,
    get_blocked_ips,
    get_dashboard_stats,
    get_recent_logs,
    get_restricted_users,
    lift_user_restriction,
    unblock_ip,
    update_alert_status,
)
from gateway.middleware import rate_tracker
from ml.detector import get_detector
from routes.auth_routes import admin_login_required
from simulator.attack_simulator import run_simulation_in_app

dashboard_bp = Blueprint("dashboard", __name__)
APP_START_TIME = time.time()


@dashboard_bp.route("/")
@admin_login_required
def index():
    """Attack Statistics Dashboard (Main Overview)."""
    stats = get_dashboard_stats()
    detector = get_detector()
    return render_template(
        "dashboard.html",
        stats=stats,
        metrics=detector.metrics,
        advisory_note=detector.ADVISORY_NOTE,
        admin_user=session.get("admin_username", "admin"),
        active_page="dashboard",
    )


@dashboard_bp.route("/traffic")
@admin_login_required
def traffic_page():
    """API Traffic Monitoring Page."""
    return render_template(
        "traffic.html",
        admin_user=session.get("admin_username", "admin"),
        active_page="traffic",
    )


@dashboard_bp.route("/detection")
@admin_login_required
def detection_page():
    """AI Attack Detection & Simulator Console Page."""
    detector = get_detector()
    return render_template(
        "detection.html",
        metrics=detector.metrics,
        advisory_note=detector.ADVISORY_NOTE,
        admin_user=session.get("admin_username", "admin"),
        active_page="detection",
    )


@dashboard_bp.route("/blocked-ips")
@admin_login_required
def blocked_ips_page():
    """Blocked IP Management Page."""
    return render_template(
        "blocked_ips.html",
        admin_user=session.get("admin_username", "admin"),
        active_page="blocked_ips",
    )


@dashboard_bp.route("/alerts")
@admin_login_required
def alerts_page():
    """Security Alert Page."""
    return render_template(
        "alerts.html",
        admin_user=session.get("admin_username", "admin"),
        active_page="alerts",
    )


@dashboard_bp.route("/reports")
@admin_login_required
def reports_page():
    """Attack History and Security Reports Page."""
    return render_template(
        "reports.html",
        admin_user=session.get("admin_username", "admin"),
        active_page="reports",
    )


# ---------------------------------------------------------------------------
# Internal Dashboard Telemetry & Control APIs (Admin Session Protected)
# ---------------------------------------------------------------------------

@dashboard_bp.route("/api/dashboard/stats", methods=["GET"])
@admin_login_required
def api_stats():
    """Return live dashboard statistics + system performance metrics."""
    stats = get_dashboard_stats()
    process = psutil.Process(os.getpid())
    mem_mb = round(process.memory_info().rss / (1024 * 1024), 2)
    cpu_pct = psutil.cpu_percent(interval=None)
    uptime_sec = int(time.time() - APP_START_TIME)

    detector = get_detector()
    stats["system_performance"] = {
        "cpu_percent": cpu_pct,
        "memory_mb": mem_mb,
        "uptime_seconds": uptime_sec,
        "model_loaded": detector.rf_model is not None,
    }
    return jsonify(stats), 200


@dashboard_bp.route("/api/dashboard/traffic", methods=["GET"])
@admin_login_required
def api_traffic():
    """Return filtered recent API traffic logs."""
    limit = min(int(request.args.get("limit", 100)), 500)
    label = request.args.get("label", "All")
    ip = request.args.get("ip", "")
    malicious_only = request.args.get("malicious_only", "false").lower() == "true"
    logs = get_recent_logs(limit=limit, label_filter=label, ip_filter=ip, malicious_only=malicious_only)
    return jsonify({"logs": logs}), 200


@dashboard_bp.route("/api/dashboard/analyze", methods=["POST"])
@admin_login_required
def api_analyze_sample():
    """Interactive AI payload analyzer on the AI Attack Detection Page."""
    data = request.get_json(silent=True) or {}
    req_sample = {
        "method": data.get("method", "GET"),
        "url": data.get("url", "/api/v1/search"),
        "endpoint": str(data.get("url", "/api/v1/search")).split("?")[0],
        "query_params": data.get("query_params", ""),
        "payload": data.get("payload", ""),
        "headers": data.get("headers") or {"User-Agent": data.get("user_agent", "Mozilla/5.0")},
        "requests_per_min": float(data.get("requests_per_min", 1)),
        "failed_auth_count": float(data.get("failed_auth_count", 0)),
    }
    detector = get_detector()
    result = detector.predict(req_sample)
    return jsonify(result), 200


@dashboard_bp.route("/api/dashboard/retrain", methods=["POST"])
@admin_login_required
def api_retrain_models():
    """Retrain ML models from dataset and return updated metrics."""
    detector = get_detector()
    metrics = detector.reload(retrain=True)
    return jsonify({"message": "ML models retrained successfully", "metrics": metrics}), 200


@dashboard_bp.route("/api/dashboard/simulate", methods=["POST"])
@admin_login_required
def api_run_simulation():
    """Trigger safe simulated API traffic & attacks against local Flask endpoints."""
    data = request.get_json(silent=True) or {}
    scenario = str(data.get("scenario", "all"))
    if scenario not in ("all", "normal", "sqli", "xss", "bruteforce", "abuse", "suspicious"):
        return jsonify({"error": "Invalid simulation scenario"}), 400
    results = run_simulation_in_app(current_app, scenario=scenario)
    return jsonify({"count": len(results), "results": results}), 200


@dashboard_bp.route("/api/dashboard/blocked-ips", methods=["GET", "POST"])
@admin_login_required
def api_blocked_ips():
    """List or manually block an IP address."""
    if request.method == "GET":
        include_inactive = request.args.get("all", "false").lower() == "true"
        return jsonify({
            "blocked_ips": get_blocked_ips(include_inactive=include_inactive),
            "restricted_users": get_restricted_users(),
        }), 200

    data = request.get_json(silent=True) or {}
    ip_address = str(data.get("ip_address", "")).strip()
    reason = str(data.get("reason", "Manually blocked by administrator")).strip()
    attack_type = str(data.get("attack_type", "Manual Block")).strip()
    duration = data.get("duration_minutes")
    duration_val = int(duration) if duration not in (None, "", 0, "0") else None

    if not ip_address or len(ip_address) > 45:
        return jsonify({"error": "A valid IP address is required."}), 400

    block_ip(
        ip_address=ip_address,
        reason=reason,
        attack_type=attack_type,
        blocked_by=session.get("admin_username", "admin"),
        duration_minutes=duration_val,
    )
    return jsonify({"message": f"IP {ip_address} has been blocked."}), 201


@dashboard_bp.route("/api/dashboard/blocked-ips/unblock", methods=["POST"])
@admin_login_required
def api_unblock_ip():
    """Unblock an IP address and clear its rate-limit counters."""
    data = request.get_json(silent=True) or {}
    ip_address = str(data.get("ip_address", "")).strip()
    if not ip_address:
        return jsonify({"error": "ip_address is required"}), 400
    removed = unblock_ip(ip_address)
    rate_tracker.clear_ip(ip_address)
    return jsonify({"unblocked": removed, "ip_address": ip_address}), 200


@dashboard_bp.route("/api/dashboard/restricted-users/lift", methods=["POST"])
@admin_login_required
def api_lift_restriction():
    """Lift temporary restriction on a user account."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    if not username:
        return jsonify({"error": "username is required"}), 400
    lifted = lift_user_restriction(username)
    return jsonify({"lifted": lifted, "username": username}), 200


@dashboard_bp.route("/api/dashboard/alerts", methods=["GET"])
@admin_login_required
def api_list_alerts():
    """Retrieve security alerts."""
    status = request.args.get("status", "All")
    severity = request.args.get("severity", "All")
    alerts = get_alerts(status_filter=status, severity_filter=severity, limit=150)
    return jsonify({"alerts": alerts}), 200


@dashboard_bp.route("/api/dashboard/alerts/<int:alert_id>", methods=["PATCH"])
@admin_login_required
def api_update_alert(alert_id: int):
    """Acknowledge or resolve an alert."""
    data = request.get_json(silent=True) or {}
    status = str(data.get("status", "")).strip()
    if not update_alert_status(alert_id, status):
        return jsonify({"error": "Alert not found or invalid status"}), 400
    return jsonify({"message": f"Alert #{alert_id} updated to {status}"}), 200


@dashboard_bp.route("/api/dashboard/reports", methods=["GET"])
@admin_login_required
def api_reports():
    """Generate daily or weekly security report plus attack history logs."""
    period = request.args.get("period", "daily")
    if period not in ("daily", "weekly"):
        period = "daily"
    report = generate_security_report(period=period)
    history = get_recent_logs(limit=150, malicious_only=True)
    return jsonify({"report": report, "attack_history": history}), 200


@dashboard_bp.route("/api/dashboard/reports/export", methods=["GET"])
@admin_login_required
def api_export_reports_csv():
    """Download attack history as CSV."""
    logs = get_recent_logs(limit=500, malicious_only=True)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Timestamp", "IP Address", "Method", "URL", "Response Code",
        "Predicted Label", "Confidence (%)", "Anomaly Score", "Action Taken"
    ])
    for row in logs:
        writer.writerow([
            row["id"],
            row["timestamp"],
            row["ip_address"],
            row["method"],
            row["url"],
            row["response_code"],
            row["predicted_label"],
            row["confidence_score"],
            row["anomaly_score"],
            row["action_taken"],
        ])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=api_attack_history_report.csv"},
    )
