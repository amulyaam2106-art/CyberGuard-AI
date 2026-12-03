"""Authentication routes for Admin Dashboard login and protected API JWT issuance."""

from functools import wraps

from flask import Blueprint, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from database.db import get_user_by_username
from gateway.middleware import create_jwt_token, jwt_required, rate_tracker, resolve_client_ip

auth_bp = Blueprint("auth", __name__)


def admin_login_required(fn):
    """Protect dashboard HTML and telemetry routes with authenticated admin session."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            if request.path.startswith("/api/dashboard/"):
                return jsonify({"error": "Administrator authentication required"}), 401
            return redirect(url_for("auth.admin_login"))
        return fn(*args, **kwargs)

    return wrapper


@auth_bp.route("/login", methods=["GET", "POST"])
def admin_login():
    """Admin Login Page & handler."""
    if session.get("admin_logged_in"):
        return redirect(url_for("dashboard.index"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = get_user_by_username(username)
        if not user or user.get("role") != "admin" or not check_password_hash(user["password_hash"], password):
            error = "Invalid administrator username or password."
        else:
            session.permanent = True
            session["admin_logged_in"] = True
            session["admin_username"] = user["username"]
            return redirect(url_for("dashboard.index"))

    return render_template("login.html", error=error)


@auth_bp.route("/logout")
def admin_logout():
    """Log out administrator session."""
    session.clear()
    return redirect(url_for("auth.admin_login"))


@auth_bp.route("/api/auth/login", methods=["POST"])
def api_token_login():
    """Protected API authentication endpoint issuing JWT tokens (monitored for brute force)."""
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    client_ip = getattr(g, "client_ip", resolve_client_ip(request))

    if not username or not password:
        rate_tracker.record_auth_failure(client_ip)
        return jsonify({"error": "Username and password are required"}), 400

    user = get_user_by_username(username)
    if not user or not check_password_hash(user["password_hash"], password):
        failures = rate_tracker.record_auth_failure(client_ip)
        return jsonify({
            "error": "Invalid credentials",
            "failed_attempts_in_window": failures,
        }), 401

    token = create_jwt_token(user["username"], user["role"])
    return jsonify({
        "message": "Authentication successful",
        "access_token": token,
        "token_type": "Bearer",
        "user": {"username": user["username"], "role": user["role"]},
    }), 200


@auth_bp.route("/api/auth/verify", methods=["GET"])
@jwt_required
def api_token_verify():
    """Verify a Bearer JWT token."""
    return jsonify({
        "valid": True,
        "user": g.jwt_user.get("sub"),
        "role": g.jwt_user.get("role"),
    }), 200
