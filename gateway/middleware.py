"""API Gateway middleware implementing traffic monitoring, rate limiting, JWT checks, and AI protection."""

import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Any, Deque, Dict, Optional, Tuple

import jwt
from flask import Flask, Request, g, jsonify, request

from config import Config
from database.db import (
    block_ip,
    count_recent_malicious_by_ip,
    create_alert,
    is_ip_blocked,
    is_user_restricted,
    log_api_request,
    restrict_user,
)
from ml.detector import get_detector


class TrafficRateTracker:
    """Thread-safe sliding-window tracker for per-IP request rates and auth failures."""

    def __init__(self, window_seconds: int = Config.RATE_LIMIT_WINDOW_SECONDS):
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._requests: Dict[str, Deque[float]] = defaultdict(deque)
        self._auth_failures: Dict[str, Deque[float]] = defaultdict(deque)

    def _prune(self, dq: Deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()

    def record_request(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            dq = self._requests[ip]
            self._prune(dq, now)
            dq.append(now)
            return len(dq)

    def get_request_rate(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            dq = self._requests[ip]
            self._prune(dq, now)
            return len(dq)

    def record_auth_failure(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            dq = self._auth_failures[ip]
            self._prune(dq, now)
            dq.append(now)
            return len(dq)

    def get_auth_failures(self, ip: str) -> int:
        now = time.time()
        with self._lock:
            dq = self._auth_failures[ip]
            self._prune(dq, now)
            return len(dq)

    def clear_ip(self, ip: str) -> None:
        with self._lock:
            self._requests.pop(ip, None)
            self._auth_failures.pop(ip, None)

    def clear_all(self) -> None:
        with self._lock:
            self._requests.clear()
            self._auth_failures.clear()


rate_tracker = TrafficRateTracker()


def resolve_client_ip(req: Request) -> str:
    """Resolve client IP, allowing X-Simulated-Client-IP only from local loopback for safe simulation."""
    remote = req.remote_addr or "127.0.0.1"
    if remote in ("127.0.0.1", "::1", "localhost"):
        sim_ip = req.headers.get("X-Simulated-Client-IP", "").strip()
        if sim_ip and len(sim_ip) <= 45:
            return sim_ip
    return remote


def create_jwt_token(username: str, role: str) -> str:
    """Generate a signed JWT token for API authentication."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=Config.JWT_EXPIRATION_MINUTES),
    }
    return jwt.encode(payload, Config.JWT_SECRET_KEY, algorithm=Config.JWT_ALGORITHM)


def decode_jwt_token(token: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Verify and decode a JWT token, returning (payload, error_reason)."""
    try:
        payload = jwt.decode(
            token, Config.JWT_SECRET_KEY, algorithms=[Config.JWT_ALGORITHM]
        )
        return payload, None
    except jwt.ExpiredSignatureError:
        return None, "Token expired"
    except jwt.InvalidTokenError as exc:
        return None, f"Invalid token: {exc}"


def jwt_required(fn):
    """Decorator enforcing valid JWT authentication on protected API endpoints."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            client_ip = getattr(g, "client_ip", resolve_client_ip(request))
            rate_tracker.record_auth_failure(client_ip)
            return jsonify({"error": "Missing or malformed Authorization Bearer token"}), 401

        token = auth_header.split(" ", 1)[1].strip()
        payload, err = decode_jwt_token(token)
        if err or not payload:
            client_ip = getattr(g, "client_ip", resolve_client_ip(request))
            failures = rate_tracker.record_auth_failure(client_ip)
            if failures >= Config.AUTH_BRUTE_FORCE_THRESHOLD:
                create_alert(
                    attack_type="Brute Force Attack",
                    severity="High",
                    ip_address=client_ip,
                    endpoint=request.path,
                    confidence_score=90.0,
                    description=f"Repeated invalid/tampered JWT attempts ({failures} in window): {err}",
                )
            return jsonify({"error": f"Authentication failed: {err}"}), 401

        g.jwt_user = payload
        return fn(*args, **kwargs)

    return wrapper


def _is_gateway_monitored(path: str) -> bool:
    if any(path.startswith(prefix) for prefix in Config.GATEWAY_EXEMPT_PREFIXES):
        return False
    return any(path.startswith(prefix) for prefix in Config.PROTECTED_API_PREFIXES)


def _extract_username_hint(req: Request) -> Optional[str]:
    auth_header = req.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        payload, _ = decode_jwt_token(auth_header.split(" ", 1)[1].strip())
        if payload and payload.get("sub"):
            return str(payload["sub"])
    if req.is_json:
        body = req.get_json(silent=True) or {}
        if isinstance(body, dict) and body.get("username"):
            return str(body["username"])[:64]
    return None


def _maybe_auto_block_ip(ip: str, attack_type: str, confidence: float, endpoint: str, log_id: int) -> bool:
    recent_violations = count_recent_malicious_by_ip(ip, minutes=10)
    if recent_violations >= Config.AUTO_BLOCK_VIOLATION_THRESHOLD:
        block_ip(
            ip_address=ip,
            reason=f"Auto-blocked after {recent_violations} malicious detections (latest: {attack_type})",
            attack_type=attack_type,
            blocked_by="AI-Gateway",
            duration_minutes=Config.AUTO_BLOCK_DURATION_MINUTES,
        )
        create_alert(
            attack_type=attack_type,
            severity="Critical",
            ip_address=ip,
            endpoint=endpoint,
            confidence_score=confidence,
            description=f"IP {ip} automatically blocked for {Config.AUTO_BLOCK_DURATION_MINUTES}m after {recent_violations} malicious requests.",
            log_id=log_id,
        )
        return True
    return False


def register_gateway_middleware(app: Flask) -> None:
    """Attach API gateway before_request and after_request hooks to the Flask app."""

    @app.before_request
    def gateway_inspect_request():
        if not _is_gateway_monitored(request.path):
            return None

        g.req_start_time = time.perf_counter()
        g.gateway_logged = False
        client_ip = resolve_client_ip(request)
        g.client_ip = client_ip
        username = _extract_username_hint(request)
        g.username_hint = username

        raw_query = request.query_string.decode("utf-8", errors="replace")
        raw_payload = request.get_data(as_text=True) or ""
        headers_dict = dict(request.headers)

        # 1. Check IP Blocklist
        blocked_rec = is_ip_blocked(client_ip)
        if blocked_rec:
            latency = (time.perf_counter() - g.req_start_time) * 1000.0
            log_id = log_api_request(
                ip_address=client_ip,
                method=request.method,
                url=request.full_path.rstrip("?"),
                endpoint=request.path,
                headers=headers_dict,
                response_code=403,
                latency_ms=latency,
                predicted_label=blocked_rec.get("attack_type", "Blocked IP"),
                confidence_score=100.0,
                anomaly_score=1.0,
                is_malicious=True,
                action_taken="IP-Blocked",
                username=username,
                query_params=raw_query,
                payload_preview=raw_payload,
                detection_details={"reason": blocked_rec.get("reason")},
            )
            g.gateway_logged = True
            return jsonify({
                "status": "blocked",
                "error": "Access denied: Your IP address is currently blocked by API Gateway.",
                "reason": blocked_rec.get("reason"),
                "log_id": log_id,
            }), 403

        # 2. Check Temporary User Restriction
        restricted_rec = is_user_restricted(username) if username else None
        if restricted_rec:
            latency = (time.perf_counter() - g.req_start_time) * 1000.0
            log_api_request(
                ip_address=client_ip,
                method=request.method,
                url=request.full_path.rstrip("?"),
                endpoint=request.path,
                headers=headers_dict,
                response_code=403,
                latency_ms=latency,
                predicted_label="Suspicious Activity",
                confidence_score=95.0,
                anomaly_score=0.85,
                is_malicious=True,
                action_taken="Rejected",
                username=username,
                query_params=raw_query,
                payload_preview=raw_payload,
                detection_details={"reason": restricted_rec.get("reason")},
            )
            g.gateway_logged = True
            return jsonify({
                "status": "restricted",
                "error": "Account temporarily restricted due to suspicious activity.",
                "expires_at": restricted_rec.get("expires_at"),
            }), 403

        # 3. Rate Limiting & Traffic Telemetry
        req_rate = rate_tracker.record_request(client_ip)
        auth_failures = rate_tracker.get_auth_failures(client_ip)

        request_data = {
            "method": request.method,
            "url": request.full_path.rstrip("?"),
            "endpoint": request.path,
            "query_params": raw_query,
            "payload": raw_payload,
            "headers": headers_dict,
            "requests_per_min": req_rate,
            "failed_auth_count": auth_failures,
        }

        detector = get_detector()
        prediction = detector.predict(request_data)
        g.ai_prediction = prediction

        # Enforce hard Rate Limit
        if req_rate > Config.RATE_LIMIT_MAX_REQUESTS:
            latency = (time.perf_counter() - g.req_start_time) * 1000.0
            attack_label = "Brute Force Attack" if "/auth" in request.path else "API Abuse"
            conf = max(prediction["confidence_score"], 88.0)
            log_id = log_api_request(
                ip_address=client_ip,
                method=request.method,
                url=request.full_path.rstrip("?"),
                endpoint=request.path,
                headers=headers_dict,
                response_code=429,
                latency_ms=latency,
                predicted_label=attack_label,
                confidence_score=conf,
                anomaly_score=prediction["anomaly_score"],
                is_malicious=True,
                action_taken="Rate-Limited",
                username=username,
                query_params=raw_query,
                payload_preview=raw_payload,
                detection_details=prediction,
            )
            g.gateway_logged = True
            create_alert(
                attack_type=attack_label,
                severity="High",
                ip_address=client_ip,
                endpoint=request.path,
                confidence_score=conf,
                description=f"Rate limit exceeded ({req_rate}/{Config.RATE_LIMIT_MAX_REQUESTS} req/min) on {request.path}.",
                log_id=log_id,
            )
            _maybe_auto_block_ip(client_ip, attack_label, conf, request.path, log_id)
            return jsonify({
                "status": "rate_limited",
                "error": "Too many requests. Rate limit enforced by AI API Gateway.",
                "attack_type": attack_label,
                "confidence_score": conf,
                "advisory_note": detector.ADVISORY_NOTE,
            }), 429

        # Enforce Brute Force threshold on auth endpoints
        if "/auth" in request.path and auth_failures >= Config.AUTH_BRUTE_FORCE_THRESHOLD:
            latency = (time.perf_counter() - g.req_start_time) * 1000.0
            conf = max(prediction["confidence_score"], 91.0)
            log_id = log_api_request(
                ip_address=client_ip,
                method=request.method,
                url=request.full_path.rstrip("?"),
                endpoint=request.path,
                headers=headers_dict,
                response_code=429,
                latency_ms=latency,
                predicted_label="Brute Force Attack",
                confidence_score=conf,
                anomaly_score=prediction["anomaly_score"],
                is_malicious=True,
                action_taken="Blocked",
                username=username,
                query_params=raw_query,
                payload_preview=raw_payload,
                detection_details=prediction,
            )
            g.gateway_logged = True
            create_alert(
                attack_type="Brute Force Attack",
                severity="High",
                ip_address=client_ip,
                endpoint=request.path,
                confidence_score=conf,
                description=f"Brute force protection triggered ({auth_failures} failed auth attempts in 60s).",
                log_id=log_id,
            )
            if username:
                restrict_user(username, "Temporary restriction after repeated failed login attempts")
            _maybe_auto_block_ip(client_ip, "Brute Force Attack", conf, request.path, log_id)
            return jsonify({
                "status": "blocked",
                "error": "Brute force protection triggered. Access temporarily blocked.",
                "attack_type": "Brute Force Attack",
                "confidence_score": conf,
                "advisory_note": detector.ADVISORY_NOTE,
            }), 429

        # 4. AI-Based Attack Blocking
        if prediction["is_malicious"] and prediction["confidence_score"] >= Config.BLOCK_CONFIDENCE_THRESHOLD * 100:
            latency = (time.perf_counter() - g.req_start_time) * 1000.0
            is_rate_or_brute = prediction["predicted_label"] in ("API Abuse", "Brute Force Attack")
            http_status = 429 if is_rate_or_brute else 403
            action_name = "Rate-Limited" if prediction["predicted_label"] == "API Abuse" else "Blocked"
            log_id = log_api_request(
                ip_address=client_ip,
                method=request.method,
                url=request.full_path.rstrip("?"),
                endpoint=request.path,
                headers=headers_dict,
                response_code=http_status,
                latency_ms=latency,
                predicted_label=prediction["predicted_label"],
                confidence_score=prediction["confidence_score"],
                anomaly_score=prediction["anomaly_score"],
                is_malicious=True,
                action_taken=action_name,
                username=username,
                query_params=raw_query,
                payload_preview=raw_payload,
                detection_details=prediction,
            )
            g.gateway_logged = True
            create_alert(
                attack_type=prediction["predicted_label"],
                severity=prediction["severity"],
                ip_address=client_ip,
                endpoint=request.path,
                confidence_score=prediction["confidence_score"],
                description=(
                    f"AI Gateway blocked suspected {prediction['predicted_label']} "
                    f"(confidence {prediction['confidence_score']}%) from {client_ip}."
                ),
                log_id=log_id,
            )
            if username:
                restrict_user(username, f"Suspected {prediction['predicted_label']} detected")
            auto_blocked = _maybe_auto_block_ip(
                client_ip,
                prediction["predicted_label"],
                prediction["confidence_score"],
                request.path,
                log_id,
            )
            return jsonify({
                "status": "rate_limited" if http_status == 429 else "blocked",
                "error": f"Request blocked by AI Security Gateway: suspected {prediction['predicted_label']}.",
                "predicted_label": prediction["predicted_label"],
                "confidence_score": prediction["confidence_score"],
                "ip_auto_blocked": auto_blocked,
                "advisory_note": detector.ADVISORY_NOTE,
                "log_id": log_id,
            }), http_status

        return None

    @app.after_request
    def gateway_log_response(response):
        if not _is_gateway_monitored(request.path):
            return response
        if getattr(g, "gateway_logged", False):
            return response

        start = getattr(g, "req_start_time", time.perf_counter())
        latency = (time.perf_counter() - start) * 1000.0
        client_ip = getattr(g, "client_ip", resolve_client_ip(request))
        username = getattr(g, "jwt_user", {}).get("sub") if hasattr(g, "jwt_user") else getattr(g, "username_hint", None)
        prediction = getattr(
            g,
            "ai_prediction",
            {
                "predicted_label": "Normal Traffic",
                "confidence_score": 95.0,
                "anomaly_score": 0.1,
                "is_malicious": False,
                "severity": "Info",
            },
        )

        is_mal = bool(prediction.get("is_malicious", False))
        action_taken = "Allowed"
        if response.status_code in (401, 403):
            action_taken = "Rejected"
        elif is_mal:
            action_taken = "Flagged"

        raw_query = request.query_string.decode("utf-8", errors="replace")
        raw_payload = request.get_data(as_text=True) or ""

        log_id = log_api_request(
            ip_address=client_ip,
            method=request.method,
            url=request.full_path.rstrip("?"),
            endpoint=request.path,
            headers=dict(request.headers),
            response_code=response.status_code,
            latency_ms=latency,
            predicted_label=prediction["predicted_label"],
            confidence_score=prediction["confidence_score"],
            anomaly_score=prediction["anomaly_score"],
            is_malicious=is_mal,
            action_taken=action_taken,
            username=username,
            query_params=raw_query,
            payload_preview=raw_payload,
            detection_details=prediction,
        )

        # Generate alert for medium-confidence flagged requests that were forwarded
        if is_mal and prediction["confidence_score"] >= Config.ALERT_CONFIDENCE_THRESHOLD * 100:
            create_alert(
                attack_type=prediction["predicted_label"],
                severity=prediction.get("severity", "Low"),
                ip_address=client_ip,
                endpoint=request.path,
                confidence_score=prediction["confidence_score"],
                description=(
                    f"Suspicious {prediction['predicted_label']} indicator "
                    f"(confidence {prediction['confidence_score']}%) monitored on {request.path}."
                ),
                log_id=log_id,
            )

        return response
