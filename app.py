"""Main Flask application entry point for AI-Based API Attack Detection and Protection System."""

import os

from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

from config import Config
from database.db import init_db
from gateway.middleware import register_gateway_middleware
from ml.detector import get_detector
from routes.auth_routes import auth_bp
from routes.dashboard_routes import dashboard_bp
from routes.protected_api_routes import protected_api_bp


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application, database, ML models, and gateway."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
        if "DATABASE_PATH" in test_config:
            Config.DATABASE_PATH = test_config["DATABASE_PATH"]
        if "MODEL_DIR" in test_config:
            Config.MODEL_DIR = test_config["MODEL_DIR"]
        if "SECRET_KEY" in test_config:
            Config.SECRET_KEY = test_config["SECRET_KEY"]
        if "JWT_SECRET_KEY" in test_config:
            Config.JWT_SECRET_KEY = test_config["JWT_SECRET_KEY"]

    # Enforce required secrets and admin credentials outside testing
    Config.validate_required_env(is_testing=bool(app.config.get("TESTING")))

    # Ensure debug is always disabled in production
    app.debug = False

    # Respect X-Forwarded-For / X-Forwarded-Proto headers from Render's reverse proxy
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    model_dir = app.config.get("MODEL_DIR") or Config.MODEL_DIR
    db_path = app.config.get("DATABASE_PATH") or Config.DATABASE_PATH
    os.makedirs(model_dir, exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)

    # Initialize SQLite schema & environment-configured admin user
    init_db(db_path)

    # Pre-load (or train if missing) ML ensemble detector
    get_detector(model_dir)

    # Register API Gateway middleware
    register_gateway_middleware(app)

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(protected_api_bp)
    app.register_blueprint(dashboard_bp)

    @app.route("/health", methods=["GET"])
    def health_check():
        return jsonify({"status": "healthy", "service": "CyberGuard AI API Gateway"}), 200

    # Clear JSON error handling for API routes
    @app.errorhandler(400)
    def handle_400(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Bad Request", "details": str(err)}), 400
        return f"Bad Request: {err}", 400

    @app.errorhandler(404)
    def handle_404(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found"}), 404
        return "Page not found", 404

    @app.errorhandler(405)
    def handle_405(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "HTTP method not allowed"}), 405
        return "Method Not Allowed", 405

    @app.errorhandler(500)
    def handle_500(err):
        if request.path.startswith("/api/"):
            payload = {"error": "Internal server error"}
            if app.debug or app.testing:
                payload["details"] = str(err)
            return jsonify(payload), 500
        return "Internal Server Error", 500

    return app


if __name__ == "__main__":
    application = create_app()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() in ("1", "true", "yes")
    application.run(host=host, port=port, debug=debug_mode)
