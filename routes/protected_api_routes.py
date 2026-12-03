"""Sample protected business API endpoints monitored by the AI Security Gateway."""

from flask import Blueprint, g, jsonify, request

from gateway.middleware import jwt_required

protected_api_bp = Blueprint("protected_api", __name__, url_prefix="/api/v1")

SAMPLE_PRODUCTS = [
    {"id": 101, "name": "Enterprise Firewall Appliance", "category": "security", "price": 1299.0},
    {"id": 102, "name": "Hardware Security Key", "category": "security", "price": 59.0},
    {"id": 103, "name": "Cloud Telemetry Sensor", "category": "electronics", "price": 249.0},
    {"id": 104, "name": "Zero-Trust Gateway License", "category": "software", "price": 499.0},
]

SAMPLE_ORDERS = [
    {"order_id": "ORD-9001", "product_id": 101, "quantity": 1, "status": "shipped"},
    {"order_id": "ORD-9002", "product_id": 102, "quantity": 4, "status": "processing"},
]


@protected_api_bp.route("/products", methods=["GET"])
def list_products():
    """Publicly readable product catalog API guarded by AI Gateway."""
    category = request.args.get("category", "").strip().lower()
    items = SAMPLE_PRODUCTS
    if category:
        items = [p for p in SAMPLE_PRODUCTS if p["category"] == category]
    return jsonify({"count": len(items), "products": items}), 200


@protected_api_bp.route("/search", methods=["GET"])
def search_items():
    """Search API endpoint guarded against SQLi, XSS, and traversal."""
    query = request.args.get("q", "").strip()
    if len(query) > 120:
        return jsonify({"error": "Search query exceeds maximum allowed length (120 chars)."}), 400
    matches = [p for p in SAMPLE_PRODUCTS if query.lower() in p["name"].lower()] if query else SAMPLE_PRODUCTS
    return jsonify({"query": query, "results": matches}), 200


@protected_api_bp.route("/users", methods=["GET"])
@jwt_required
def list_users():
    """JWT-protected users listing endpoint."""
    return jsonify({
        "requested_by": g.jwt_user.get("sub"),
        "users": [
            {"username": "admin", "role": "admin"},
            {"username": "apiuser", "role": "user"},
        ],
    }), 200


@protected_api_bp.route("/orders", methods=["GET", "POST"])
@jwt_required
def manage_orders():
    """JWT-protected order management endpoint with input validation."""
    if request.method == "GET":
        return jsonify({"orders": SAMPLE_ORDERS}), 200

    body = request.get_json(silent=True) or {}
    product_id = body.get("product_id")
    quantity = body.get("quantity")
    if not isinstance(product_id, int) or not isinstance(quantity, int) or quantity < 1 or quantity > 100:
        return jsonify({"error": "Invalid input: integer product_id and quantity (1..100) required."}), 400

    new_order = {
        "order_id": f"ORD-{9003 + len(SAMPLE_ORDERS)}",
        "product_id": product_id,
        "quantity": quantity,
        "created_by": g.jwt_user.get("sub"),
        "status": "created",
    }
    return jsonify({"message": "Order created", "order": new_order}), 201


@protected_api_bp.route("/profile", methods=["GET", "PUT"])
@jwt_required
def user_profile():
    """JWT-protected profile endpoint."""
    if request.method == "GET":
        return jsonify({
            "username": g.jwt_user.get("sub"),
            "role": g.jwt_user.get("role"),
            "timezone": "UTC",
        }), 200

    body = request.get_json(silent=True) or {}
    display_name = str(body.get("display_name", "")).strip()
    if not display_name or len(display_name) > 60:
        return jsonify({"error": "Valid display_name (1-60 chars) is required."}), 400
    return jsonify({"message": "Profile updated", "display_name": display_name}), 200
