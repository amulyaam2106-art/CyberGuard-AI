"""Safe, local-only simulated API traffic and attack generator for demonstration & testing.

SECURITY NOTE: This module strictly targets local loopback (Flask test client or http://127.0.0.1 / localhost)
and must never be used against external systems.
"""

import argparse
from typing import Any, Dict, List
from urllib.parse import urlparse

import requests

SAFE_SCENARIOS: Dict[str, List[Dict[str, Any]]] = {
    "normal": [
        {
            "name": "Normal Product Listing",
            "method": "GET",
            "path": "/api/v1/products?category=security",
            "ip": "10.10.1.15",
            "headers": {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
        },
        {
            "name": "Normal Search Query",
            "method": "GET",
            "path": "/api/v1/search?q=Firewall",
            "ip": "10.10.1.22",
            "headers": {"User-Agent": "PostmanRuntime/7.42.0"},
        },
    ],
    "sqli": [
        {
            "name": "SQL Injection Union Select",
            "method": "GET",
            "path": "/api/v1/search?q=' UNION SELECT username, password FROM users --",
            "ip": "192.168.99.45",
            "headers": {"User-Agent": "sqlmap/1.8"},
        },
        {
            "name": "SQL Injection Auth Bypass",
            "method": "POST",
            "path": "/api/auth/login",
            "ip": "192.168.99.46",
            "json": {"username": "admin' OR '1'='1' --", "password": "anything"},
            "headers": {"User-Agent": "python-requests/2.32.3"},
        },
    ],
    "xss": [
        {
            "name": "XSS Script Tag Probe",
            "method": "GET",
            "path": "/api/v1/search?q=<script>alert('XSS')</script>",
            "ip": "172.16.40.18",
            "headers": {"User-Agent": "Mozilla/5.0"},
        },
        {
            "name": "XSS Image OnError Probe",
            "method": "GET",
            "path": "/api/v1/products?category=<img src=x onerror=alert(document.cookie)>",
            "ip": "172.16.40.19",
            "headers": {"User-Agent": "Mozilla/5.0"},
        },
    ],
    "bruteforce": [
        {
            "name": f"Simulated Brute Force Login Attempt #{i + 1}",
            "method": "POST",
            "path": "/api/auth/login",
            "ip": "203.0.113.77",
            "json": {"username": "admin", "password": f"wrong_pass_{i}"},
            "headers": {"User-Agent": "Hydra/9.5"},
        }
        for i in range(6)
    ],
    "abuse": [
        {
            "name": f"Simulated API Scraping Burst #{i + 1}",
            "method": "GET",
            "path": f"/api/v1/products?page={i + 1}&limit=500",
            "ip": "198.51.100.88",
            "headers": {"User-Agent": "Go-http-client/1.1"},
        }
        for i in range(42)
    ],
    "suspicious": [
        {
            "name": "Path Traversal Probe",
            "method": "GET",
            "path": "/api/v1/search?q=../../../../etc/passwd",
            "ip": "192.0.2.55",
            "headers": {"User-Agent": "Nikto/2.1.6"},
        },
        {
            "name": "JNDI Header/Query Probe",
            "method": "GET",
            "path": "/api/v1/search?q=${jndi:ldap://127.0.0.1/test}",
            "ip": "192.0.2.56",
            "headers": {"User-Agent": ""},
        },
    ],
}


def run_simulation_in_app(app, scenario: str = "all") -> List[Dict[str, Any]]:
    """Execute safe simulated scenarios through Flask's local test client."""
    keys = list(SAFE_SCENARIOS.keys()) if scenario == "all" else [scenario]
    results: List[Dict[str, Any]] = []

    with app.test_client() as client:
        for key in keys:
            for item in SAFE_SCENARIOS.get(key, []):
                headers = dict(item.get("headers") or {})
                headers["X-Simulated-Client-IP"] = item["ip"]
                kwargs: Dict[str, Any] = {"headers": headers}
                if "json" in item:
                    kwargs["json"] = item["json"]

                resp = client.open(item["path"], method=item["method"], **kwargs)
                body = resp.get_json(silent=True) or {}
                results.append({
                    "scenario": key,
                    "name": item["name"],
                    "ip": item["ip"],
                    "method": item["method"],
                    "path": item["path"],
                    "status_code": resp.status_code,
                    "gateway_status": body.get("status", "forwarded"),
                    "predicted_label": body.get("predicted_label", body.get("attack_type", "Allowed")),
                    "confidence_score": body.get("confidence_score"),
                })
    return results


def _validate_local_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(
            f"Safety block: Simulator only permits local loopback hosts, got '{parsed.hostname}'."
        )
    return base_url.rstrip("/")


def run_cli_simulation(base_url: str = "http://127.0.0.1:5000", scenario: str = "all") -> None:
    """Run simulated local HTTP traffic against a running local Flask server."""
    safe_base = _validate_local_url(base_url)
    keys = list(SAFE_SCENARIOS.keys()) if scenario == "all" else [scenario]
    print(f"Running safe local simulation ({scenario}) against {safe_base} ...")

    for key in keys:
        for item in SAFE_SCENARIOS.get(key, []):
            headers = dict(item.get("headers") or {})
            headers["X-Simulated-Client-IP"] = item["ip"]
            resp = requests.request(
                method=item["method"],
                url=f"{safe_base}{item['path']}",
                headers=headers,
                json=item.get("json"),
                timeout=5,
            )
            print(f"[{key.upper():10}] {item['name']:40} -> HTTP {resp.status_code}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Safe Local API Attack Simulator")
    parser.add_argument("--url", default="http://127.0.0.1:5000", help="Local server URL")
    parser.add_argument(
        "--scenario",
        default="all",
        choices=["all", "normal", "sqli", "xss", "bruteforce", "abuse", "suspicious"],
    )
    args = parser.parse_args()
    run_cli_simulation(base_url=args.url, scenario=args.scenario)
