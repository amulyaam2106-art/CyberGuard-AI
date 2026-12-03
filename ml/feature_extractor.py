"""Feature extraction engine converting HTTP/API requests into ML feature vectors."""

import math
import re
from collections import Counter
from typing import Any, Dict, List
from urllib.parse import unquote

FEATURE_COLUMNS: List[str] = [
    "url_length",
    "payload_length",
    "query_length",
    "special_char_ratio",
    "sqli_keyword_count",
    "xss_pattern_count",
    "path_traversal_count",
    "entropy",
    "digit_ratio",
    "uppercase_ratio",
    "method_risk",
    "is_auth_endpoint",
    "has_auth_header",
    "header_anomaly_score",
    "requests_per_min",
    "failed_auth_count",
    "path_depth",
]

ATTACK_CLASSES: List[str] = [
    "Normal Traffic",
    "SQL Injection",
    "XSS Attack",
    "Brute Force Attack",
    "API Abuse",
    "Suspicious Activity",
]

SQLI_PATTERNS = [
    r"\bunion\s+(all\s+)?select\b",
    r"\bor\s+1\s*=\s*1\b",
    r"\band\s+1\s*=\s*1\b",
    r"'\s*or\s*'?\d+'?\s*=\s*'?\d+",
    r"\bdrop\s+table\b",
    r"\binsert\s+into\b",
    r"\bdelete\s+from\b",
    r"\bupdate\s+\w+\s+set\b",
    r"\bselect\s+.*\bfrom\b",
    r"\bsleep\s*\(",
    r"\bbenchmark\s*\(",
    r"\bwaitfor\s+delay\b",
    r"\binformation_schema\b",
    r"\bxp_cmdshell\b",
    r"--\s*$",
    r"/\*.*\*/",
    r"'\s*;\s*",
]

XSS_PATTERNS = [
    r"<\s*script\b",
    r"<\s*/\s*script\s*>",
    r"javascript\s*:",
    r"\bonerror\s*=",
    r"\bonload\s*=",
    r"\bonclick\s*=",
    r"\bonfocus\s*=",
    r"\bonmouseover\s*=",
    r"\balert\s*\(",
    r"\bprompt\s*\(",
    r"\bconfirm\s*\(",
    r"document\.cookie",
    r"document\.location",
    r"<\s*img\b[^>]*onerror",
    r"<\s*svg\b[^>]*onload",
    r"<\s*iframe\b",
    r"\beval\s*\(",
]

TRAVERSAL_CMD_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"/etc/passwd",
    r"/etc/shadow",
    r"c:\\windows",
    r"cmd\.exe",
    r"/bin/sh",
    r";\s*(cat|ls|whoami|id|curl|wget)\b",
    r"\|\s*(cat|ls|whoami|id|bash)\b",
    r"\$\{jndi:",
]

SCANNER_USER_AGENTS = (
    "sqlmap",
    "nikto",
    "hydra",
    "medusa",
    "gobuster",
    "dirbuster",
    "wfuzz",
    "masscan",
    "nmap",
    "zgrab",
    "havij",
)

METHOD_RISK_MAP = {
    "GET": 0,
    "HEAD": 0,
    "OPTIONS": 0,
    "POST": 1,
    "PUT": 1,
    "PATCH": 1,
    "DELETE": 2,
    "TRACE": 2,
}

SPECIAL_CHARS = set("'\"<>`;=()[]{}\\|/$%&*!~")


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _count_regex_matches(text: str, patterns: List[str]) -> int:
    total = 0
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            total += 1
    return total


def extract_features(request_data: Dict[str, Any]) -> Dict[str, float]:
    """
    Extract numerical ML features from a normalized API request dictionary.

    Expected keys (with safe defaults):
      - method: str
      - url: str
      - endpoint: str
      - query_params: str
      - payload: str
      - headers: dict
      - requests_per_min: int/float
      - failed_auth_count: int/float
    """
    method = str(request_data.get("method", "GET")).upper()
    url = str(request_data.get("url", "/"))
    endpoint = str(request_data.get("endpoint", url.split("?")[0]))
    raw_query = str(request_data.get("query_params", ""))
    raw_payload = str(request_data.get("payload", ""))
    headers = request_data.get("headers") or {}

    # Decode URL-encoded attack strings so obfuscated payloads are analyzed accurately
    decoded_query = unquote(raw_query)
    decoded_payload = unquote(raw_payload)
    decoded_url = unquote(url)
    combined_input = f"{decoded_url} {decoded_query} {decoded_payload}".strip()

    total_len = max(len(combined_input), 1)
    special_count = sum(1 for ch in combined_input if ch in SPECIAL_CHARS)
    digit_count = sum(1 for ch in combined_input if ch.isdigit())
    upper_count = sum(1 for ch in combined_input if ch.isupper())

    sqli_hits = _count_regex_matches(combined_input, SQLI_PATTERNS)
    xss_hits = _count_regex_matches(combined_input, XSS_PATTERNS)
    traversal_hits = _count_regex_matches(combined_input, TRAVERSAL_CMD_PATTERNS)

    # Header anomaly analysis
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    user_agent = lower_headers.get("user-agent", "").lower()
    header_anomaly = 0
    if not user_agent or len(user_agent) < 5:
        header_anomaly += 1
    if any(scanner in user_agent for scanner in SCANNER_USER_AGENTS):
        header_anomaly += 2
    if "x-forwarded-for" in lower_headers and lower_headers["x-forwarded-for"].count(",") >= 3:
        header_anomaly += 1
    if len(str(headers)) > 2000:
        header_anomaly += 1

    has_auth = 1 if ("authorization" in lower_headers and len(lower_headers["authorization"]) > 10) else 0
    is_auth_ep = 1 if any(k in endpoint.lower() for k in ("/auth", "/login", "/token")) else 0

    return {
        "url_length": float(len(url)),
        "payload_length": float(len(raw_payload)),
        "query_length": float(len(raw_query)),
        "special_char_ratio": round(special_count / total_len, 4),
        "sqli_keyword_count": float(sqli_hits),
        "xss_pattern_count": float(xss_hits),
        "path_traversal_count": float(traversal_hits),
        "entropy": round(shannon_entropy(combined_input), 4),
        "digit_ratio": round(digit_count / total_len, 4),
        "uppercase_ratio": round(upper_count / total_len, 4),
        "method_risk": float(METHOD_RISK_MAP.get(method, 1)),
        "is_auth_endpoint": float(is_auth_ep),
        "has_auth_header": float(has_auth),
        "header_anomaly_score": float(header_anomaly),
        "requests_per_min": float(request_data.get("requests_per_min", 1)),
        "failed_auth_count": float(request_data.get("failed_auth_count", 0)),
        "path_depth": float(endpoint.strip("/").count("/") + (1 if endpoint.strip("/") else 0)),
    }


def vectorize_features(features: Dict[str, float]) -> List[float]:
    """Order feature dictionary into a list matching FEATURE_COLUMNS."""
    return [float(features.get(col, 0.0)) for col in FEATURE_COLUMNS]
