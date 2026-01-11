import re
import socket
from datetime import datetime
from urllib.parse import urlparse, unquote
import requests
from typing import Dict, Any
import threading
import queue

from config import URL_MAX_LENGTH, URL_MAX_SUBDOMAINS, REQUEST_TIMEOUT

try:
    import whois  # from python-whois
except Exception:  # Graceful failure if whois not available or fails to import
    whois = None


SUSPICIOUS_CHAR_RE = re.compile(r"[<>{}\[\]|\\^~`\"'\s]")
IP_LIKE_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def validate_url(url: str) -> bool:
    if not isinstance(url, str) or not url:
        return False
    if len(url) > URL_MAX_LENGTH:
        return False
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.netloc:
        return False
    return True


def domain_age_days(domain: str) -> int:
    if whois is None:
        return -1
    result_q: "queue.Queue[int]" = queue.Queue(maxsize=1)

    def worker():
        try:
            data = whois.whois(domain)
            created = getattr(data, "creation_date", None)
            if isinstance(created, list) and created:
                created = created[0]
            if not created or not isinstance(created, datetime):
                result_q.put(-1)
                return
            age = (datetime.utcnow() - created).days
            result_q.put(int(age))
        except Exception:
            try:
                result_q.put(-1)
            except Exception:
                pass

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    try:
        age = result_q.get(timeout=2.5)
        return age
    except Exception:
        return -1


def is_reachable(url: str) -> Dict[str, Any]:
    headers = {"User-Agent": "SecureDevToolkit/1.0"}
    try:
        # Try a fast HEAD first
        resp = requests.head(url, timeout=REQUEST_TIMEOUT, allow_redirects=True, headers=headers)
        # Fallback to GET if HEAD not allowed and no redirects/history
        if resp.status_code in (405, 403) and not resp.history:
            resp = requests.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True, headers=headers)
        return {
            "reachable": True,
            "status_code": resp.status_code,
            "final_url": resp.url
        }
    except requests.exceptions.SSLError as e:
        return {
            "reachable": False,
            "error": f"TLS error: {str(e)}"
        }
    except requests.exceptions.RequestException as e:
        return {
            "reachable": False,
            "error": str(e)
        }


def analyze_url(url: str) -> Dict[str, Any]:
    """
    Returns indicators about the URL. Does NOT follow or execute any scripts.
    """
    result: Dict[str, Any] = {
        "input": url,
        "valid": validate_url(url),
        "https": False,
        "suspicious_chars": False,
        "length": len(url),
        "too_long": False,
        "subdomain_count": 0,
        "too_many_subdomains": False,
        "whois_domain_age_days": -1,
        "reachable": False,
        "reachability": None,
        "ip_address_host": False,
        "risk_score": 0,
        "notes": []
    }

    if not result["valid"]:
        result["risk_score"] = 100
        result["notes"].append("Invalid URL format")
        return result

    parsed = urlparse(url)

    # HTTPS check
    result["https"] = parsed.scheme == "https"
    if not result["https"]:
        result["risk_score"] += 20
        result["notes"].append("URL is not HTTPS")

    # Suspicious characters in URL (check both raw and percent-decoded)
    try:
        decoded = unquote(url)
    except Exception:
        decoded = url
    result["suspicious_chars"] = bool(SUSPICIOUS_CHAR_RE.search(url) or SUSPICIOUS_CHAR_RE.search(decoded))
    if result["suspicious_chars"]:
        result["risk_score"] += 15
        result["notes"].append("Suspicious characters present in URL")

    # Length checks
    result["too_long"] = result["length"] > URL_MAX_LENGTH
    if result["too_long"]:
        result["risk_score"] += 15
        result["notes"].append("URL is unusually long")

    # Subdomain count
    hostname = parsed.hostname or ""
    # If hostname is an IP
    result["ip_address_host"] = bool(IP_LIKE_RE.match(hostname))
    labels = hostname.split(".") if hostname else []
    if not result["ip_address_host"]:
        # Count subdomains: labels except last 2 (domain + TLD) if there are enough parts
        result["subdomain_count"] = max(0, len(labels) - 2) if len(labels) >= 3 else 0
    else:
        result["subdomain_count"] = 0

    if result["subdomain_count"] > URL_MAX_SUBDOMAINS:
        result["risk_score"] += 15
        result["notes"].append("Too many subdomains")

    # WHOIS domain age (graceful on failure)
    age = -1
    try:
        domain = hostname
        age = domain_age_days(domain)
    except Exception:
        age = -1
    result["whois_domain_age_days"] = age
    if age != -1 and age < 30:
        result["risk_score"] += 20
        result["notes"].append("Domain is newly registered")

    # Reachability (timeout=5)
    reach = is_reachable(url)
    result["reachability"] = reach
    result["reachable"] = reach.get("reachable", False)
    if not result["reachable"]:
        result["risk_score"] += 10
        result["notes"].append("URL not reachable within timeout")

    # Bonus heuristic: check for punycode (xn--)
    if "xn--" in hostname:
        result["risk_score"] += 10
        result["notes"].append("Hostname includes punycode which may indicate homograph attack")

    # Basic heuristic bounds
    result["risk_score"] = min(100, max(0, result["risk_score"]))

    return result
