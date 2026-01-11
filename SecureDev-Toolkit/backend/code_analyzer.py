import os
import re
from typing import List, Dict, Any

MASK_TOKEN = "***"

# Patterns to detect insecure code practices.
PATTERNS = [
    {
        "name": "Hardcoded password/secret",
        "regex": re.compile(r"(password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*(['\"]).+?\2", re.IGNORECASE),
        "severity": "high",
        "description": "Possible hardcoded credential detected. Avoid storing secrets in code."
    },
    {
        "name": "Weak hashing (MD5/SHA1)",
        "regex": re.compile(r"\b(md5|sha1)\s*\(", re.IGNORECASE),
        "severity": "medium",
        "description": "Use stronger hashes like SHA-256/Argon2/bcrypt/scrypt instead of MD5/SHA1."
    },
    {
        "name": "Use of eval/exec",
        "regex": re.compile(r"\b(eval|exec)\s*\(", re.IGNORECASE),
        "severity": "high",
        "description": "Avoid dynamic code execution functions (eval/exec)."
    },
    {
        "name": "Potential SQL injection via string concatenation",
        "regex": re.compile(r"(SELECT|INSERT|UPDATE|DELETE)\b.*(\+|\%|\{).*FROM", re.IGNORECASE),
        "severity": "high",
        "description": "Possible SQL built via string operations. Use parameterized queries."
    },
    {
        "name": "Suspicious keywords",
        "regex": re.compile(r"\b(base64decode|pickle\.loads|subprocess\.Popen|os\.system|System\.exec|Runtime\.getRuntime|crypt|des)\b", re.IGNORECASE),
        "severity": "medium",
        "description": "Presence of potentially dangerous functions or weak crypto."
    }
]

LITERAL_STRING = re.compile(r"(['\"]).*?\1")
LITERAL_NUMBER = re.compile(r"\b\d{3,}\b")  # mask long numbers (likely IDs, tokens, etc.)


def mask_literals(line: str) -> str:
    """
    Mask string and long numeric literals to avoid returning sensitive code.
    """
    masked = LITERAL_STRING.sub(lambda m: m.group(1) + MASK_TOKEN + m.group(1), line)
    masked = LITERAL_NUMBER.sub(MASK_TOKEN, masked)
    return masked


def allowed_extension(filename: str, allowed: set) -> bool:
    _, ext = os.path.splitext(filename)
    return ext.lower() in allowed


def analyze_code_lines(lines: List[str]) -> List[Dict[str, Any]]:
    """
    Analyze code provided as lines. Returns a list of findings.
    Each finding contains rule name, severity, description, line number, and masked snippet.
    """
    findings: List[Dict[str, Any]] = []
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\n")
        for rule in PATTERNS:
            if rule["regex"].search(line):
                findings.append({
                    "rule": rule["name"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "line": idx,
                    "snippet": mask_literals(line.strip())
                })
    return findings


def analyze_file(path: str) -> Dict[str, Any]:
    """
    Read a file and return a structured report of findings.
    """
    try:
        with open(path, "r", errors="ignore", encoding="utf-8") as f:
            content = f.readlines()
    except Exception as e:
        return {
            "ok": False,
            "error": f"Failed to read file safely: {str(e)}"
        }

    findings = analyze_code_lines(content)
    return {
        "ok": True,
        "summary": {
            "total_lines": len(content),
            "finding_count": len(findings)
        },
        "findings": findings
    }
