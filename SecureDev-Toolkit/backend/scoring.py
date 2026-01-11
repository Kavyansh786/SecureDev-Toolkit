from typing import List, Dict, Any

# Canonical severity mapping required by spec
DEFAULT_SEVERITY_MAP: Dict[str, str] = {
    # Authentication & Authorization
    "Hardcoded Credentials": "critical",
    "Hardcoded API Keys": "critical",
    "Plaintext Passwords": "critical",
    "Weak Password Policy": "major",
    "Insecure Password Hashing": "critical",
    "Missing Salt": "major",
    "Weak Token Signing": "critical",
    "Insecure Session Flags": "critical",
    "Session Fixation": "critical",
    "Predictable Session IDs": "critical",
    "Missing MFA": "major",
    "Auth Rate Limiting Missing": "major",
    "Debug Backdoor": "critical",
    "RBAC Missing": "critical",
    "Privilege Escalation": "critical",
    "Missing Authorization Check": "critical",
    "IDOR": "critical",

    # Input Validation & Sanitization
    "Input Validation Missing": "critical",
    "Whitelist Validation Missing": "major",
    "Type Validation Missing": "major",
    "Length Limit Missing": "major",
    "Null Byte Injection": "major",
    "Escape Character Injection": "major",
    "Directory Traversal": "critical",
    "Invalid UTF-8": "major",
    "HTML Not Sanitized": "major",
    "SQL Not Sanitized": "critical",
    "JSON Not Sanitized": "major",
    "File Upload Not Sanitized": "critical",
    "MIME Type Not Enforced": "major",
    "Suspicious Characters": "major",
    "Oversized Payload": "major",
    "Unsafe Regex": "major",

    # Injection Prevention
    "SQL Injection Risk": "critical",
    "No Parameterized Queries": "critical",
    "Dynamic SQL": "critical",
    "Command Injection": "critical",
    "LDAP Injection": "critical",
    "NoSQL Injection": "critical",
    "Template Injection": "critical",
    "XPath Injection": "critical",
    "XQuery Injection": "critical",
    "CRLF Injection": "major",
    "Unsafe Shell Escapes": "critical",
    "Unsafe XML Parsing": "critical",
    "XXE": "critical",

    # Secrets & Credentials
    "Secrets in Code": "critical",
    "Secrets in Comments": "major",
    "Secrets in VCS History": "critical",
    "Secrets in Config": "critical",
    "Frontend Secrets": "critical",
    "Weak RNG": "critical",
    "Missing Key Rotation": "major",
    "Weak Crypto Keys": "critical",
    "Predictable Salts": "major",

    # Cryptography
    "Weak Hashing": "major",
    "MD5 Usage": "major",
    "SHA1 Usage": "major",
    "DES Usage": "critical",
    "RC4 Usage": "critical",
    "ECB Mode": "critical",
    "Custom Crypto": "critical",
    "AES-GCM/CTR Missing": "major",
    "Static IV": "critical",
    "IV Reuse": "critical",
    "Hardcoded Keys": "critical",
    "Keys Logged": "critical",
    "Insecure TLS": "critical",
    "TLS Verify Disabled": "critical",

    # Dangerous Functions / Calls
    "Dangerous Function": "critical",
    "Eval/Exec": "critical",
    "OS Command": "critical",
    "Subprocess Shell": "critical",
    "Insecure Deserialization": "critical",
    "Unsafe YAML Load": "critical",
    "DOM XSS Sink": "critical",
    "File System Access": "major",
    "Reflection Abuse": "major",
    "Unsafe Cast": "major",

    # File Handling
    "Invalid Filename": "major",
    "Invalid File Type": "major",
    "Invalid MIME": "major",
    "Excessive File Size": "major",
    "Executable Upload": "critical",
    "Unrandomized Upload Name": "major",
    "Upload in Web Root": "critical",
    "Image Header Invalid": "major",
    "Temp File Misuse": "major",
    "Temp File Not Deleted": "major",
    "Path Manipulation": "critical",

    # Network Security
    "Non-HTTPS": "critical",
    "TLS Not Validated": "critical",
    "Sensitive over HTTP": "critical",
    "Rate Limiting Missing": "major",
    "No Timeouts": "major",
    "SSRF Risk": "critical",
    "Open Redirect": "critical",
    "Local Network Exposure": "major",
    "Unrestricted Outgoing": "major",
    "Internal IP Target": "critical",
    "Insecure WebSocket": "major",
    "Invalid URL Scheme": "major",

    # Logging & Error Handling
    "Sensitive Data in Logs": "critical",
    "Secrets Not Masked": "critical",
    "Stack Trace Exposed": "major",
    "Verbose Error Messages": "major",
    "Unsanitized Logs": "major",
    "Unstandardized Error Codes": "minor",
    "No Log Rotation": "minor",
    "Excessive Logging": "minor",

    # API Security
    "Auth Required Missing": "critical",
    "AuthZ Missing": "critical",
    "Wildcard CORS": "critical",
    "Origins Not Restricted": "major",
    "Schema Validation Missing": "major",
    "API Rate Limiting Missing": "major",
    "Throttling Missing": "minor",
    "Unknown JSON Fields": "minor",
    "Content-Type Invalid": "major",
    "Body Size Unlimited": "major",
    "HTTP Verb Tampering": "major",
    "CSRF Missing": "critical",

    # Dependency Security
    "Vulnerable Dependency": "critical",
    "Unpinned Dependency": "major",
    "Missing Audit": "minor",
    "Abandoned Library": "major",
    "Typosquatting Risk": "critical",
    "Malicious Repository": "critical",
    "Unnecessary Dependency": "minor",

    # Code Quality (security-adjacent)
    "Secrets in Comment": "major",
    "Dead Code": "minor",
    "High Complexity": "minor",
    "Duplicate Logic": "minor",
    "Overlong Functions": "minor",
    "Naming Inconsistency": "minor",
    "Module Coupling": "minor",
    "Missing Error Checks": "major",
    "Silent Exceptions": "major",
    "Global State Misuse": "major",

    # General / Fallback
    "Unsafe Import": "major",
    "Unsafe Regex": "major",
    "Code Comments": "minor",
    "Info": "minor",
}

# Alias/normalization so existing analyzer rule names map to canonical keys above
_ALIAS_TO_CANONICAL: Dict[str, str] = {
    # Current analyzer rules
    "hardcoded password/secret": "Hardcoded Credentials",
    "weak hashing (md5/sha1)": "Weak Hashing",
    "use of eval/exec": "Dangerous Function",
    "potential sql injection via string concatenation": "SQL Injection Risk",
    "suspicious keywords": "Dangerous Function",
    # Hygiene/comments
    "todo": "Code Comments",
    "fixme": "Code Comments",
    # General
    "unsafe import": "Unsafe Import",
    "unsafe regex": "Unsafe Regex",
    "info": "Info",
}


def _normalize_rule_name(name: str) -> str:
    if not isinstance(name, str):
        return "Info"
    key = name.strip().lower()
    if key in _ALIAS_TO_CANONICAL:
        return _ALIAS_TO_CANONICAL[key]
    # Secrets/credentials
    if ("hardcoded" in key and ("password" in key or "api" in key or "token" in key)):
        return "Hardcoded Credentials" if "password" in key else "Hardcoded API Keys"
    if ("plaintext" in key and "password" in key) or ("password" in key and "plaintext" in key):
        return "Plaintext Passwords"
    if ("password" in key and ("bcrypt" in key or "argon" in key or "pbkdf" in key) and "missing" in key):
        return "Insecure Password Hashing"
    if ("salt" in key and ("missing" in key or "no " in key)):
        return "Missing Salt"
    if ("token" in key and ("weak" in key or "hs256" in key and "weak" in key or "rs256" in key and "weak" in key)):
        return "Weak Token Signing"
    if ("session" in key and ("secure" in key or "httponly" in key) and ("missing" in key or "not" in key)):
        return "Insecure Session Flags"
    if ("session fixation" in key):
        return "Session Fixation"
    if ("predictable" in key and "session" in key):
        return "Predictable Session IDs"
    if ("mfa" in key or "2fa" in key) and ("missing" in key or "disabled" in key):
        return "Missing MFA"
    if ("rate limit" in key and ("auth" in key or "login" in key) and ("missing" in key or "disabled" in key)):
        return "Auth Rate Limiting Missing"
    if ("debug" in key or "backdoor" in key):
        return "Debug Backdoor"
    if ("rbac" in key and ("missing" in key or "disabled" in key)):
        return "RBAC Missing"
    if ("privilege" in key and ("escalation" in key or "bypass" in key)):
        return "Privilege Escalation"
    if ("authorization" in key and ("missing" in key or "bypass" in key)):
        return "Missing Authorization Check"
    if ("idor" in key or "insecure direct object" in key):
        return "IDOR"

    # Input validation
    if ("input" in key and ("validation" in key or "sanitize" in key) and ("missing" in key or "none" in key)):
        return "Input Validation Missing"
    if ("whitelist" in key and ("missing" in key or "none" in key)):
        return "Whitelist Validation Missing"
    if ("type" in key and ("validation" in key or "check" in key) and ("missing" in key)):
        return "Type Validation Missing"
    if ("max length" in key or ("length" in key and "limit" in key and "missing" in key)):
        return "Length Limit Missing"
    if ("null byte" in key):
        return "Null Byte Injection"
    if ("escape" in key and "character" in key):
        return "Escape Character Injection"
    if ("directory traversal" in key or "../" in key):
        return "Directory Traversal"
    if ("invalid" in key and "utf" in key):
        return "Invalid UTF-8"
    if ("html" in key and "sanitize" in key and ("missing" in key or "not" in key)):
        return "HTML Not Sanitized"
    if ("sql" in key and "sanitize" in key and ("missing" in key or "not" in key)):
        return "SQL Not Sanitized"
    if ("json" in key and "sanitize" in key and ("missing" in key or "not" in key)):
        return "JSON Not Sanitized"
    if ("file upload" in key and ("sanitize" in key or "validation" in key) and ("missing" in key)):
        return "File Upload Not Sanitized"
    if ("mime" in key and ("missing" in key or "invalid" in key)):
        return "MIME Type Not Enforced"
    if ("suspicious characters" in key):
        return "Suspicious Characters"
    if ("payload" in key and ("oversized" in key or "too large" in key)):
        return "Oversized Payload"
    if ("unsafe regex" in key or "catastrophic backtracking" in key):
        return "Unsafe Regex"

    # Injection
    if ("sql" in key and ("inject" in key or "concatenation" in key or "dynamic" in key)):
        return "SQL Injection Risk"
    if ("parameterized" in key and ("missing" in key or "no" in key)):
        return "No Parameterized Queries"
    if ("dynamic sql" in key):
        return "Dynamic SQL"
    if ("command injection" in key or ("os" in key and "system" in key) or ("shell" in key and "injection" in key)):
        return "Command Injection"
    if ("ldap" in key and "injection" in key):
        return "LDAP Injection"
    if ("nosql" in key and "injection" in key):
        return "NoSQL Injection"
    if ("template" in key and "injection" in key):
        return "Template Injection"
    if ("xpath" in key and "injection" in key):
        return "XPath Injection"
    if ("xquery" in key and "injection" in key):
        return "XQuery Injection"
    if ("crlf" in key):
        return "CRLF Injection"
    if ("shell" in key and ("escape" in key or "unsafe" in key)):
        return "Unsafe Shell Escapes"
    if ("xml" in key and ("dtd" in key or "entity" in key) and ("enabled" in key or "not disabled" in key)):
        return "Unsafe XML Parsing"
    if ("xxe" in key):
        return "XXE"

    # Crypto
    if ("md5" in key):
        return "MD5 Usage"
    if ("sha1" in key):
        return "SHA1 Usage"
    if ("des" in key):
        return "DES Usage"
    if ("rc4" in key):
        return "RC4 Usage"
    if ("ecb" in key and "mode" in key):
        return "ECB Mode"
    if ("custom crypto" in key or ("roll your own" in key)):
        return "Custom Crypto"
    if ("aes" in key and ("gcm" not in key and "ctr" not in key) and ("missing" in key or "not" in key)):
        return "AES-GCM/CTR Missing"
    if ("iv" in key and ("static" in key or "hardcoded" in key)):
        return "Static IV"
    if ("iv reuse" in key):
        return "IV Reuse"
    if ("key" in key and ("hardcoded" in key or "logged" in key)):
        return "Hardcoded Keys" if "hardcoded" in key else "Keys Logged"
    if ("tls" in key and ("1.0" in key or "1.1" in key or "insecure" in key)):
        return "Insecure TLS"
    if ("verify=false" in key or ("tls" in key and "verify" in key and ("false" in key or "disabled" in key))):
        return "TLS Verify Disabled"

    # Dangerous functions
    if ("eval" in key or "exec" in key):
        return "Eval/Exec"
    if ("os.system" in key or "popen" in key or ("subprocess" in key and "shell=true" in key)):
        return "Subprocess Shell"
    if ("pickle.loads" in key or ("yaml.load" in key and "safe" not in key)):
        return "Insecure Deserialization"
    if ("innerhtml" in key or "dom xss" in key):
        return "DOM XSS Sink"
    if ("file system" in key and ("unrestricted" in key or "unsafe" in key)):
        return "File System Access"
    if ("reflection" in key and "abuse" in key):
        return "Reflection Abuse"
    if ("unsafe cast" in key or "unsafe conversion" in key):
        return "Unsafe Cast"

    # File handling
    if ("filename" in key and ("invalid" in key or "not validated" in key)):
        return "Invalid Filename"
    if ("file type" in key and ("invalid" in key or "not validated" in key)):
        return "Invalid File Type"
    if ("mime" in key and ("invalid" in key or "not enforced" in key)):
        return "Invalid MIME"
    if ("file size" in key and ("excessive" in key or "too large" in key)):
        return "Excessive File Size"
    if ("executable upload" in key or (".exe" in key and "upload" in key)):
        return "Executable Upload"
    if ("random" in key and "filename" in key and ("missing" in key or "not" in key)):
        return "Unrandomized Upload Name"
    if ("web root" in key and "upload" in key):
        return "Upload in Web Root"
    if ("image" in key and ("header" in key and ("invalid" in key or "not validated" in key))):
        return "Image Header Invalid"
    if ("temp file" in key and ("unsafe" in key or "not deleted" in key)):
        return "Temp File Misuse" if "unsafe" in key else "Temp File Not Deleted"
    if ("path" in key and ("manipulation" in key or "traversal" in key)):
        return "Path Manipulation"

    # Network
    if ("https" in key and ("missing" in key or "http only" in key)):
        return "Non-HTTPS"
    if ("certificate" in key and ("invalid" in key or "not validated" in key)):
        return "TLS Not Validated"
    if ("sensitive" in key and "http" in key):
        return "Sensitive over HTTP"
    if ("rate limit" in key and ("missing" in key or "none" in key)):
        return "Rate Limiting Missing"
    if ("timeout" in key and ("missing" in key or "none" in key)):
        return "No Timeouts"
    if ("ssrf" in key):
        return "SSRF Risk"
    if ("open redirect" in key):
        return "Open Redirect"
    if ("local network" in key and ("exposed" in key or "exposure" in key)):
        return "Local Network Exposure"
    if ("outgoing" in key and ("unrestricted" in key or "allow all" in key)):
        return "Unrestricted Outgoing"
    if ("internal ip" in key or "169.254." in key or "127.0.0.1" in key or "10." in key or "192.168." in key):
        return "Internal IP Target"
    if ("websocket" in key and ("insecure" in key or "ws://" in key)):
        return "Insecure WebSocket"
    if ("url scheme" in key and ("invalid" in key or "not allowed" in key)):
        return "Invalid URL Scheme"

    # Logging & error handling
    if ("log" in key and ("password" in key or "secret" in key or "token" in key)):
        return "Sensitive Data in Logs"
    if ("mask" in key and ("missing" in key) and ("secret" in key or "token" in key)):
        return "Secrets Not Masked"
    if ("stack trace" in key and ("exposed" in key or "leaked" in key)):
        return "Stack Trace Exposed"
    if ("error message" in key and ("detailed" in key or "verbose" in key)):
        return "Verbose Error Messages"
    if ("log" in key and ("unsanitized" in key)):
        return "Unsanitized Logs"
    if ("error code" in key and ("inconsistent" in key or "unstandardized" in key)):
        return "Unstandardized Error Codes"
    if ("log rotation" in key and ("missing" in key)):
        return "No Log Rotation"
    if ("excessive logging" in key):
        return "Excessive Logging"

    # API Security
    if ("authentication required" in key and ("missing" in key)):
        return "Auth Required Missing"
    if ("authorization" in key and ("missing" in key)):
        return "AuthZ Missing"
    if ("cors" in key and ("*" in key or "wildcard" in key)):
        return "Wildcard CORS"
    if ("origin" in key and ("not restricted" in key or "any" in key)):
        return "Origins Not Restricted"
    if ("schema" in key and ("validation" in key) and ("missing" in key)):
        return "Schema Validation Missing"
    if ("rate limit" in key and ("api" in key) and ("missing" in key)):
        return "API Rate Limiting Missing"
    if ("throttling" in key and ("missing" in key)):
        return "Throttling Missing"
    if ("unknown field" in key or "additional properties" in key):
        return "Unknown JSON Fields"
    if ("content-type" in key and ("invalid" in key or "unexpected" in key)):
        return "Content-Type Invalid"
    if ("body size" in key and ("unlimited" in key or "missing" in key)):
        return "Body Size Unlimited"
    if ("http verb" in key and ("tamper" in key or "override" in key)):
        return "HTTP Verb Tampering"
    if ("csrf" in key and ("missing" in key or "disabled" in key)):
        return "CSRF Missing"

    # Dependency security
    if ("cve" in key or "vulnerable dependency" in key):
        return "Vulnerable Dependency"
    if ("pin" in key and ("missing" in key) or "unpinned" in key):
        return "Unpinned Dependency"
    if ("audit" in key and ("missing" in key)):
        return "Missing Audit"
    if ("abandoned" in key or "unmaintained" in key):
        return "Abandoned Library"
    if ("typosquat" in key):
        return "Typosquatting Risk"
    if ("malware" in key or "malicious" in key):
        return "Malicious Repository"
    if ("unnecessary dependency" in key):
        return "Unnecessary Dependency"

    # Hygiene / comments
    if ("todo" in key or "fixme" in key):
        return "Code Comments"

    return "Info"


def classify_issue(issue: Any, severity_map: Dict[str, str] = None) -> str:
    """
    Accepts one issue (dict or str) from analyzer and returns severity: critical|major|minor
    """
    if severity_map is None:
        severity_map = DEFAULT_SEVERITY_MAP

    rule_name = None
    if isinstance(issue, dict):
        rule_name = issue.get("rule") or issue.get("name") or issue.get("type")
    elif isinstance(issue, str):
        rule_name = issue
    else:
        rule_name = "Info"

    canonical = _normalize_rule_name(str(rule_name))
    sev = severity_map.get(canonical, "minor")
    if sev not in ("critical", "major", "minor"):
        sev = "minor"
    return sev


def score_issues(issues: List[Any], severity_map: Dict[str, str] = None) -> Dict[str, Any]:
    """
    Compute scoring from a list of issues.
    Returns:
    {
      "counts": {"critical": X, "major": Y, "minor": Z},
      "penalty": N,
      "final_score": M,
      "max_score": 100
    }
    """
    if severity_map is None:
        severity_map = DEFAULT_SEVERITY_MAP

    counts = {"critical": 0, "major": 0, "minor": 0}
    for it in issues or []:
        sev = classify_issue(it, severity_map=severity_map)
        counts[sev] += 1

    penalty = counts["critical"] * 10 + counts["major"] * 5 + counts["minor"] * 1
    final_score = max(0, 100 - penalty)

    return {
        "counts": counts,
        "penalty": penalty,
        "final_score": final_score,
        "max_score": 100,
    }
