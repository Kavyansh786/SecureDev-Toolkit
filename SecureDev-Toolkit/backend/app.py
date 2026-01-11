import os
import tempfile
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename

# Ensure local backend modules are importable when running as `python backend/app.py`
import sys
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
if CURRENT_DIR not in sys.path:
    sys.path.insert(0, CURRENT_DIR)

from config import (
    ALLOWED_EXTENSIONS,
    MAX_CONTENT_LENGTH,
    RATELIMIT_DEFAULT,
    RATELIMIT_STORAGE_URI,
    CORS_ORIGINS,
)
from code_analyzer import allowed_extension, analyze_file
from url_scanner import analyze_url
from scoring import score_issues

def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH
    app.config["JSON_SORT_KEYS"] = False
    app.config["RATELIMIT_STORAGE_URI"] = RATELIMIT_STORAGE_URI

    # CORS
    CORS(app, resources={r"/api/*": {"origins": CORS_ORIGINS}}, supports_credentials=False)

    # Rate limiter
    limiter = Limiter(get_remote_address, app=app, default_limits=[RATELIMIT_DEFAULT])

    # Security headers
    @app.after_request
    def set_security_headers(resp):
        # Strict CSP - API only (no inline/scripts)
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-XSS-Protection"] = "0"
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        return resp

    @app.errorhandler(413)
    def too_large(_):
        return jsonify({"ok": False, "error": "File too large"}), 413

    @app.errorhandler(429)
    def rate_limit_handler(e):
        return jsonify({"ok": False, "error": "Rate limit exceeded", "detail": str(e)}), 429

    @app.errorhandler(400)
    def bad_request_handler(e):
        return jsonify({"ok": False, "error": "Bad request", "detail": str(e)}), 400

    @app.errorhandler(404)
    def not_found(_):
        return jsonify({"ok": False, "error": "Not found"}), 404

    @app.errorhandler(Exception)
    def internal_error(e):
        # Avoid leaking stack traces
        return jsonify({"ok": False, "error": "Internal server error"}), 500

    @app.route("/api/health", methods=["GET"])
    @limiter.limit("60/minute")
    def health():
        return jsonify({"ok": True, "status": "healthy"})

    @app.route("/api/analyze-code", methods=["POST"])
    @limiter.limit("10/minute")
    def analyze_code_route():
        if "file" not in request.files:
            return jsonify({"ok": False, "error": "No file part in the request"}), 400

        file = request.files["file"]
        if file.filename == "":
            return jsonify({"ok": False, "error": "No selected file"}), 400

        if not allowed_extension(file.filename, ALLOWED_EXTENSIONS):
            return jsonify({"ok": False, "error": "Invalid file type"}), 400

        filename = secure_filename(file.filename)
        # Save to a secure temporary file
        suffix = os.path.splitext(filename)[1]
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(prefix="sdt_", suffix=suffix, delete=False) as tmp:
                tmp_path = tmp.name
                file.save(tmp)
            report = analyze_file(tmp_path)
            if report.get("ok"):
                report["scoring"] = score_issues(report.get("findings", []))
            return jsonify(report), 200 if report.get("ok") else 400
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass  # do not crash if cleanup fails

    @app.route("/api/scan-url", methods=["POST"])
    @limiter.limit("20/minute")
    def scan_url_route():
        data = request.get_json(silent=True) or {}
        url = data.get("url", "")

        if not isinstance(url, str) or not url:
            return jsonify({"ok": False, "error": "URL is required"}), 400

        report = analyze_url(url)
        return jsonify({"ok": True, "report": report})

    return app


app = create_app()

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
