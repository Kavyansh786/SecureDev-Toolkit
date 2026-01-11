import os
from datetime import timedelta

# Allowed file extensions for secure uploads
ALLOWED_EXTENSIONS = {'.py', '.js', '.java', '.c', '.cpp'}

# Max upload size 2 MB
MAX_CONTENT_LENGTH = 2 * 1024 * 1024

# Rate limiting defaults
RATELIMIT_DEFAULT = "30/minute"
RATELIMIT_STORAGE_URI = os.getenv("RATELIMIT_STORAGE_URI", "memory://")

# CORS settings
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")

# Security settings
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

# URL scanner thresholds
URL_MAX_LENGTH = 2000
URL_MAX_SUBDOMAINS = 4  # more subdomains than this is suspicious

# Requests timeout
REQUEST_TIMEOUT = 8
