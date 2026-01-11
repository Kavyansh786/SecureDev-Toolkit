# SecureDev Toolkit

SecureDev Toolkit is a full-stack web application with two core modules:

- Secure Code Analyzer: Upload source code files to scan for insecure patterns (hardcoded secrets, weak hashing, dangerous functions, SQL injection patterns).
- Phishing URL Scanner: Analyze a URL for phishing risk indicators (HTTPS usage, suspicious characters, URL length, subdomain count, WHOIS domain age, reachability).

Backend is built with Python + Flask. Frontend is built with React + Vite (JavaScript). The app includes rate limiting, secure file uploads, input validation, and security headers.

---

## Features

- Secure code scanning for `.py`, `.js`, `.java`, `.c`, `.cpp` files.
- URL phishing analyzer with WHOIS age check and HTTP reachability (timeout=5s).
- Security hardening:
  - Rate limiting via `Flask-Limiter`.
  - Secure file upload checks with extension allowlist and size limit.
  - Input validation for URLs.
  - Security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
  - CORS restricted to `/api/*`.
  - Masking of string/long numeric literals from code snippets in results to avoid leaking secrets.
- Clear JSON responses.

---

## Tech Stack

- Backend: Flask, Flask-CORS, Flask-Limiter, requests, python-whois
- Frontend: React, Vite, Axios
- Optional: Docker + Docker Compose

---

## Folder Structure

```
SecureDev-Toolkit/
├─ backend/
│  ├─ app.py
│  ├─ code_analyzer.py
│  ├─ url_scanner.py
│  ├─ config.py
│  ├─ requirements.txt
│  ├─ .flaskenv
│  └─ __init__.py
├─ frontend/
│  ├─ package.json
│  ├─ vite.config.js
│  ├─ index.html
│  ├─ .env
│  └─ src/
│     ├─ App.jsx
│     ├─ api.js
│     ├─ main.jsx
│     └─ components/
│        ├─ CodeScanner.jsx
│        └─ UrlScanner.jsx
├─ docker/
│  ├─ backend.Dockerfile
│  └─ frontend.Dockerfile
├─ docker-compose.yml
└─ README.md
```

---

## Backend Setup (Flask)

1. Create and activate a virtual environment (Python 3.11 recommended):

   ```bash
   python -m venv .venv
   # Windows (PowerShell):
   .venv\Scripts\Activate.ps1
   # macOS/Linux:
   source .venv/bin/activate
   ```

2. Install dependencies:

   ```bash
   pip install -r backend/requirements.txt
   ```

3. Run the server:

   ```bash
   python backend/app.py
   ```

   The backend runs on http://localhost:5000

---

## Frontend Setup (React + Vite)

1. Install dependencies:

   ```bash
   cd frontend
   npm install
   ```

2. Start dev server:

   ```bash
   npm run dev
   ```

   The frontend runs on http://localhost:5173 and proxies `/api` to the backend at http://localhost:5000.

---

## How to Run Both Servers

- Start the backend: `python backend/app.py`
- Start the frontend: `npm run dev` from `frontend/`

Ensure the backend is reachable at `http://localhost:5000`. The frontend is configured to proxy `/api` automatically.

---

## API Documentation

Base URL: `/api`

### Health
- Method: GET
- Path: `/api/health`
- Response:
  ```json
  { "ok": true, "status": "healthy" }
  ```

### Secure Code Analyzer
- Method: POST
- Path: `/api/analyze-code`
- Content-Type: `multipart/form-data`
- Form field: `file` (allowed extensions: `.py, .js, .java, .c, .cpp`)
- Responses:
  - 200 OK:
    ```json
    {
      "ok": true,
      "summary": { "total_lines": 123, "finding_count": 2 },
      "findings": [
        {
          "rule": "Hardcoded password/secret",
          "severity": "high",
          "description": "Possible hardcoded credential detected. Avoid storing secrets in code.",
          "line": 7,
          "snippet": "password = \"***\""
        }
      ]
    }
    ```
  - 400/413/429 errors with `{ "ok": false, "error": "...", "detail": "..." }` where applicable.

### Phishing URL Scanner
- Method: POST
- Path: `/api/scan-url`
- Content-Type: `application/json`
- Body:
  ```json
  { "url": "https://example.com" }
  ```
- 200 OK:
  ```json
  {
    "ok": true,
    "report": {
      "input": "https://example.com",
      "valid": true,
      "https": true,
      "suspicious_chars": false,
      "length": 23,
      "too_long": false,
      "subdomain_count": 0,
      "too_many_subdomains": false,
      "whois_domain_age_days": 7590,
      "reachable": true,
      "reachability": { "reachable": true, "status_code": 200, "final_url": "https://example.com/" },
      "ip_address_host": false,
      "risk_score": 0,
      "notes": []
    }
  }
  ```

Notes:
- WHOIS lookups fail gracefully and will return `-1` for unknown age without failing the request.
- HTTP GET reachability uses `timeout=5`.

---

## Example `curl` Commands

Health:
```bash
curl -s http://localhost:5000/api/health
```

Analyze code (example with a Python file):
```bash
curl -s -X POST http://localhost:5000/api/analyze-code \
  -F "file=@/path/to/example.py"
```

Scan URL:
```bash
curl -s -X POST http://localhost:5000/api/scan-url \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

---

## Security Features Implemented

- Rate limiting on all endpoints with sane defaults.
- Secure file uploads:
  - File size limit (`MAX_CONTENT_LENGTH=2MB`).
  - Extension allowlist (`.py, .js, .java, .c, .cpp`).
  - Files saved to securely generated temporary files and removed after processing.
  - Filenames sanitized via `secure_filename`.
- Input validation:
  - URL format, scheme, length, subdomain count checks.
- Security headers:
  - CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
- Error handling:
  - Consistent JSON errors. No stack traces leaked.
- WHOIS failures handled gracefully.
- Requests use a `timeout=5`.
- Masking of literals in code snippets to avoid returning secrets verbatim.

---

## Notes

- The frontend’s Vite dev server proxies `/api` to `http://localhost:5000`.
- Backend CSP is strict for APIs; the frontend serves its own CSP via `index.html`.

---

## License

MIT
