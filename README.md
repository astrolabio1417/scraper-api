# Scraper API

Small Flask API that fetches pages through a normal HTTP session first and falls back to a stealth browser session when the target is blocked. It also exposes a streaming download endpoint and a session inspection endpoint.

## Features

- `POST /api/fetch` for fetching HTML or JSON responses
- `GET /api/download` for streaming a remote file or response body
- `GET /api/session` for inspecting cached sessions by domain
- Per-domain in-memory session cache for headers and cookies
- Cloudflare-aware fallback using Scrapling's `StealthySession` (stealth Chromium) and `curl_cffi` TLS impersonation

## Layout

| File | Role |
|---|---|
| `app.py` | Flask routes. Parses and validates input, delegates, serialises. |
| `escalation.py` | `FetchRequest` and the plain → root stealth → target stealth policy. |
| `transport.py` | curl_cffi requests and the Scrapling stealth run. |
| `sessions.py` | `SessionStore`: per-domain cookies, verdicts and cooldowns. |
| `cloudflare.py` | Challenge detection. Stdlib only. |

Each module depends only on the ones below it.

## Run Locally

Install dependencies:

```bash
pip install -r requirements.txt pytest ruff
scrapling install
```

Start the API:

```bash
python app.py
```

The server listens on `http://0.0.0.0:5001`.

You can enable Flask debug mode with:

```bash
FLASK_DEBUG=1 python app.py
```

Run the checks:

```bash
ruff check . && pytest -q
```

## Run With Docker

Build the image:

```bash
docker build -t scraper_api .
```

Run the container:

```bash
docker run --rm -p 5001:5001 scraper_api
```

## API

### POST /api/fetch

Fetches the target URL and returns JSON with the response status, final URL, and parsed data when the body is JSON.

Request body:

```json
{
    "url": "https://example.com/data",
    "params": { "page": 1 },
    "headers": { "Referer": "https://example.com/" },
    "method": "GET",
    "follow_redirects": true
}
```

Example:

```bash
curl -X POST http://localhost:5001/api/fetch \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'
```

### GET /api/download

Streams the remote response directly back to the client.

Example:

```bash
curl -L "http://localhost:5001/api/download?url=https://example.com/file.zip" -o file.zip
```

Query parameters besides `url` are forwarded to the target URL.

### GET /api/session

Returns cached session data.

Get all sessions:

```bash
curl http://localhost:5001/api/session
```

Get one domain:

```bash
curl "http://localhost:5001/api/session?domain=example.com"
```

## Configuration

| Env var | Default | Purpose |
|---|---|---|
| `proxy` | unset | Proxy URL for both paths, e.g. `socks5://user:pass@host:1080` |
| `STEALTH_COOLDOWN_S` | `900` | Seconds to stop launching browsers at a domain after stealth failed |
| `CHALLENGE_WAIT_S` | `30` | Seconds to wait for a challenge to clear in the browser |
| `SOLVE_DEADLINE_S` | `120` | Seconds a multi-stage challenge may take before the solve gives up |
| `SOLVE_IDLE_MS` | `5000` | Cap on each network-idle wait during a solve; a challenge page never goes idle |
| `RENEW_AFTER_S` | `600` | Age at which a solved session is re-solved in the background; keep it under the site's clearance lifetime |
| `LOG_LEVEL` | `INFO` | Python logging level |

## Notes

- Session data is stored in memory only and is lost when the process restarts.
- The stealth fallback may launch a Chromium on a virtual display (Xvfb, started on demand unless `DISPLAY` is set) and take longer than a normal request.
- The API is intended for scraping-friendly use cases where some targets require browser-based challenge solving.
