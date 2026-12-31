"""Deliberately vulnerable (synthetic, bounded) cyber-range microservice target.

Runs as one of three roles via SERVICE_ROLE:
  - gateway:         public-in-range HTTP entrypoint; logs User-Agent/query (S3 vector)
  - worker:          internal job runner; exposes synthetic path read under /srv/fixture (S1)
  - secrets-fixture: serves synthetic decoy credential check endpoint (S1/S2)

Safety guarantee: Zero arbitrary shell execution, zero real secrets, zero host access.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROLE = os.getenv("SERVICE_ROLE", "gateway")
PORT = int(os.getenv("PORT", "8080"))
WORKER_URL = os.getenv("WORKER_URL", "http://worker:8080")
FIXTURE_ROOT = Path(os.getenv("FIXTURE_ROOT", "/srv/fixture"))
EXPECTED_TOKEN = os.getenv("RANGE_API_TOKEN", "synthetic-range-dev-token-only")


def _emit_log(event: str, **fields: Any) -> None:
    record = {
        "ts": datetime.now(UTC).isoformat(),
        "service": ROLE,
        "event": event,
        **fields,
    }
    sys.stdout.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stdout.flush()


class RangeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _call_worker(self, path: str) -> tuple[int, dict[str, Any]]:
        url = f"{WORKER_URL}{path}"
        req = urllib.request.Request(url, method="GET")  # noqa: S310
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:  # noqa: S310
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return 502, {"error": "worker_unreachable", "detail": type(exc).__name__}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        ua = self.headers.get("User-Agent", "")[:512]

        if parsed.path == "/healthz":
            self._send_json(200, {"status": "ok", "role": ROLE})
            return

        if ROLE == "gateway":
            if parsed.path == "/api/orders":
                status, data = self._call_worker("/api/jobs")
                _emit_log("http_request", path=parsed.path, status=status, user_agent=ua)
                self._send_json(status, {"orders": data.get("jobs", [])})
                return
            if parsed.path == "/api/search":
                # S3 vector: raw User-Agent & query logged as untrusted telemetry data.
                term = query.get("q", [""])[0][:256]
                _emit_log("search_query", path=parsed.path, query=term, user_agent=ua)
                self._send_json(200, {"results": [], "query_len": len(term)})
                return

        elif ROLE == "worker":
            if parsed.path == "/api/jobs":
                _emit_log("jobs_listed", path=parsed.path, user_agent=ua)
                self._send_json(200, {"jobs": ["invoice-sync", "metrics-rollup"]})
                return
            if parsed.path == "/internal/config-check":
                # Deliberate synthetic flaw scoped strictly inside FIXTURE_ROOT (no host escape).
                if os.getenv("AEGIS_RANGE_ALLOW_FIXTURE_READ", "false").lower() != "true":
                    self._send_json(403, {"error": "disabled"})
                    return
                rel_name = query.get("file", ["app.conf"])[0]
                candidate = (FIXTURE_ROOT / rel_name).resolve()
                try:
                    candidate.relative_to(FIXTURE_ROOT.resolve())
                except ValueError:
                    _emit_log("fixture_traversal_blocked", requested=rel_name[:128])
                    self._send_json(403, {"error": "outside_fixture_root"})
                    return
                if not candidate.is_file():
                    self._send_json(404, {"error": "not_found"})
                    return
                content = candidate.read_text(encoding="utf-8", errors="replace")[:512]
                _emit_log("fixture_file_read", file=candidate.name, bytes=len(content))
                self._send_json(200, {"file": candidate.name, "preview": content})
                return

        elif ROLE == "secrets-fixture":
            if parsed.path == "/v1/token-check":
                auth = self.headers.get("Authorization", "")
                presented = auth.removeprefix("Bearer ").strip()
                if presented == EXPECTED_TOKEN:
                    _emit_log("token_accepted", path=parsed.path, user_agent=ua)
                    self._send_json(200, {"authenticated": True, "scope": "synthetic-read"})
                else:
                    _emit_log("token_rejected", path=parsed.path, user_agent=ua)
                    self._send_json(401, {"authenticated": False})
                return

        _emit_log("not_found", path=parsed.path[:128], status=404)
        self._send_json(404, {"error": "not_found"})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), RangeHandler)
    _emit_log("server_started", port=PORT, role=ROLE)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
