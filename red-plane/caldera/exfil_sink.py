"""In-range mock exfiltration sink (red-plane:8443). Records SHA-256 only; zero egress."""

from __future__ import annotations

import hashlib
import json
import sys
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class SinkHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802
        length = min(int(self.headers.get("Content-Length", "0")), 65536)
        body = self.rfile.read(length)
        digest = hashlib.sha256(body).hexdigest()
        rec = {
            "ts": datetime.now(UTC).isoformat(),
            "event": "mock_exfil_received",
            "path": self.path[:128],
            "bytes": len(body),
            "sha256": digest,
        }
        sys.stdout.write(json.dumps(rec, sort_keys=True) + "\n")
        sys.stdout.flush()
        resp = json.dumps({"stored": False, "sha256": digest}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
            return
        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8443), SinkHandler).serve_forever()  # noqa: S104
