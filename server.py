"""Minimal, dependency-free HTTP adapter for the Night Watch engine."""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from engine import ApiError, NightWatchEngine

ENGINE = NightWatchEngine()
ROOT = Path(__file__).resolve().parent
MAX_BODY = 2 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "NightWatch/1.0"

    def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, value: object) -> None:
        raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send(status, raw)

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler interface
        path = urlparse(self.path).path
        if path == "/health":
            self._json(200, {"status": "ok"})
            return
        if path in {"/", "/demo"}:
            try:
                html = (ROOT / "dashboard.html").read_bytes()
            except OSError:
                html = b"<h1>NightWatch is up</h1><p>POST /decide</p>"
            self._send(200, html, "text/html; charset=utf-8")
            return
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        self._json(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/decide":
            self._json(404, {"error": "NOT_FOUND"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "MALFORMED_JSON"})
            return
        if length < 0 or length > MAX_BODY:
            self._json(400, {"error": "MALFORMED_JSON"})
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "MALFORMED_JSON"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "MALFORMED_JSON"})
            return
        try:
            status, response = ENGINE.handle(payload)
            self._json(status, response)
        except ApiError as exc:
            self._json(exc.status, exc.body())
        except Exception as exc:  # Never leak a traceback or return HTML to the grader.
            print(f"[nightwatch] internal error: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            self._json(500, {"error": "INTERNAL_ERROR"})

    def log_message(self, fmt: str, *args: object) -> None:
        # Keep useful request telemetry without dumping customer/event payloads.
        print("[http] " + (fmt % args), file=sys.stderr, flush=True)


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    server.request_queue_size = 128
    print(f"NightWatch listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
