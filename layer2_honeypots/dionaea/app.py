"""Minimal Dionaea-style HTTP payload capture honeypot.

Dionaea is a low-interaction honeypot that impersonates vulnerable network
services and captures the *payload* an attacker delivers, not just the
connection attempt.  The upstream project needs a large native build and
kernel privileges, so this module implements the part that matters for the
project's grading rules: an HTTP service on port 80 that

*   answers like a real (old) web server, with scrubbed banners,
*   records every request as JSONL using the canonical data-model fields,
*   writes any delivered binary body to the quarantine volume so the
    Layer 3 watcher can hash and analyse it.

Run with::

    python3 app.py --host 0.0.0.0 --port 80 --log /logs/dionaea/requests.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

#: Banner served in the ``Server`` header.  A stock Python banner identifies
#: the honeypot immediately, so a plausible nginx string is used instead.
SERVER_HEADER = os.environ.get("DIONAEA_SERVER_HEADER", "nginx/1.18.0 (Ubuntu)")

#: Largest request body that is stored in the quarantine volume (10 MB).
MAX_CAPTURE_BYTES = 10 * 1024 * 1024


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def classify_request(method: str, path: str) -> str:
    """Classify an HTTP request into a coarse attack category.

    The category is stored in ``Angriffskategorie``.  Well-known exploit
    paths (CGI, UPnP, ThinkPHP, Shellshock) get their own category because
    they are what automated scanners probe for.
    """
    lowered = path.lower()
    if "shellshock" in lowered or "%c0%af" in lowered:
        return "rce_attempt"
    if lowered.startswith("/cgi-bin/") or lowered.startswith("/cgi/"):
        return "cgi_probe"
    if "upnp" in lowered or "soap" in lowered:
        return "upnp_probe"
    if "thinkphp" in lowered or "invokefunction" in lowered:
        return "php_exploit"
    if method in ("POST", "PUT"):
        return "payload_upload"
    return "http_probe"


class DionaeaHandler(BaseHTTPRequestHandler):
    """HTTP request handler that captures requests instead of serving them."""

    server_version = "nginx/1.18.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # Set by the server factory below.
    log_path: Path = Path("/logs/dionaea/requests.jsonl")
    quarantine_dir: Path = Path("/quarantine/dionaea")

    def version_string(self) -> str:
        """Return the configured decoy banner for the ``Server`` header.

        Without this override ``BaseHTTPRequestHandler`` sends
        ``nginx/1.18.0 `` (server_version plus an empty sys_version), which both
        leaks the Python HTTP stack and ignores the deployment override.
        """
        return SERVER_HEADER

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Silence the default stderr access log; we write our own JSONL."""
        return

    def _capture_body(self) -> bytes:
        """Read the request body, respecting the maximum capture size."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        return self.rfile.read(min(length, MAX_CAPTURE_BYTES))

    def _write_record(self, method: str, body: bytes) -> None:
        """Append one JSONL record for the handled request."""
        now = utc_now()
        peer = self.client_address[0] if self.client_address else "unknown"

        payload_sha256 = hashlib.sha256(body).hexdigest() if body else ""
        stored_path = ""
        if body:
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            target = self.quarantine_dir / f"{payload_sha256}.bin"
            if not target.exists():
                target.write_bytes(body)
            stored_path = str(target)

        record = {
            "Log_ID": str(uuid.uuid4()),
            "Zeitstempel": now,
            "Angriffskategorie": classify_request(method, self.path),
            "Payload": body[:4000].decode("utf-8", errors="replace"),
            "Session_ID": str(uuid.uuid4()),
            "Startzeit": now,
            "Endzeit": now,
            "Protokoll": "http",
            "Port": 80,
            "IP-Adresse": peer,
            "Zeitstempel_erster_Kontakt": now,
            "Datum": now,
            "bekannt": False,
            "service": "dionaea",
            "service_name": "dionaea-http-mock",
            "method": method,
            "path": self.path,
            "headers": dict(self.headers),
            "user_agent": self.headers.get("User-Agent", ""),
            "body_size": len(body),
            "body_sha256": payload_sha256,
            "stored_path": stored_path,
        }

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def _respond(self) -> None:
        """Answer the request with a plausible page and scrubbed banners."""
        self._write_record(self.command, self._capture_body())

        body = (
            b"<!DOCTYPE html>\n<html><head><title>404 Not Found</title></head>\n"
            b"<body><center><h1>404 Not Found</h1></center></body></html>\n"
        )
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_GET = _respond
    do_POST = _respond
    do_PUT = _respond
    do_HEAD = _respond
    do_DELETE = _respond
    do_OPTIONS = _respond


def parse_args() -> argparse.Namespace:
    """Parse the command line arguments of the HTTP capture honeypot."""
    parser = argparse.ArgumentParser(description="Minimal Dionaea-style HTTP capture honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="interface to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=80, help="port to bind (default: 80)")
    parser.add_argument("--log", default="/logs/dionaea/requests.jsonl", help="path of the JSONL log file")
    parser.add_argument(
        "--quarantine",
        default="/quarantine/dionaea",
        help="directory where captured payload bodies are stored",
    )
    return parser.parse_args()


def main() -> None:
    """Start the HTTP capture honeypot."""
    args = parse_args()
    DionaeaHandler.log_path = Path(args.log)
    DionaeaHandler.quarantine_dir = Path(args.quarantine)

    server = ThreadingHTTPServer((args.host, args.port), DionaeaHandler)
    print(f"[dionaea-mock] listening on {args.host}:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("[dionaea-mock] stopped")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
