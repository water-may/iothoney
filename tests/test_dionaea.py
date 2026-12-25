"""Unit tests for the HTTP payload-capture honeypot (Layer 2, Dionaea mock)."""

from __future__ import annotations

import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Iterator

import pytest

from layer2_honeypots.dionaea import app as dionaea


@pytest.fixture()
def capture_server(tmp_path: Path) -> Iterator[tuple[str, int]]:
    """Start the capture handler on an ephemeral port with temp log paths."""
    handler = type("TestHandler", (dionaea.DionaeaHandler,), {})
    handler.log_path = tmp_path / "logs" / "requests.jsonl"
    handler.quarantine_dir = tmp_path / "quarantine" / "dionaea"

    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield ("127.0.0.1", server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def read_records(tmp_path: Path) -> list[dict]:
    """Return the JSONL records written by the capture handler."""
    log_path = tmp_path / "logs" / "requests.jsonl"
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def test_classify_request_covers_scanner_families():
    """Exploit families get their own Angriffskategorie."""
    assert dionaea.classify_request("GET", "/shellshock") == "rce_attempt"
    assert dionaea.classify_request("GET", "/cgi-bin/luci") == "cgi_probe"
    assert dionaea.classify_request("POST", "/upnp/control") == "upnp_probe"
    assert dionaea.classify_request("POST", "/index.php?s=/Index/\\think\\app/invokefunction") == "php_exploit"
    assert dionaea.classify_request("POST", "/upload") == "payload_upload"
    assert dionaea.classify_request("GET", "/") == "http_probe"


def test_uploaded_payload_is_captured_and_hashed(capture_server, tmp_path):
    """A POST body is stored content-addressed and logged with canonical fields."""
    host, port = capture_server
    payload = b"\x7fELF" + b"payload-bytes"

    import urllib.error
    import urllib.request

    request = urllib.request.Request(
        f"http://{host}:{port}/upload",
        data=payload,
        headers={"User-Agent": "curl/8.0"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=5)
    assert error.value.code == 404
    assert error.value.headers["Server"] == dionaea.SERVER_HEADER

    record = read_records(tmp_path)[0]
    assert record["Angriffskategorie"] == "payload_upload"
    assert record["Protokoll"] == "http"
    assert record["Port"] == 80
    assert record["IP-Adresse"] == "127.0.0.1"
    assert record["body_sha256"]
    assert Path(record["stored_path"]).read_bytes() == payload
    for field in ("Log_ID", "Zeitstempel", "Session_ID", "Startzeit", "Zeitstempel_erster_Kontakt", "Datum"):
        assert field in record


def test_get_request_is_logged_without_body(capture_server, tmp_path):
    """Probes without a body are logged but store no quarantine sample."""
    host, port = capture_server

    import urllib.error
    import urllib.request

    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(f"http://{host}:{port}/", timeout=5)

    record = read_records(tmp_path)[0]
    assert record["Angriffskategorie"] == "http_probe"
    assert record["stored_path"] == ""
    assert record["body_size"] == 0


def test_max_capture_size_is_bounded():
    """The handler refuses to buffer more than the configured maximum."""
    assert dionaea.MAX_CAPTURE_BYTES == 10 * 1024 * 1024
