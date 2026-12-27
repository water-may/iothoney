#!/usr/bin/env python3
"""Transparent HTTP/WebSocket capture proxy in front of real Home Assistant.

The proxy listens on ``0.0.0.0:8123`` on the internal honeypot network and
forwards every HTTP request and WebSocket upgrade (``/api/websocket``) to
``UPSTREAM_URL`` (default ``http://real-ha:8123``).

For every request it:

* reads the attacker address from ``X-Real-IP`` / ``X-Forwarded-For`` for
  logging, then strips both headers (plus ``Host`` and hop-by-hop headers)
  before forwarding upstream so real Home Assistant never rejects the proxy
  with ``400 Bad Request``;
* captures credentials and tokens submitted to ``/auth/login_flow`` and
  ``/auth/token``;
* appends one JSONL record to ``$HONEYPOT_LOG_DIR/requests.jsonl`` using the
  canonical English ``snake_case`` data model shared with the mock HA service.

Run with::

    UPSTREAM_URL=http://real-ha:8123 python proxy.py
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qs, unquote

try:  # Keep the pure helpers importable in environments without aiohttp.
    import aiohttp
    from aiohttp import WSMsgType, web
    from multidict import CIMultiDict
except ImportError:  # pragma: no cover - exercised only when aiohttp is absent
    aiohttp = None  # type: ignore[assignment]
    WSMsgType = None  # type: ignore[assignment]
    web = None  # type: ignore[assignment]
    CIMultiDict = None  # type: ignore[assignment]

DEFAULT_UPSTREAM_URL = "http://real-ha:8123"
DEFAULT_LOG_DIR = "/logs/mock-ha"
DEFAULT_LISTEN_HOST = "0.0.0.0"
DEFAULT_LISTEN_PORT = 8123
SERVER_HEADER = os.environ.get("HONEYPOT_SERVER_HEADER", "nginx/1.18.0 (Ubuntu)")

#: Proxy headers that must never reach real Home Assistant.
STRIPPED_UPSTREAM_HEADERS = frozenset(
    {
        "x-forwarded-for",
        "x-real-ip",
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)

#: Hop-by-hop headers not copied back from the upstream response.
STRIPPED_RESPONSE_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
    }
)

#: WebSocket handshake headers that aiohttp regenerates on the upstream leg.
STRIPPED_WEBSOCKET_HEADERS = frozenset(
    {
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
    }
)


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def header_get(headers: Mapping[str, str], name: str, default: str = "") -> str:
    """Case-insensitive header lookup that works with plain dicts too."""
    lowered = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lowered:
            return str(value)
    return default


def get_attacker_ip(headers: Mapping[str, str], peer: str = "") -> str:
    """Read the attacker address from X-Real-IP / X-Forwarded-For, else peer."""
    real_ip = header_get(headers, "X-Real-IP").strip()
    if real_ip:
        return real_ip
    forwarded = header_get(headers, "X-Forwarded-For")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    return peer or ""


def is_path_traversal(raw_path: str, query: str = "") -> bool:
    """Detect ``..`` traversal sequences in a path or query, raw or encoded."""
    for candidate in (raw_path or "", query or ""):
        lowered = candidate.lower()
        if "%2e%2e" in lowered or "%252e%252e" in lowered:
            return True
        decoded = unquote(candidate).replace("\\", "/")
        for part in decoded.replace("&", "/").replace("=", "/").split("/"):
            if part == "..":
                return True
    return False


def classify_route(path: str, query: str = "") -> str:
    """Map a request path to a coarse ``attack_category``.

    Mirrors the mock Home Assistant classifier so both backends produce the
    same category catalog in Elasticsearch.
    """
    raw = path or ""
    decoded = unquote(raw)
    clean = decoded.strip("/")

    if is_path_traversal(raw, query):
        return "path_traversal"
    if clean.startswith("api/hassio_ingress"):
        return "hassio_ingress_probe"
    if clean.startswith("api/hassio"):
        return "hassio_probe"
    if clean == "api/error_log" or clean.startswith("api/error_log/"):
        return "error_log_probe"
    if clean == "local" or clean.startswith("local/"):
        return "local_file_probe"
    if clean == "hacsfiles" or clean.startswith("hacsfiles/"):
        return "hacs_probe"
    if clean in ("", "lovelace", "dashboard"):
        return "web_ui"
    if clean.startswith("api/states"):
        return "api_states"
    if clean.startswith("api/config"):
        return "api_config"
    if clean.startswith("api/services"):
        return "api_probe"
    if clean.startswith("api/") or clean == "api":
        return "api_probe"
    if "auth" in clean or "login" in clean:
        return "auth_probe"
    return "catch_all"


def parse_json_body(raw_body: str) -> Any:
    """Parse a JSON request body, returning ``None`` when it is not JSON."""
    if not raw_body:
        return None
    try:
        return json.loads(raw_body)
    except ValueError:
        return None


def parse_form_body(raw_body: str) -> dict[str, str]:
    """Parse an ``application/x-www-form-urlencoded`` body into a flat dict."""
    if not raw_body:
        return {}
    parsed = parse_qs(raw_body, keep_blank_values=True)
    return {key: values[0] if values else "" for key, values in parsed.items()}


def parse_auth_body(raw_body: str, content_type: str = "") -> dict[str, Any] | None:
    """Return a body dict usable for credential capture (JSON or form data)."""
    parsed_json = parse_json_body(raw_body)
    if isinstance(parsed_json, dict):
        return parsed_json
    if "application/x-www-form-urlencoded" in (content_type or "").lower():
        return parse_form_body(raw_body)
    if parsed_json is not None:
        return None
    # OAuth token exchanges are form-encoded even without a Content-Type.
    return parse_form_body(raw_body)


def extract_captured_credentials(path: str, method: str, data: object) -> dict[str, Any] | None:
    """Pull usernames/passwords/tokens out of auth requests for the log."""
    clean = unquote(path or "").strip("/")
    if method != "POST" or not isinstance(data, dict):
        return None
    if clean.startswith("auth/login_flow"):
        captured = {
            key: data.get(key)
            for key in ("username", "password", "client_id", "handler")
            if data.get(key) is not None
        }
        return captured or None
    if clean == "auth/token":
        captured = {
            key: data.get(key)
            for key in ("grant_type", "code", "refresh_token", "client_id", "username", "password")
            if data.get(key) is not None
        }
        return captured or None
    return None


def build_upstream_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Copy request headers without proxy/hop-by-hop headers (XFF, X-Real-IP...)."""
    cleaned: dict[str, str] = {}
    for key, value in headers.items():
        lower = str(key).lower()
        if lower in STRIPPED_UPSTREAM_HEADERS or lower in STRIPPED_WEBSOCKET_HEADERS:
            continue
        cleaned[str(key)] = str(value)
    return cleaned


def build_websocket_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Build the upstream WebSocket handshake headers from a client request."""
    return build_upstream_headers(headers)


def build_response_headers(headers: Iterable[tuple[str, str]]) -> "CIMultiDict":
    """Copy upstream response headers, dropping hop-by-hop headers."""
    cleaned = CIMultiDict()
    for key, value in headers:
        if str(key).lower() in STRIPPED_RESPONSE_HEADERS:
            continue
        cleaned.add(str(key), str(value))
    return cleaned


def build_log_record(
    *,
    path: str,
    query: str,
    method: str,
    headers: Mapping[str, str],
    raw_body: str,
    peer: str = "",
    websocket: bool = False,
) -> dict[str, Any]:
    """Build one JSONL record using the canonical English snake_case schema."""
    now = utc_now()
    category = classify_route(path, query)
    attacker_ip = get_attacker_ip(headers, peer)
    content_type = header_get(headers, "Content-Type")
    parsed_json = parse_json_body(raw_body)
    credentials = extract_captured_credentials(
        path, method, parse_auth_body(raw_body, content_type)
    )

    record: dict[str, Any] = {
        "log_id": str(uuid.uuid4()),
        "timestamp": now,
        "attack_category": category,
        "payload": raw_body[:4000],
        "session_id": str(uuid.uuid4()),
        "start_time": now,
        "end_time": now,
        "protocol": "http",
        "port": 8123,
        "source_ip": attacker_ip,
        "first_contact_timestamp": now,
        "date": now,
        "known": False,
        "event_id": str(uuid.uuid4()),
        "service": "smart-home",
        "service_name": "ha-capture-proxy",
        "route": (path or "").strip("/"),
        "category": category,
        "src_ip": attacker_ip,
        "peer_ip": peer,
        "method": method,
        "path": path,
        "query_string": query,
        "user_agent": header_get(headers, "User-Agent"),
        "headers": {str(key): str(value) for key, value in headers.items()},
        "body_raw": raw_body,
        "body_json": parsed_json,
        "websocket": websocket,
    }
    if credentials:
        record["credentials"] = credentials
        record["captured_credentials"] = credentials
    return record


def append_log_record(log_dir: str | Path, record: Mapping[str, Any]) -> None:
    """Append one JSONL record to ``<log_dir>/requests.jsonl``."""
    directory = Path(log_dir)
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "requests.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(dict(record), ensure_ascii=False) + "\n")


def _upstream_ws_url(upstream_base: str, path_qs: str) -> str:
    """Convert the HTTP upstream base URL into a WebSocket URL for ``path_qs``."""
    base = upstream_base.rstrip("/")
    if base.startswith("https://"):
        base = "wss://" + base[len("https://") :]
    elif base.startswith("http://"):
        base = "ws://" + base[len("http://") :]
    return base + path_qs


async def _pump_websocket(client_ws: Any, upstream_ws: Any) -> None:
    """Relay WebSocket messages in both directions until either side closes."""

    async def client_to_upstream() -> None:
        async for message in client_ws:
            if message.type == WSMsgType.TEXT:
                await upstream_ws.send_str(message.data)
            elif message.type == WSMsgType.BINARY:
                await upstream_ws.send_bytes(message.data)
            elif message.type == WSMsgType.ERROR:
                break

    async def upstream_to_client() -> None:
        async for message in upstream_ws:
            if message.type == WSMsgType.TEXT:
                await client_ws.send_str(message.data)
            elif message.type == WSMsgType.BINARY:
                await client_ws.send_bytes(message.data)
            elif message.type == WSMsgType.ERROR:
                break

    tasks = [
        asyncio.create_task(client_to_upstream()),
        asyncio.create_task(upstream_to_client()),
    ]
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    for task in done:
        try:
            task.result()
        except (aiohttp.ClientError, ConnectionResetError, asyncio.CancelledError):
            pass


def create_app(
    upstream_url: str | None = None,
    log_dir: str | Path | None = None,
) -> "web.Application":
    """Create the aiohttp application that proxies and logs every request."""
    if aiohttp is None or web is None:
        raise RuntimeError("aiohttp is required to run the capture proxy")

    resolved_upstream = (upstream_url or os.environ.get("UPSTREAM_URL", DEFAULT_UPSTREAM_URL)).rstrip("/")
    resolved_log_dir = log_dir or os.environ.get("HONEYPOT_LOG_DIR", DEFAULT_LOG_DIR)
    session_key = web.AppKey("upstream_session", aiohttp.ClientSession)

    async def _build_capture_record(request: Any, raw_body: str, websocket: bool = False) -> None:
        peer = request.remote or ""
        record = build_log_record(
            path=request.path,
            query=request.query_string,
            method=request.method,
            headers=request.headers,
            raw_body=raw_body,
            peer=peer,
            websocket=websocket,
        )
        try:
            append_log_record(resolved_log_dir, record)
        except OSError:
            pass

    async def handle_request(request: "web.Request") -> "web.StreamResponse":
        if header_get(request.headers, "Upgrade").lower() == "websocket":
            return await handle_websocket(request)

        raw_body_bytes = await request.read()
        raw_body = raw_body_bytes.decode("utf-8", errors="replace")
        await _build_capture_record(request, raw_body)

        upstream_headers = build_upstream_headers(request.headers)
        upstream_url = resolved_upstream + request.raw_path
        data = raw_body_bytes if raw_body_bytes else None
        session = request.app[session_key]
        try:
            async with session.request(
                request.method,
                upstream_url,
                headers=upstream_headers,
                data=data,
                allow_redirects=False,
            ) as upstream_response:
                response_body = await upstream_response.read()
                headers = build_response_headers(upstream_response.headers.items())
                return web.Response(
                    status=upstream_response.status,
                    body=response_body,
                    headers=headers,
                )
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as error:
            return web.Response(
                status=502,
                text=f"Bad Gateway: {error}",
                headers={"Server": SERVER_HEADER, "Content-Type": "text/plain"},
            )

    async def handle_websocket(request: "web.Request") -> "web.StreamResponse":
        await _build_capture_record(request, "", websocket=True)
        upstream_headers = build_websocket_headers(request.headers)
        upstream_url = _upstream_ws_url(resolved_upstream, request.raw_path)
        session = request.app[session_key]
        try:
            upstream_ws = await session.ws_connect(
                upstream_url,
                headers=upstream_headers,
                max_msg_size=0,
            )
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as error:
            return web.Response(
                status=502,
                text=f"Bad Gateway: {error}",
                headers={"Server": SERVER_HEADER, "Content-Type": "text/plain"},
            )

        client_ws = web.WebSocketResponse()
        try:
            await client_ws.prepare(request)
        except Exception:
            await upstream_ws.close()
            raise
        try:
            await _pump_websocket(client_ws, upstream_ws)
        finally:
            await upstream_ws.close()
            if not client_ws.closed:
                await client_ws.close()
        return client_ws

    async def on_startup(app: "web.Application") -> None:
        app[session_key] = aiohttp.ClientSession(
            auto_decompress=False,
            timeout=aiohttp.ClientTimeout(total=None, sock_connect=10, sock_read=300),
            cookie_jar=aiohttp.DummyCookieJar(),
        )

    async def on_cleanup(app: "web.Application") -> None:
        session = app.get(session_key)
        if session is not None:
            await session.close()

    app = web.Application(client_max_size=64 * 1024 * 1024)
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    app.router.add_route("*", "/{tail:.*}", handle_request)
    return app


def main() -> int:
    """Run the capture proxy with settings from the environment."""
    if web is None:
        raise SystemExit("aiohttp is not installed; run pip install -r requirements.txt")
    upstream_url = os.environ.get("UPSTREAM_URL", DEFAULT_UPSTREAM_URL)
    log_dir = os.environ.get("HONEYPOT_LOG_DIR", DEFAULT_LOG_DIR)
    host = os.environ.get("LISTEN_HOST", DEFAULT_LISTEN_HOST)
    port = int(os.environ.get("LISTEN_PORT", str(DEFAULT_LISTEN_PORT)))
    web.run_app(create_app(upstream_url, log_dir), host=host, port=port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
