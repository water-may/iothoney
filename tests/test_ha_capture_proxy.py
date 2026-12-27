"""Unit tests for the real Home Assistant capture proxy (Layer 2)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web

PROXY_PATH = (
    Path(__file__).resolve().parents[1]
    / "layer2_honeypots"
    / "smarthome"
    / "ha-capture-proxy"
    / "proxy.py"
)


def load_proxy_module():
    """Import ``ha-capture-proxy/proxy.py`` under a unique module name."""
    spec = importlib.util.spec_from_file_location("ha_capture_proxy", PROXY_PATH)
    assert spec and spec.loader, "could not load the capture proxy module"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def proxy_module():
    """Return the imported capture proxy module."""
    return load_proxy_module()


async def _start_app(app: web.Application) -> tuple[web.AppRunner, int]:
    """Start an aiohttp app on an ephemeral loopback port."""
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, port


def _upstream_app() -> web.Application:
    """Build a fake Home Assistant upstream that echoes what it receives."""
    app = web.Application()

    async def echo(request: web.Request) -> web.Response:
        body = await request.text()
        return web.json_response(
            {
                "method": request.method,
                "path": request.path_qs,
                "headers": {key.lower(): value for key, value in request.headers.items()},
                "body": body,
            }
        )

    async def websocket(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for message in ws:
            if message.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(f"echo:{message.data}")
            elif message.type == aiohttp.WSMsgType.BINARY:
                await ws.send_bytes(message.data)
        return ws

    app.router.add_get("/api/websocket", websocket)
    app.router.add_route("*", "/{tail:.*}", echo)
    return app


def test_build_upstream_headers_strips_proxy_headers(proxy_module):
    """X-Forwarded-For/X-Real-IP and Host never reach real Home Assistant."""
    headers = {
        "Host": "127.0.0.1:80",
        "X-Real-IP": "71.6.135.131",
        "X-Forwarded-For": "71.6.135.131, 10.0.0.1",
        "User-Agent": "curl/8.5.0",
        "Cookie": "session=abc",
        "Content-Type": "application/json",
    }
    cleaned = proxy_module.build_upstream_headers(headers)
    lowered = {key.lower() for key in cleaned}
    assert "x-forwarded-for" not in lowered
    assert "x-real-ip" not in lowered
    assert "host" not in lowered
    assert cleaned["User-Agent"] == "curl/8.5.0"
    assert cleaned["Cookie"] == "session=abc"
    assert cleaned["Content-Type"] == "application/json"


def test_build_log_record_uses_english_schema_and_captures_credentials(proxy_module):
    """Auth requests produce canonical English keys plus credentials."""
    body = json.dumps({"username": "admin", "password": "hunter2", "client_id": "http://ha/"})
    record = proxy_module.build_log_record(
        path="/auth/login_flow/flow-1",
        query="",
        method="POST",
        headers={
            "X-Real-IP": "203.0.113.9",
            "Content-Type": "application/json",
            "User-Agent": "python-requests/2.32",
        },
        raw_body=body,
        peer="172.18.0.1",
    )
    assert record["source_ip"] == "203.0.113.9"
    assert record["attack_category"] == "auth_probe"
    assert record["protocol"] == "http"
    assert record["port"] == 8123
    assert record["route"] == "auth/login_flow/flow-1"
    assert record["credentials"]["username"] == "admin"
    assert record["credentials"]["password"] == "hunter2"
    assert json.loads(record["payload"])["username"] == "admin"
    for legacy in ("IP-Adresse", "Angriffskategorie", "Payload", "Zeitstempel"):
        assert legacy not in record


def test_http_forwarding_strips_headers_and_logs_jsonl(proxy_module, tmp_path):
    """Requests are forwarded transparently, proxy headers stripped, JSONL logged."""

    async def scenario() -> None:
        upstream_runner, upstream_port = await _start_app(_upstream_app())
        proxy_app = proxy_module.create_app(
            upstream_url=f"http://127.0.0.1:{upstream_port}",
            log_dir=tmp_path,
        )
        proxy_runner, proxy_port = await _start_app(proxy_app)
        try:
            async with aiohttp.ClientSession() as session:
                # 1) Generic API request with spoofed attacker address.
                async with session.get(
                    f"http://127.0.0.1:{proxy_port}/api/states",
                    headers={
                        "X-Real-IP": "71.6.135.131",
                        "X-Forwarded-For": "71.6.135.131, 10.0.0.5",
                        "User-Agent": "curl/8.5.0",
                    },
                ) as response:
                    assert response.status == 200
                    echoed = await response.json()
                assert echoed["method"] == "GET"
                assert echoed["path"] == "/api/states"
                assert "x-forwarded-for" not in echoed["headers"]
                assert "x-real-ip" not in echoed["headers"]
                assert echoed["headers"]["user-agent"] == "curl/8.5.0"

                # 2) Auth request carrying credentials in the JSON body.
                async with session.post(
                    f"http://127.0.0.1:{proxy_port}/auth/login_flow",
                    headers={
                        "X-Forwarded-For": "203.0.113.7",
                        "Content-Type": "application/json",
                    },
                    data=json.dumps({"username": "root", "password": "toor"}),
                ) as response:
                    assert response.status == 200
                    auth_echo = await response.json()
                assert auth_echo["method"] == "POST"
                assert json.loads(auth_echo["body"])["username"] == "root"
                assert "x-forwarded-for" not in auth_echo["headers"]

                # 3) WebSocket upgrade through the proxy.
                async with session.ws_connect(
                    f"http://127.0.0.1:{proxy_port}/api/websocket",
                    headers={"X-Real-IP": "198.51.100.4"},
                ) as ws:
                    await ws.send_str("hello")
                    message = await ws.receive()
                    assert message.type == aiohttp.WSMsgType.TEXT
                    assert message.data == "echo:hello"
        finally:
            await proxy_runner.cleanup()
            await upstream_runner.cleanup()

        lines = (tmp_path / "requests.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(lines) == 3
        records = [json.loads(line) for line in lines]

        first = records[0]
        assert first["source_ip"] == "71.6.135.131"
        assert first["attack_category"] == "api_states"
        assert first["protocol"] == "http"
        assert first["port"] == 8123
        assert first["route"] == "api/states"
        assert first["method"] == "GET"
        assert first["websocket"] is False

        second = records[1]
        assert second["source_ip"] == "203.0.113.7"
        assert second["attack_category"] == "auth_probe"
        assert second["credentials"] == {"username": "root", "password": "toor"}
        assert second["captured_credentials"] == second["credentials"]
        assert json.loads(second["payload"]) == {"username": "root", "password": "toor"}

        third = records[2]
        assert third["source_ip"] == "198.51.100.4"
        assert third["route"] == "api/websocket"
        assert third["attack_category"] == "api_probe"
        assert third["websocket"] is True

        # The log uses the standardized English schema, not the old German keys.
        for record in records:
            for legacy in ("IP-Adresse", "Angriffskategorie", "Payload", "Zeitstempel"):
                assert legacy not in record

    asyncio.run(scenario())


def test_auth_token_form_body_is_captured(proxy_module):
    """Form-encoded /auth/token exchanges capture codes and refresh tokens."""
    record = proxy_module.build_log_record(
        path="/auth/token",
        query="",
        method="POST",
        headers={
            "X-Real-IP": "192.0.2.55",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        raw_body="grant_type=authorization_code&code=abc123&client_id=http%3A%2F%2Fha%2F",
        peer="172.18.0.1",
    )
    assert record["attack_category"] == "auth_probe"
    assert record["credentials"] == {
        "grant_type": "authorization_code",
        "code": "abc123",
        "client_id": "http://ha/",
    }


def test_proxy_returns_502_when_upstream_is_down(proxy_module, tmp_path):
    """An unreachable real-ha yields a clean 502 instead of crashing."""

    async def scenario() -> None:
        proxy_app = proxy_module.create_app(
            upstream_url="http://127.0.0.1:1",
            log_dir=tmp_path,
        )
        proxy_runner, proxy_port = await _start_app(proxy_app)
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"http://127.0.0.1:{proxy_port}/") as response:
                    assert response.status == 502
        finally:
            await proxy_runner.cleanup()

    asyncio.run(scenario())
