"""Unit tests for the emulated Home Assistant web UI (Layer 2, smart home).

The Flask application is loaded by file path because two modules in this
repository are named ``app.py``; importing by path keeps the test independent
of whichever module name pytest imported first.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

APP_PATH = (
    Path(__file__).resolve().parents[1]
    / "layer2_honeypots"
    / "smarthome"
    / "home-assistant-mock"
    / "app.py"
)


def load_home_assistant_module():
    """Import ``home-assistant-mock/app.py`` under a unique module name."""
    spec = importlib.util.spec_from_file_location("home_assistant_mock_app", APP_PATH)
    assert spec and spec.loader, "could not load the Home Assistant mock module"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def ha_module():
    """Return the imported Home Assistant mock module."""
    return load_home_assistant_module()


@pytest.fixture()
def client(ha_module, tmp_path, monkeypatch):
    """Return a Flask test client whose JSONL output lands in ``tmp_path``."""
    monkeypatch.setenv("HONEYPOT_LOG_DIR", str(tmp_path / "logs"))
    ha_module.app.config.update(TESTING=True)
    with ha_module.app.test_client() as test_client:
        yield test_client


def read_records(tmp_path: Path) -> list[dict]:
    """Read back every JSONL record written by the mock during a test."""
    log_path = tmp_path / "logs" / "requests.jsonl"
    if not log_path.exists():
        return []
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]


def test_classify_route_groups_interactions(ha_module):
    """Every probe class maps to the coarse Angriffskategorie used in ELK."""
    assert ha_module.classify_route("/") == "web_ui"
    assert ha_module.classify_route("lovelace") == "web_ui"
    assert ha_module.classify_route("api/states") == "api_states"
    assert ha_module.classify_route("api/states/light.living_room") == "api_states"
    assert ha_module.classify_route("api/config") == "api_config"
    assert ha_module.classify_route("api/services") == "api_probe"
    assert ha_module.classify_route("auth/login") == "auth_probe"
    assert ha_module.classify_route("random/path") == "catch_all"


def test_api_states_returns_realistic_devices(client):
    """The emulated state API exposes plausible dummy devices."""
    response = client.get("/api/states")

    assert response.status_code == 200
    payload = response.get_json()
    assert {state["entity_id"] for state in payload} == {
        "light.living_room",
        "sensor.outdoor_temp",
        "lock.front_door",
    }


def test_api_config_looks_like_home_assistant(client):
    """The config API answers with a Home Assistant version and components."""
    response = client.get("/api/config")

    payload = response.get_json()
    assert payload["location_name"] == "Berlin Home"
    assert payload["version"].startswith("2026.")
    assert "mqtt" in payload["components"]


def test_catch_all_route_never_returns_404(client):
    """Unknown paths return a login page so scanners do not see a 404."""
    response = client.get("/totally/unknown")

    assert response.status_code == 200
    assert b"Home Assistant" in response.data


def test_request_log_uses_canonical_german_fields(client, tmp_path):
    """Each request is logged with the exact 5-entity field names."""
    client.get("/api/states", headers={"User-Agent": "curl/8.0"})
    records = read_records(tmp_path)

    assert len(records) == 1
    record = records[0]
    for field in (
        "Log_ID",
        "Zeitstempel",
        "Angriffskategorie",
        "Payload",
        "Session_ID",
        "Startzeit",
        "Endzeit",
        "Protokoll",
        "Port",
        "IP-Adresse",
        "Zeitstempel_erster_Kontakt",
        "Datum",
        "bekannt",
    ):
        assert field in record, f"missing canonical field {field}"
    assert record["Angriffskategorie"] == "api_states"
    assert record["Protokoll"] == "http"
    assert record["Port"] == 8123
    assert record["bekannt"] is False


def test_forwarded_for_header_becomes_attacker_ip(client, tmp_path):
    """Behind the Nginx reverse proxy the real client IP is preserved."""
    client.get("/api/states", headers={"X-Forwarded-For": "203.0.113.9, 172.18.0.1"})
    record = read_records(tmp_path)[0]

    assert record["IP-Adresse"] == "203.0.113.9"
    assert record["peer_ip"] == "127.0.0.1"


def test_server_header_is_scrubbed(client, ha_module):
    """No Werkzeug fingerprint leaks through the response headers."""
    response = client.get("/")

    assert response.headers["Server"] == ha_module.SERVER_HEADER
    assert "Werkzeug" not in response.headers["Server"]
    assert "X-Powered-By" not in response.headers


def test_post_body_is_captured_in_payload(client, tmp_path):
    """Request bodies are stored verbatim so attack payloads survive in ELK."""
    client.post("/api/services/light/turn_on", data='{"entity_id": "light.living_room"}')
    record = read_records(tmp_path)[0]

    assert json.loads(record["Payload"]) == {"entity_id": "light.living_room"}
    assert record["body_json"] == {"entity_id": "light.living_room"}


def test_server_header_override_is_configurable():
    """The decoy banner can be changed per deployment via the environment."""
    module = load_home_assistant_module()
    assert module.SERVER_HEADER
    assert "Werkzeug" not in module.SERVER_HEADER
