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
    ha_module.reset_state()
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
    assert ha_module.classify_route("auth/login_flow") == "auth_probe"
    assert ha_module.classify_route("auth/token") == "auth_probe"
    assert ha_module.classify_route("random/path") == "catch_all"


def test_classify_exploit_probes(ha_module):
    """Exploit-probe routes receive their own specific categories."""
    assert ha_module.classify_route("api/hassio/supervisor/info") == "hassio_probe"
    assert ha_module.classify_route("api/hassio_ingress/abc123/") == "hassio_ingress_probe"
    assert ha_module.classify_route("api/error_log") == "error_log_probe"
    assert ha_module.classify_route("local/../../etc/passwd") == "path_traversal"
    assert ha_module.classify_route("local/logo.png") == "local_file_probe"
    assert ha_module.classify_route("hacsfiles/custom-card.js") == "hacs_probe"


def test_api_states_returns_realistic_devices(client):
    """The emulated state API exposes plausible dummy devices."""
    response = client.get("/api/states")

    assert response.status_code == 200
    payload = response.get_json()
    assert {state["entity_id"] for state in payload} == {
        "lock.front_door",
        "alarm_control_panel.home_alarm",
        "camera.living_room",
        "climate.thermostat",
        "light.living_room",
        "sensor.power_consumption",
        "binary_sensor.motion_hallway",
    }


def test_api_state_single_entity(client):
    """GET /api/states/<entity_id> returns one entity with attributes."""
    response = client.get("/api/states/lock.front_door")

    assert response.status_code == 200
    payload = response.get_json()
    assert payload["state"] == "locked"
    assert payload["attributes"]["friendly_name"] == "Front Door Lock"

    missing = client.get("/api/states/lock.does_not_exist")
    assert missing.status_code == 404
    assert missing.get_json()["message"] == "Entity not found."


def test_api_config_looks_like_home_assistant(client):
    """The config API answers with a Home Assistant version and components."""
    response = client.get("/api/config")

    payload = response.get_json()
    assert payload["location_name"] == "Berlin Home"
    assert payload["version"].startswith("2026.")
    assert "mqtt" in payload["components"]
    assert "lock" in payload["components"]


def test_api_services_lists_domains(client):
    """GET /api/services returns the Home Assistant service registry shape."""
    response = client.get("/api/services")

    assert response.status_code == 200
    domains = {entry["domain"] for entry in response.get_json()}
    assert {"lock", "light", "alarm_control_panel", "camera", "climate"} <= domains


def test_service_call_mutates_lock_state(client):
    """POST /api/services/lock/unlock changes state returned by GET."""
    unlock = client.post(
        "/api/services/lock/unlock",
        json={"entity_id": "lock.front_door"},
    )
    assert unlock.status_code == 200
    changed = unlock.get_json()
    assert changed[0]["entity_id"] == "lock.front_door"
    assert changed[0]["state"] == "unlocked"

    state = client.get("/api/states/lock.front_door").get_json()
    assert state["state"] == "unlocked"

    lock = client.post("/api/services/lock/lock", json={"entity_id": "lock.front_door"})
    assert lock.get_json()[0]["state"] == "locked"


def test_service_call_mutates_light_and_rejects_unknown(client):
    """Service calls update light state and unknown entities return an error."""
    off = client.post(
        "/api/services/light/turn_off",
        json={"entity_id": "light.living_room"},
    )
    assert off.status_code == 200
    assert off.get_json()[0]["state"] == "off"
    assert client.get("/api/states/light.living_room").get_json()["state"] == "off"

    bad = client.post(
        "/api/services/light/turn_on",
        json={"entity_id": "light.missing"},
    )
    assert bad.status_code == 400
    assert bad.get_json()["code"] == "invalid_format"


def test_login_flow_captures_credentials_and_rejects_invalid(client, tmp_path):
    """The login flow records submitted credentials and answers invalid_auth."""
    flow = client.post(
        "/auth/login_flow",
        json={
            "client_id": "http://127.0.0.1:8123/",
            "handler": ["homeassistant", None],
            "redirect_uri": "http://127.0.0.1:8123/",
        },
    )
    assert flow.status_code == 200
    flow_payload = flow.get_json()
    assert flow_payload["type"] == "form"
    assert flow_payload["step_id"] == "init"
    flow_id = flow_payload["flow_id"]

    answer = client.post(
        f"/auth/login_flow/{flow_id}",
        json={"client_id": "http://127.0.0.1:8123/", "username": "root", "password": "toor"},
    )
    assert answer.status_code == 200
    payload = answer.get_json()
    assert payload["type"] == "form"
    assert payload["errors"]["base"] == "invalid_auth"

    records = read_records(tmp_path)
    assert len(records) == 2
    login_record = records[-1]
    assert login_record["Angriffskategorie"] == "auth_probe"
    assert login_record["credentials"]["username"] == "root"
    assert login_record["credentials"]["password"] == "toor"
    assert json.loads(login_record["Payload"])["username"] == "root"


def test_login_flow_success_and_token_exchange(client, tmp_path):
    """Decoy credentials succeed and yield a token from /auth/token."""
    flow = client.post(
        "/auth/login_flow",
        json={
            "client_id": "http://127.0.0.1:8123/",
            "handler": ["homeassistant", None],
            "redirect_uri": "http://127.0.0.1:8123/",
        },
    ).get_json()
    result = client.post(
        f"/auth/login_flow/{flow['flow_id']}",
        json={
            "client_id": "http://127.0.0.1:8123/",
            "username": "admin",
            "password": "homeassistant",
        },
    ).get_json()
    assert result["type"] == "create_entry"
    code = result["result"]

    token = client.post(
        "/auth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "http://127.0.0.1:8123/",
        },
    )
    assert token.status_code == 200
    tokens = token.get_json()
    assert tokens["token_type"] == "Bearer"
    assert tokens["access_token"].count(".") == 2
    assert tokens["expires_in"] == 1800

    refresh = client.post(
        "/auth/token",
        data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]},
    )
    assert refresh.status_code == 200
    assert refresh.get_json()["token_type"] == "Bearer"

    bad = client.post("/auth/token", data={"grant_type": "authorization_code", "code": "bogus"})
    assert bad.status_code == 400
    assert bad.get_json()["error"] == "invalid_grant"

    records = read_records(tmp_path)
    assert records[-1]["Angriffskategorie"] == "auth_probe"
    assert records[-1]["credentials"]["code"] == "bogus"


def test_login_page_served_on_root_and_authorize(client):
    """Root and /auth/authorize serve a Home Assistant login UI."""
    for path in ("/", "/auth/authorize?redirect_uri=http://localhost:8123/"):
        response = client.get(path)
        assert response.status_code == 200
        assert b"Home Assistant" in response.data
        assert b'name="username"' in response.data
        assert b'name="password"' in response.data


def test_exploit_probes_classified_and_answered(client, tmp_path):
    """Hassio, error_log, local/HACS and traversal probes get specific tags."""
    hassio = client.get("/api/hassio/supervisor/info")
    assert hassio.status_code == 401
    assert hassio.get_json()["result"] == "error"

    ingress = client.get("/api/hassio_ingress/token123/dashboard")
    assert ingress.status_code == 401

    error_log = client.get("/api/error_log")
    assert error_log.status_code == 200
    assert b"ERROR" in error_log.data

    local = client.get("/local/logo.png")
    assert local.status_code == 404

    hacs = client.get("/hacsfiles/lovelace-card.js")
    assert hacs.status_code == 404

    passwd = client.get("/local/../../etc/passwd")
    assert passwd.status_code == 200
    assert b"root:x:0:0" in passwd.data

    records = read_records(tmp_path)
    categories = [record["Angriffskategorie"] for record in records]
    assert categories == [
        "hassio_probe",
        "hassio_ingress_probe",
        "error_log_probe",
        "local_file_probe",
        "hacs_probe",
        "path_traversal",
    ]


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
