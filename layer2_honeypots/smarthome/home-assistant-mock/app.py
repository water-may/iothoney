"""Emulated Home Assistant instance for the smart-home honeypot.

The mock imitates a small but believable Home Assistant installation:

* a Home Assistant-styled login UI on ``/`` and ``/auth/authorize``;
* the real login-flow / token JSON protocol (``/auth/login_flow``,
  ``/auth/token``) with decoy accounts so credential-stuffing bots walk the
  full authentication chain while every submitted username/password/token is
  captured in the JSONL log;
* a stateful REST API (``/api/``, ``/api/config``, ``/api/states``,
  ``/api/services``) backed by realistic IoT entities whose state is mutated by
  ``POST /api/services/<domain>/<service>`` calls;
* exploit-probe traps for Home Assistant Supervisor, ingress, error-log,
  static-file and path-traversal probes, each tagged with its own
  ``Angriffskategorie``;
* best-effort mirroring of device state changes onto the MQTT mock broker so
  the smart-home layer feels like one system.

Every request is written as JSONL using the canonical German data-model fields
from AGENTS.md. The Server header is scrubbed and the first ``X-Forwarded-For``
entry is used as the attacker IP, exactly like the previous version.

Run with::

    python app.py          # 0.0.0.0:8123 behind the Layer 1 Nginx proxy
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import secrets
import socket
import time
import uuid
from urllib.parse import unquote

from flask import Flask, Response, jsonify, request
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)

# Value of the "Server" header. A stock Werkzeug banner tells an attacker
# immediately that this is not a real Home Assistant install.
SERVER_HEADER = os.environ.get("HONEYPOT_SERVER_HEADER", "nginx/1.18.0 (Ubuntu)")

#: Decoy accounts accepted by the login flow. Real Home Assistant has no
#: default password, but bots try these combinations constantly; accepting them
#: lets the honeypot observe the follow-up token exchange and API abuse.
DECOY_ACCOUNTS: dict[str, set[str]] = {
    "admin": {"admin", "homeassistant", "password", "12345"},
    "homeassistant": {"homeassistant"},
}

HA_VERSION = "2026.11.3"
HA_LOCATION = "Berlin Home"

JWT_SECRET = os.environ.get("HONEYPOT_JWT_SECRET", "honeypot-decoy-signing-key")


class ScrubbedRequestHandler(WSGIRequestHandler):
    """Override Werkzeug's transport-level framework banner."""

    def version_string(self) -> str:
        """Return the configured decoy banner instead of a Werkzeug version."""
        return SERVER_HEADER

    def send_response(self, code: int, message: str | None = None) -> None:
        """Send status and date without adding a second Server header."""
        self.log_request(code)
        self.send_response_only(code, message)
        self.send_header("Date", self.date_time_string())


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Stateful smart-home devices
# ---------------------------------------------------------------------------


def _initial_states() -> dict[str, dict]:
    """Build the initial in-memory entity registry with realistic attributes."""
    now = utc_now()
    raw = [
        {
            "entity_id": "lock.front_door",
            "state": "locked",
            "attributes": {
                "friendly_name": "Front Door Lock",
                "battery_level": 86,
                "changed_by": "keypad",
                "code_format": None,
                "supported_features": 0,
            },
        },
        {
            "entity_id": "alarm_control_panel.home_alarm",
            "state": "armed_away",
            "attributes": {
                "friendly_name": "Home Alarm",
                "code_format": "number",
                "changed_by": "Admin",
                "code_arm_required": True,
                "supported_features": 3,
            },
        },
        {
            "entity_id": "camera.living_room",
            "state": "idle",
            "attributes": {
                "friendly_name": "Living Room Camera",
                "brand": "Reolink",
                "model": "RLC-520A",
                "motion_detection": True,
                "still_image_url": "/local/camera_living_room.jpg",
                "supported_features": 1,
            },
        },
        {
            "entity_id": "climate.thermostat",
            "state": "heat",
            "attributes": {
                "friendly_name": "Thermostat",
                "hvac_modes": ["off", "heat", "cool", "auto"],
                "current_temperature": 21.4,
                "temperature": 21.0,
                "target_temp_step": 0.5,
                "min_temp": 7.0,
                "max_temp": 35.0,
                "unit_of_measurement": "°C",
            },
        },
        {
            "entity_id": "light.living_room",
            "state": "on",
            "attributes": {
                "friendly_name": "Living Room Light",
                "brightness": 210,
                "color_mode": "brightness",
                "supported_color_modes": ["brightness"],
                "supported_features": 0,
            },
        },
        {
            "entity_id": "sensor.power_consumption",
            "state": "231.4",
            "attributes": {
                "friendly_name": "Power Consumption",
                "unit_of_measurement": "W",
                "device_class": "power",
                "state_class": "measurement",
                "last_reset": now,
            },
        },
        {
            "entity_id": "binary_sensor.motion_hallway",
            "state": "off",
            "attributes": {
                "friendly_name": "Hallway Motion",
                "device_class": "motion",
                "off_delay": 30,
            },
        },
    ]
    return {
        entity["entity_id"]: {
            **entity,
            "last_changed": now,
            "last_updated": now,
            "context": {"id": uuid.uuid4().hex, "parent_id": None, "user_id": None},
        }
        for entity in raw
    }


DEVICE_STATES: dict[str, dict] = _initial_states()


def reset_state() -> None:
    """Reset every entity back to its initial state (used by tests/restarts)."""
    DEVICE_STATES.clear()
    DEVICE_STATES.update(_initial_states())


def _touch(entity: dict) -> None:
    """Update the HA-style timestamp/context fields after a state change."""
    now = utc_now()
    entity["last_changed"] = now
    entity["last_updated"] = now
    entity["context"] = {"id": uuid.uuid4().hex, "parent_id": None, "user_id": None}


def get_states() -> list[dict]:
    """Return a deep-enough copy of every entity state (new list each call)."""
    return [json.loads(json.dumps(entity)) for entity in DEVICE_STATES.values()]


#: Services exposed by ``GET /api/services`` (Home Assistant shape).
SERVICE_REGISTRY: list[dict] = [
    {
        "domain": "lock",
        "services": {
            "lock": {"name": "Lock", "description": "Lock all or specified locks."},
            "unlock": {"name": "Unlock", "description": "Unlock all or specified locks."},
        },
    },
    {
        "domain": "light",
        "services": {
            "turn_on": {"name": "Turn on", "description": "Turn a light on."},
            "turn_off": {"name": "Turn off", "description": "Turn a light off."},
            "toggle": {"name": "Toggle", "description": "Toggle a light."},
        },
    },
    {
        "domain": "alarm_control_panel",
        "services": {
            "alarm_arm_away": {"name": "Arm away", "description": "Arm the alarm away."},
            "alarm_arm_home": {"name": "Arm home", "description": "Arm the alarm home."},
            "alarm_disarm": {"name": "Disarm", "description": "Disarm the alarm."},
        },
    },
    {
        "domain": "camera",
        "services": {
            "turn_on": {"name": "Turn on", "description": "Enable camera motion detection."},
            "turn_off": {"name": "Turn off", "description": "Disable camera motion detection."},
            "record": {"name": "Record", "description": "Start a recording."},
        },
    },
    {
        "domain": "climate",
        "services": {
            "set_temperature": {"name": "Set temperature", "description": "Set target temperature."},
            "turn_on": {"name": "Turn on", "description": "Turn the thermostat on."},
            "turn_off": {"name": "Turn off", "description": "Turn the thermostat off."},
        },
    },
    {
        "domain": "homeassistant",
        "services": {
            "turn_on": {"name": "Turn on", "description": "Turn on one or more entities."},
            "turn_off": {"name": "Turn off", "description": "Turn off one or more entities."},
            "toggle": {"name": "Toggle", "description": "Toggle one or more entities."},
        },
    },
]

#: Flat lookup of known services per domain.
_KNOWN_SERVICES: dict[str, set[str]] = {
    entry["domain"]: set(entry["services"]) for entry in SERVICE_REGISTRY
}


def apply_service(domain: str, service: str, data: dict) -> tuple[list[dict], int, dict | None]:
    """Apply a Home Assistant service call to the in-memory device state.

    Returns ``(changed_states, http_status, error_payload)``. A successful call
    returns the list of updated state objects, exactly like Home Assistant's
    ``POST /api/services/<domain>/<service>`` endpoint. Unknown entities or
    services produce a Home Assistant-style JSON error.
    """
    if domain not in _KNOWN_SERVICES:
        # Unknown domains are accepted by real HA as long as the service exists
        # somewhere; be permissive and treat it as a no-op for known entities.
        if service not in {"turn_on", "turn_off", "toggle"}:
            return [], 400, {"code": "not_found", "message": "Service not found."}

    entity_ids = data.get("entity_id")
    if entity_ids is None:
        # No entity_id: apply to every entity belonging to the domain.
        entity_ids = [eid for eid in DEVICE_STATES if eid.split(".")[0] == domain]
    elif isinstance(entity_ids, str):
        entity_ids = [entity_ids]
    elif not isinstance(entity_ids, list):
        return [], 400, {"code": "invalid_format", "message": "entity_id must be a string or list."}

    changed: list[dict] = []
    for entity_id in entity_ids:
        entity = DEVICE_STATES.get(entity_id)
        if entity is None:
            return [], 400, {
                "code": "invalid_format",
                "message": f"Entity {entity_id} not found.",
            }
        entity_domain = entity_id.split(".")[0]
        effective_service = service
        effective_domain = domain

        # Generic homeassistant.* services dispatch to the entity's domain.
        if domain == "homeassistant":
            effective_domain = entity_domain

        if not _apply_entity_service(entity, effective_domain, effective_service, data):
            # Domain mismatch: HA silently skips entities not supporting the domain.
            continue
        _touch(entity)
        changed.append(json.loads(json.dumps(entity)))
        mirror_state_to_mqtt(entity)

    return changed, 200, None


def _apply_entity_service(entity: dict, domain: str, service: str, data: dict) -> bool:
    """Mutate one entity in place; return False when it does not support the service."""
    entity_id = entity["entity_id"]
    entity_domain = entity_id.split(".")[0]
    if domain != entity_domain:
        return False

    if entity_domain == "lock":
        if service == "lock":
            entity["state"] = "locked"
        elif service == "unlock":
            entity["state"] = "unlocked"
        else:
            return False
    elif entity_domain == "light":
        if service == "turn_on":
            entity["state"] = "on"
            brightness = data.get("brightness")
            if isinstance(brightness, (int, float)):
                entity["attributes"]["brightness"] = int(brightness)
        elif service == "turn_off":
            entity["state"] = "off"
        elif service == "toggle":
            entity["state"] = "off" if entity["state"] == "on" else "on"
        else:
            return False
    elif entity_domain == "alarm_control_panel":
        mapping = {
            "alarm_arm_away": "armed_away",
            "alarm_arm_home": "armed_home",
            "alarm_disarm": "disarmed",
        }
        if service not in mapping:
            return False
        entity["state"] = mapping[service]
        entity["attributes"]["changed_by"] = "service"
    elif entity_domain == "camera":
        if service == "turn_on":
            entity["state"] = "recording"
            entity["attributes"]["motion_detection"] = True
        elif service == "turn_off":
            entity["state"] = "idle"
            entity["attributes"]["motion_detection"] = False
        elif service == "record":
            entity["state"] = "recording"
        else:
            return False
    elif entity_domain == "climate":
        if service == "set_temperature":
            temperature = data.get("temperature")
            if isinstance(temperature, (int, float)):
                entity["attributes"]["temperature"] = float(temperature)
        elif service == "turn_on":
            entity["state"] = "heat"
        elif service == "turn_off":
            entity["state"] = "off"
        else:
            return False
    elif entity_domain == "binary_sensor":
        # Read-only sensor: accept the call as a no-op so probes still get 200.
        if service not in {"turn_on", "turn_off", "toggle"}:
            return False
    else:
        # sensor.* is read-only; accept generic services as no-ops.
        if service not in {"turn_on", "turn_off", "toggle"}:
            return False
    return True


# ---------------------------------------------------------------------------
# MQTT mirroring (best effort; never blocks or breaks an HTTP response)
# ---------------------------------------------------------------------------


def _mqtt_string(value: str) -> bytes:
    """Encode an MQTT length-prefixed UTF-8 string."""
    raw = value.encode("utf-8")
    return len(raw).to_bytes(2, "big") + raw


def _mqtt_packet(packet_type: int, payload: bytes) -> bytes:
    """Build one MQTT 3.1.1 frame with a variable-length remaining length."""
    encoded = bytearray()
    length = len(payload)
    while True:
        byte = length % 128
        length //= 128
        if length:
            byte |= 0x80
        encoded.append(byte)
        if not length:
            break
    return bytes([packet_type << 4]) + bytes(encoded) + payload


def _state_topic_and_payload(entity: dict) -> tuple[str, str]:
    """Map an entity state object to its Home Assistant MQTT state topic/payload."""
    domain, object_id = entity["entity_id"].split(".", 1)
    topic = f"homeassistant/{domain}/{object_id}/state"
    attrs = entity["attributes"]
    if domain == "light":
        payload: dict = {"state": entity["state"]}
        if "brightness" in attrs:
            payload["brightness"] = attrs["brightness"]
    elif domain == "sensor":
        try:
            value: object = float(entity["state"])
        except (TypeError, ValueError):
            value = entity["state"]
        payload = {"value": value, "unit": attrs.get("unit_of_measurement", "")}
    elif domain == "climate":
        payload = {"mode": entity["state"], "temperature": attrs.get("temperature")}
    else:
        payload = {"state": entity["state"]}
    return topic, json.dumps(payload)


def mirror_state_to_mqtt(entity: dict) -> None:
    """Publish one entity state change to the MQTT mock broker (best effort).

    Skipped while ``TESTING`` is set so unit tests never attempt DNS/network
    lookups. Any broker error is swallowed: the REST API response must never
    depend on the MQTT layer being reachable.
    """
    if app.config.get("TESTING"):
        return
    host = os.environ.get("HONEYPOT_MQTT_HOST", "").strip()
    if not host:
        return
    try:
        port = int(os.environ.get("HONEYPOT_MQTT_PORT", "1883"))
    except ValueError:
        port = 1883
    topic, payload = _state_topic_and_payload(entity)
    client_id = f"ha-mock-{uuid.uuid4().hex[:8]}"
    connect = (
        _mqtt_string("MQTT")
        + bytes([4, 0x02])
        + (30).to_bytes(2, "big")
        + _mqtt_string(client_id)
    )
    try:
        with socket.create_connection((host, port), timeout=0.5) as connection:
            connection.settimeout(0.5)
            connection.sendall(_mqtt_packet(1, connect))
            try:
                connection.recv(4)  # CONNACK
            except socket.timeout:
                pass
            connection.sendall(_mqtt_packet(3, _mqtt_string(topic) + payload.encode("utf-8")))
            connection.sendall(_mqtt_packet(14, b""))
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Authentication flows and decoy tokens
# ---------------------------------------------------------------------------

LOGIN_FLOWS: dict[str, dict] = {}
AUTH_CODES: dict[str, dict] = {}
REFRESH_TOKENS: dict[str, dict] = {}
ACTIVE_TOKENS: set[str] = set()

LOGIN_SCHEMA = [
    {"type": "string", "name": "username", "required": True},
    {"type": "string", "name": "password", "required": True},
    {"type": "string", "name": "language", "optional": True},
]


def _b64url(raw: bytes) -> str:
    """Base64url-encode without padding (JWT style)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def issue_token(username: str, client_id: str) -> dict:
    """Mint a realistic-looking Home Assistant JWT access/refresh token pair."""
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(
        json.dumps(
            {
                "iss": client_id,
                "iat": now,
                "exp": now + 1800,
                "sub": username,
                "name": username,
                "ha_auth_provider": "homeassistant",
            },
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = _b64url(hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest())
    access_token = f"{header}.{payload}.{signature}"
    refresh_token = f"{uuid.uuid4().hex}.{secrets.token_urlsafe(24)}"
    ACTIVE_TOKENS.add(access_token)
    REFRESH_TOKENS[refresh_token] = {"username": username, "client_id": client_id}
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 1800,
        "refresh_token": refresh_token,
        "ha_auth_provider": "homeassistant",
    }


def _login_form(flow_id: str, flow: dict, errors: dict | None = None) -> dict:
    """Build the Home Assistant login-flow form response for ``step_id: init``."""
    return {
        "flow_id": flow_id,
        "type": "form",
        "step_id": "init",
        "title": "Home Assistant Local",
        "schema": LOGIN_SCHEMA,
        "data_schema": LOGIN_SCHEMA,
        "errors": errors or {},
        "description_placeholders": None,
        "client_id": flow.get("client_id"),
        "handler": flow.get("handler", ["homeassistant", None]),
        "context": None,
    }


def create_login_flow(data: dict) -> str:
    """Register a new login flow and return its ``flow_id``."""
    flow_id = uuid.uuid4().hex
    handler = data.get("handler") or ["homeassistant", None]
    if isinstance(handler, str):
        handler = [handler, None]
    LOGIN_FLOWS[flow_id] = {
        "client_id": data.get("client_id", "http://localhost:8123/"),
        "handler": handler,
        "redirect_uri": data.get("redirect_uri"),
        "created": utc_now(),
    }
    return flow_id


def complete_login_flow(flow_id: str, data: dict) -> dict:
    """Evaluate submitted credentials for a flow and return the HA response.

    Wrong credentials return the same ``invalid_auth`` error shape as real
    Home Assistant so scripted bots keep retrying (and keep getting logged).
    """
    flow = LOGIN_FLOWS.get(flow_id)
    if flow is None:
        return {"errors": {"base": "invalid_request"}, "type": "form", "step_id": "init"}

    username = data.get("username")
    password = data.get("password")
    if not username or not password:
        return _login_form(flow_id, flow, {"base": "invalid_auth"})

    if password not in DECOY_ACCOUNTS.get(str(username), set()):
        return _login_form(flow_id, flow, {"base": "invalid_auth"})

    code = secrets.token_urlsafe(24)
    AUTH_CODES[code] = {
        "username": username,
        "client_id": flow.get("client_id"),
        "flow_id": flow_id,
        "created": utc_now(),
    }
    LOGIN_FLOWS.pop(flow_id, None)
    return {
        "type": "create_entry",
        "title": username,
        "result": code,
        "description": "Login successful",
        "description_placeholders": None,
        "flow_id": flow_id,
    }


# ---------------------------------------------------------------------------
# Exploit-probe traps
# ---------------------------------------------------------------------------

FAKE_ERROR_LOG = """2026-11-24 03:12:41.118 ERROR (MainThread) [homeassistant.bootstrap] Error setting up integration mqtt - received exception
Traceback (most recent call last):
  File "/usr/src/homeassistant/homeassistant/config_entries.py", line 692, in async_setup
    result = await component.async_setup_entry(hass, self)
  File "/usr/src/homeassistant/homeassistant/components/mqtt/client.py", line 1024, in async_setup_entry
    await client.async_connect()
OSError: [Errno 111] Connection refused
2026-11-24 03:15:09.442 WARNING (MainThread) [homeassistant.components.http] Legacy API password authentication is deprecated
2026-11-24 04:02:17.004 ERROR (MainThread) [homeassistant.components.camera] Error requesting stream from camera.living_room: 401 Unauthorized
2026-11-24 05:41:55.771 WARNING (MainThread) [homeassistant.components.lock] Lock front_door responded slowly (4.8s)
2026-11-24 06:00:02.913 INFO (MainThread) [homeassistant.components.hassio] Supervisor version 2026.10.2 detected
"""

FAKE_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
homeassistant:x:1000:1000:Home Assistant:/config:/bin/bash
"""

NGINX_404 = (
    "<html><head><title>404 Not Found</title></head>"
    "<body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>"
)


# ---------------------------------------------------------------------------
# Request classification and logging
# ---------------------------------------------------------------------------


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


def classify_route(path: str) -> str:
    """Map a request path to a coarse attack category (``Angriffskategorie``).

    Exploit-probe routes are checked first so they get their own specific tag
    instead of falling into the generic ``api_probe`` / ``catch_all`` buckets.
    """
    raw = path or ""
    decoded = unquote(raw)
    clean = decoded.strip("/")

    if is_path_traversal(raw):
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


def extract_captured_credentials(path: str, method: str, parsed_json: object) -> dict | None:
    """Pull usernames/passwords/tokens out of auth requests for the log.

    Works for both JSON and form-encoded bodies because Home Assistant's
    ``/auth/token`` endpoint is a standard OAuth2 form POST while the login
    flow uses JSON.
    """
    clean = unquote(path or "").strip("/")
    if method != "POST":
        return None
    data: dict = {}
    if isinstance(parsed_json, dict):
        data = parsed_json
    elif request.form:
        data = request.form.to_dict()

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


def write_log(route_name: str, captured: dict | None = None) -> None:
    """Append one JSONL record describing the current request.

    The record carries the ``Log_Entry``, ``Session`` and ``Attacker`` fields
    with the exact names mandated by AGENTS.md and the legacy English keys
    consumed by the existing Logstash pipeline. Captured auth material is kept
    both in ``Payload`` (raw body) and in a structured ``credentials`` field.
    """
    raw_body = request.get_data(as_text=True)[:4000]
    parsed_json = None
    if raw_body:
        try:
            parsed_json = json.loads(raw_body)
        except ValueError:
            parsed_json = None

    # Prefer forwarded client IP when behind a reverse proxy later, falling back to peer IP
    client_ip = (
        request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
    )

    now = datetime.now(timezone.utc).isoformat()
    category = classify_route(route_name)

    record = {
        # --- canonical data model fields (AGENTS.md) ---
        "Log_ID": str(uuid.uuid4()),
        "Zeitstempel": now,
        "Angriffskategorie": category,
        "Payload": raw_body,
        "Session_ID": str(uuid.uuid4()),
        "Startzeit": now,
        "Endzeit": now,
        "Protokoll": "http",
        "Port": 8123,
        "IP-Adresse": client_ip,
        "Zeitstempel_erster_Kontakt": now,
        "Datum": now,
        "bekannt": False,
        # --- legacy keys, consumed by the current Logstash pipeline ---
        "event_id": str(uuid.uuid4()),
        "timestamp": now,
        "service": "smart-home",
        "service_name": "home-assistant-mock",
        "protocol": "http",
        "port": 8123,
        "route": route_name,
        "category": category,
        "src_ip": client_ip,
        "peer_ip": request.remote_addr,
        "method": request.method,
        "path": request.path,
        "query_string": request.query_string.decode("utf-8", errors="replace"),
        "user_agent": request.headers.get("User-Agent", ""),
        "headers": dict(request.headers),
        "body_raw": raw_body,
        "body_json": parsed_json,
    }
    if captured:
        record["credentials"] = captured
        record["captured_credentials"] = captured

    log_dir = os.environ.get("HONEYPOT_LOG_DIR", "/logs/mock-ha")
    os.makedirs(log_dir, exist_ok=True)
    with open(os.path.join(log_dir, "requests.jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.after_request
def scrub_response_headers(response):
    """Remove framework fingerprints from every response.

    Werkzeug's development server adds ``Server: Werkzeug/x.y Python/...`` to
    every response, which is a dead giveaway for a honeypot. The header is
    replaced with a plausible nginx banner and ``X-Powered-By`` (added by some
    WSGI layers) is removed entirely.
    """
    response.headers["Server"] = SERVER_HEADER
    response.headers.pop("X-Powered-By", None)
    return response


# ---------------------------------------------------------------------------
# Login page HTML
# ---------------------------------------------------------------------------

LOGIN_PAGE_CSS = """
:root { --primary:#03a9f4; --danger:#db4437; --bg:#f2f4f8; --card:#ffffff; }
* { box-sizing:border-box; }
body { margin:0; font-family:"Roboto","Noto Sans",Helvetica,Arial,sans-serif;
       background:linear-gradient(160deg,#e8f4fd 0%,#f7f9fc 55%,#eef1f6 100%);
       min-height:100vh; display:flex; align-items:center; justify-content:center; }
.ha-card { width:min(400px,92vw); background:var(--card); border-radius:12px;
           box-shadow:0 8px 32px rgba(0,0,0,.14); padding:36px 32px 28px; text-align:center; }
.ha-logo { font-size:34px; color:var(--primary); margin-bottom:6px; }
h1 { font-size:22px; font-weight:400; color:#212121; margin:0 0 4px; }
.sub { color:#616161; font-size:14px; margin:0 0 24px; }
label { display:block; text-align:left; font-size:13px; color:#616161; margin:14px 0 6px; }
input[type=text], input[type=password] { width:100%; padding:12px 14px; font-size:15px;
       border:1px solid #cfd8dc; border-radius:6px; outline:none; transition:border .15s; }
input:focus { border-color:var(--primary); box-shadow:0 0 0 2px rgba(3,169,244,.2); }
.row { display:flex; align-items:center; justify-content:space-between; margin:16px 0 22px; font-size:13px; color:#616161; }
button { width:100%; padding:12px; background:var(--primary); color:#fff; border:0;
         border-radius:6px; font-size:15px; font-weight:500; letter-spacing:.02em; cursor:pointer; }
button:hover { background:#0288d1; }
button:disabled { opacity:.6; cursor:default; }
.error { display:none; background:#fdecea; color:var(--danger); border-radius:6px;
         padding:10px 12px; font-size:13px; margin-bottom:16px; text-align:left; }
.error.show { display:block; }
.footer { margin-top:22px; font-size:12px; color:#9e9e9e; }
.footer a { color:#9e9e9e; text-decoration:none; }
"""

LOGIN_PAGE_JS = """
const form = document.getElementById('login-form');
const errorBox = document.getElementById('login-error');
const button = document.getElementById('login-button');
form.addEventListener('submit', async (event) => {
  event.preventDefault();
  errorBox.classList.remove('show');
  button.disabled = true;
  button.textContent = 'Logging in...';
  const clientId = window.location.origin + '/';
  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  try {
    const flowResp = await fetch('/auth/login_flow', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({client_id: clientId, handler: ['homeassistant', null], redirect_uri: clientId})
    });
    const flow = await flowResp.json();
    const resultResp = await fetch('/auth/login_flow/' + flow.flow_id, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({client_id: clientId, username, password})
    });
    const result = await resultResp.json();
    if (result.errors && result.errors.base) {
      errorBox.textContent = 'Invalid username or password';
      errorBox.classList.add('show');
    } else if (result.type === 'create_entry') {
      window.location.href = '/lovelace/0';
      return;
    }
  } catch (err) {
    errorBox.textContent = 'Unable to connect to Home Assistant';
    errorBox.classList.add('show');
  }
  button.disabled = false;
  button.textContent = 'Log in';
});
"""


def render_login_page(authorize: bool = False) -> str:
    """Render a Home Assistant-styled login/authorize page as static HTML."""
    heading = "Login" if authorize else "Sign in to Home Assistant"
    sub = (
        "You are about to give access to Home Assistant."
        if authorize
        else "Enter your credentials to access your smart home."
    )
    extra = ""
    if authorize:
        redirect_uri = request.args.get("redirect_uri", "http://localhost:8123/")
        extra = f'<p class="sub" style="font-size:12px;word-break:break-all;">{redirect_uri}</p>'
        heading = "Authorize Home Assistant"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{heading} – Home Assistant</title>
<style>{LOGIN_PAGE_CSS}</style>
</head>
<body>
<main class="ha-card">
  <div class="ha-logo" aria-hidden="true">&#8962;</div>
  <h1>{heading}</h1>
  <p class="sub">{sub}</p>
  {extra}
  <div id="login-error" class="error" role="alert"></div>
  <form id="login-form" method="post" action="/auth/login_flow" autocomplete="on">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" autocomplete="username" required autofocus>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <div class="row">
      <span>Home Assistant Local</span>
      <label style="margin:0;display:flex;gap:6px;align-items:center;">
        <input type="checkbox" name="remember" style="width:auto;"> Remember this computer
      </label>
    </div>
    <button id="login-button" type="submit">Log in</button>
  </form>
  <div class="footer">Home Assistant {HA_VERSION} &middot; {HA_LOCATION}</div>
</main>
<script>{LOGIN_PAGE_JS}</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# HTTP dispatcher
# ---------------------------------------------------------------------------

HTML_HEADERS = {"Content-Type": "text/html; charset=utf-8"}


def _json_or_form() -> dict:
    """Parse a JSON or form-encoded request body into a plain dict."""
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        return data
    if data is not None and isinstance(data, list):
        return {"_list": data}
    return request.form.to_dict() if request.form else {}


def _handle_auth(clean: str) -> tuple[Response, int] | None:
    """Serve all ``/auth/*`` routes (login flow, token exchange)."""
    method = request.method

    if clean.startswith("auth/login_flow"):
        if method == "GET":
            return jsonify(
                {
                    "message": "Login flow endpoint. POST a JSON body to start a flow.",
                    "handler": ["homeassistant", None],
                }
            ), 200
        if method != "POST":
            return jsonify({"errors": {"base": "method_not_allowed"}}), 405

        data = _json_or_form()
        flow_part = clean[len("auth/login_flow"):].strip("/")
        flow_id = flow_part.split("/")[0] if flow_part else None

        # Bots sometimes post username/password straight to /auth/login_flow
        # without creating a flow first; treat that as an implicit flow.
        if flow_id is None and ("username" in data or "password" in data):
            flow_id = create_login_flow(data)
            result = complete_login_flow(flow_id, data)
            if result.get("type") == "create_entry":
                return jsonify(result), 200
            result.setdefault("flow_id", flow_id)
            return jsonify(result), 200

        if flow_id is None:
            if "client_id" not in data and "handler" not in data and not data:
                return jsonify({"errors": {"base": "invalid_request"}}), 400
            new_flow_id = create_login_flow(data)
            flow = LOGIN_FLOWS[new_flow_id]
            return jsonify(_login_form(new_flow_id, flow)), 200

        result = complete_login_flow(flow_id, data)
        return jsonify(result), 200

    if clean == "auth/token":
        if method != "POST":
            return jsonify({"error": "method_not_allowed"}), 405
        data = _json_or_form()
        grant_type = data.get("grant_type")
        if grant_type == "authorization_code":
            code = data.get("code")
            entry = AUTH_CODES.pop(code, None) if isinstance(code, str) else None
            if entry is None:
                return jsonify({"error": "invalid_grant"}), 400
            tokens = issue_token(entry["username"], entry.get("client_id") or "http://localhost:8123/")
            return jsonify(tokens), 200
        if grant_type == "refresh_token":
            refresh_token = data.get("refresh_token")
            entry = REFRESH_TOKENS.get(refresh_token) if isinstance(refresh_token, str) else None
            if entry is None:
                return jsonify({"error": "invalid_grant"}), 400
            tokens = issue_token(entry["username"], entry.get("client_id") or "http://localhost:8123/")
            return jsonify(tokens), 200
        if grant_type is None:
            return jsonify({"error": "invalid_request"}), 400
        return jsonify({"error": "unsupported_grant_type"}), 400

    if clean.startswith("auth/authorize"):
        if method in ("GET", "POST"):
            return Response(render_login_page(authorize=True), 200, headers=HTML_HEADERS)
        return jsonify({"error": "method_not_allowed"}), 405

    if clean in ("auth", "auth/providers"):
        if clean == "auth/providers":
            return jsonify(
                {
                    "providers": [
                        {"name": "Home Assistant Local", "type": "homeassistant", "id": None}
                    ]
                }
            ), 200
        return Response(render_login_page(), 200, headers=HTML_HEADERS)

    return None


def _handle_api(clean: str) -> tuple[Response, int] | None:
    """Serve the stateful Home Assistant REST API endpoints."""
    method = request.method

    if clean in ("api", "api/"):
        return jsonify({"message": "API running."}), 200

    if clean == "api/config":
        return jsonify(
            {
                "components": [
                    "http",
                    "api",
                    "websocket_api",
                    "frontend",
                    "auth",
                    "config",
                    "light",
                    "switch",
                    "sensor",
                    "binary_sensor",
                    "lock",
                    "camera",
                    "climate",
                    "alarm_control_panel",
                    "mqtt",
                    "hassio",
                    "history",
                    "logbook",
                    "person",
                    "sun",
                    "tts",
                    "automation",
                    "script",
                ],
                "config_dir": "/config",
                "config_source": "storage",
                "elevation": 34,
                "latitude": 52.5200,
                "longitude": 13.4050,
                "location_name": HA_LOCATION,
                "safe_mode": False,
                "state": "RUNNING",
                "time_zone": "Europe/Berlin",
                "unit_system": {
                    "length": "km",
                    "mass": "g",
                    "temperature": "°C",
                    "volume": "L",
                },
                "version": HA_VERSION,
                "whitelist_external_dirs": ["/config/www", "/media"],
            }
        ), 200

    if clean == "api/states":
        return jsonify(get_states()), 200

    if clean.startswith("api/states/"):
        entity_id = unquote(clean[len("api/states/"):]).strip("/")
        entity = DEVICE_STATES.get(entity_id)
        if entity is None:
            return jsonify({"message": "Entity not found."}), 404
        return jsonify(json.loads(json.dumps(entity))), 200

    if clean == "api/services":
        return jsonify(SERVICE_REGISTRY), 200

    if clean.startswith("api/services/"):
        parts = clean[len("api/services/"):].strip("/").split("/")
        if len(parts) != 2:
            return jsonify({"code": "not_found", "message": "Service not found."}), 404
        domain, service = parts
        if method != "POST":
            return jsonify({"code": "method_not_allowed", "message": "Use POST."}), 405
        data = _json_or_form()
        changed, status, error = apply_service(domain, service, data)
        if error is not None:
            return jsonify(error), status
        return jsonify(changed), status

    if clean.startswith("api/"):
        # Known HA websocket/stream prefixes could be added later; return the
        # standard HA API-not-found shape instead of the catch-all login page.
        if method == "GET" and clean == "api/":
            return jsonify({"message": "API running."}), 200
        return jsonify({"message": "API not found."}), 404

    return None


def _handle_exploit_traps(clean: str) -> tuple[Response, int] | None:
    """Answer Home Assistant exploit probes with realistic trap responses."""
    decoded = unquote(clean)

    if is_path_traversal(request.path, request.query_string.decode("utf-8", errors="replace")):
        lowered = decoded.lower()
        if "etc/passwd" in lowered:
            return Response(FAKE_PASSWD, 200, content_type="text/plain; charset=utf-8")
        if "etc/shadow" in lowered:
            return Response("root:*:19000:0:99999:7:::\n", 400, content_type="text/plain; charset=utf-8")
        return Response("400 Bad Request", 400, content_type="text/plain; charset=utf-8")

    if clean.startswith("api/hassio_ingress"):
        return jsonify({"result": None, "message": "Unauthorized"}), 401

    if clean.startswith("api/hassio"):
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return jsonify(
                {
                    "result": "ok",
                    "data": {
                        "version": "2026.10.2",
                        "version_latest": "2026.10.2",
                        "channel": "stable",
                        "addons": [],
                        "arch": "amd64",
                        "healthy": True,
                        "supported": True,
                    },
                }
            ), 200
        return jsonify({"result": "error", "message": "Unauthorized"}), 401

    if clean == "api/error_log" or clean.startswith("api/error_log/"):
        return Response(FAKE_ERROR_LOG, 200, content_type="text/plain; charset=utf-8")

    if clean.startswith("local/") or clean.startswith("hacsfiles/"):
        return Response(NGINX_404, 404, headers=HTML_HEADERS)

    return None


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def handle_request(path: str):
    """Serve the emulated Home Assistant API/UI and log the interaction.

    Every request is classified, captured (including auth credentials/tokens)
    and then dispatched to the auth, API, exploit-trap or catch-all handler.
    """
    route_key = path or "/"
    raw_body = request.get_data(as_text=True)
    parsed_json = None
    if raw_body:
        try:
            parsed_json = json.loads(raw_body)
        except ValueError:
            parsed_json = None

    captured = extract_captured_credentials(path, request.method, parsed_json)
    write_log(route_key, captured)

    clean = unquote(path or "").strip("/")
    method = request.method

    # 1. exploit probes get specific responses/tags
    trap = _handle_exploit_traps(clean)
    if trap is not None:
        return trap

    # 2. authentication endpoints
    if clean.startswith("auth") or clean == "login":
        auth_response = _handle_auth(clean)
        if auth_response is not None:
            return auth_response

    # 3. stateful REST API
    if clean == "api" or clean.startswith("api/"):
        api_response = _handle_api(clean)
        if api_response is not None:
            return api_response

    # 4. root, lovelace dashboard and everything else -> login page
    if clean in ("", "lovelace", "dashboard") or method in ("GET", "POST"):
        authorize = clean.startswith("auth/authorize")
        return Response(render_login_page(authorize=authorize), 200, headers=HTML_HEADERS)

    return Response(render_login_page(), 200, headers=HTML_HEADERS)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8123, request_handler=ScrubbedRequestHandler)
