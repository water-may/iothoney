"""Emulated Home Assistant instance for the smart-home honeypot.

The mock answers the routes a scanner or an IoT botnet expects (UI, REST API
state/config endpoints, catch-all login page), records every request as JSONL
with the canonical German data-model fields, and scrubs the framework banner
from all responses. It is intentionally stateless: nothing an attacker sends is
stored outside the log directory.

Run with::

    python app.py          # 0.0.0.0:8123 behind the Layer 1 Nginx proxy
"""

from datetime import datetime, timezone
import json
import os
import uuid
from flask import Flask, jsonify, request
from werkzeug.serving import WSGIRequestHandler

app = Flask(__name__)

# Value of the "Server" header. A stock Werkzeug banner tells an attacker
# immediately that this is not a real Home Assistant install.
SERVER_HEADER = os.environ.get("HONEYPOT_SERVER_HEADER", "nginx/1.18.0 (Ubuntu)")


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


FAKE_STATES = [
    {
        "entity_id": "light.living_room",
        "state": "on",
        "attributes": {"friendly_name": "Living Room Light", "brightness": 210},
    },
    {
        "entity_id": "sensor.outdoor_temp",
        "state": "14.5",
        "attributes": {"unit_of_measurement": "°C", "device_class": "temperature"},
    },
    {
        "entity_id": "lock.front_door",
        "state": "locked",
        "attributes": {"friendly_name": "Front Door Lock"},
    },
]


def classify_route(path: str) -> str:
    """Map a request path to a coarse attack category.

    The category is what ends up in ``Angriffskategorie`` in the log, so it
    is kept coarse on purpose: it describes the *kind* of interaction, not
    the exact route.
    """
    clean = path.strip("/")
    if clean in ("", "lovelace", "dashboard"):
        return "web_ui"
    if clean.startswith("api/states"):
        return "api_states"
    if clean.startswith("api/config"):
        return "api_config"
    if clean.startswith("api/"):
        return "api_probe"
    if "auth" in clean or "login" in clean:
        return "auth_probe"
    return "catch_all"


def write_log(route_name: str) -> None:
    """Append one JSONL record describing the current request.

    The record carries the ``Log_Entry``, ``Session`` and ``Attacker`` fields
    with the exact names mandated by AGENTS.md.  The legacy English keys are
    kept alongside them so the existing Logstash pipeline keeps working
    until Layer 4 is migrated to the canonical names.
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

    record = {
        # --- canonical data model fields (AGENTS.md) ---
        "Log_ID": str(uuid.uuid4()),
        "Zeitstempel": now,
        "Angriffskategorie": classify_route(route_name),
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
        "category": classify_route(route_name),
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
    log_dir = os.environ.get("HONEYPOT_LOG_DIR", "/logs/mock-ha")
    os.makedirs(log_dir, exist_ok=True)
    with open(os.path.join(log_dir, "requests.jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.after_request
def scrub_response_headers(response):
    """Remove framework fingerprints from every response.

    Werkzeug's development server adds ``Server: Werkzeug/x.y Python/...`` to
    every response, which is a dead giveaway for a honeypot.  The header is
    replaced with a plausible nginx banner and ``X-Powered-By`` (added by
    some WSGI layers) is removed entirely.
    """
    response.headers["Server"] = SERVER_HEADER
    response.headers.pop("X-Powered-By", None)
    return response


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def handle_request(path: str):
    """Serve the emulated Home Assistant API and log the interaction.

    Every route returns a plausible answer so the honeypot does not fall
    back to a generic 404, which would make the service look broken to a
    scanner and reduce the chance of a follow-up attack.
    """
    route_key = path or "/"
    write_log(route_key)

    if path == "api/":
        return jsonify({"message": "API running."}), 200
    if path == "api/states":
        return jsonify(FAKE_STATES), 200
    if path == "api/config":
        return jsonify(
            {
                "location_name": "Berlin Home",
                "version": "2026.11.0",
                "time_zone": "Europe/Berlin",
                "components": ["http", "api", "light", "sensor", "lock", "mqtt"],
            }
        ), 200

    return (
        "<!doctype html><html><head><title>Home Assistant</title></head>"
        "<body><h1>Home Assistant</h1><p>Sign in to continue.</p></body></html>",
        200,
        {"Content-Type": "text/html; charset=utf-8"},
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8123, request_handler=ScrubbedRequestHandler)