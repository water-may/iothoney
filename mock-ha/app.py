from datetime import datetime, timezone
import json
import uuid
from flask import Flask, jsonify, request

app = Flask(__name__)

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

    record = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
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
    with open("/logs/mock-ha/requests.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def handle_request(path: str):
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
    app.run(host="0.0.0.0", port=8123)