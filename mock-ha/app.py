from datetime import datetime, timezone
import json
from flask import Flask, jsonify, request

app = Flask(__name__)

FAKE_STATES = [
    {"entity_id": "light.living_room", "state": "on", "attributes": {"friendly_name": "Living Room Light"}},
    {"entity_id": "sensor.outdoor_temp", "state": "14.5", "attributes": {"unit_of_measurement": "°C"}},
]

def log_hit(route_name):
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "route": route_name,
        "remote_addr": request.remote_addr,
        "method": request.method,
        "path": request.full_path,
        "headers": dict(request.headers),
        "body": request.get_data(as_text=True)[:2000],
    }
    with open("/logs/mock-ha/requests.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def catch_all(path):
    log_hit(path or "/")
    if path == "api/":
        return jsonify({"message": "API running."}), 200
    if path == "api/states":
        return jsonify(FAKE_STATES), 200
    if path == "api/config":
        return jsonify({"location_name": "Berlin Home", "version": "2026.11.0", "time_zone": "Europe/Berlin"}), 200
    return (
        "<!doctype html><html><head><title>Home Assistant</title></head>"
        "<body><h1>Home Assistant</h1><p>Sign in to continue.</p></body></html>",
        200,
        {"Content-Type": "text/html; charset=utf-8"},
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8123)