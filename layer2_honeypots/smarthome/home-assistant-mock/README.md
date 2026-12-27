# Home Assistant mock (`mock-ha`)

Flask emulation of a small Home Assistant installation for the smart-home
honeypot. It is deployed as the `mock-ha` Compose service (`127.0.0.1:8123`
locally, public `8123` on the VPS) behind the Layer 1 Nginx proxy on port 80.

## Emulated surface

* **Login UI:** Home Assistant-styled page on `/`, `/lovelace`, `/dashboard`,
  `/auth`, `/auth/authorize`, `/login` and unknown routes.
* **Auth flow:** `POST /auth/login_flow` creates a flow,
  `POST /auth/login_flow/<flow_id>` validates credentials, and
  `POST /auth/token` supports `authorization_code` and `refresh_token` grants.
  Wrong credentials return `errors.base = invalid_auth`. Decoy accounts:
  `admin` (`admin`, `homeassistant`, `password`, `12345`) and `homeassistant`
  (`homeassistant`). Submitted usernames, passwords, codes and refresh tokens
  are captured in the JSONL log (`credentials` and `Payload`).
* **Seven stateful entities:**
  * `lock.front_door` (`locked`, `lock`/`unlock`)
  * `alarm_control_panel.home_alarm` (`armed_away`, `alarm_arm_away`/`armed_home`/`disarmed`)
  * `camera.living_room` (`idle`, `turn_on`/`turn_off`/`record`)
  * `climate.thermostat` (`heat`, `set_temperature`/`turn_on`/`turn_off`)
  * `light.living_room` (`on`, `turn_on`/`turn_off`/`toggle`, brightness)
  * `sensor.power_consumption` (read-only)
  * `binary_sensor.motion_hallway` (read-only no-op)
* **REST API:** `GET /api/`, `GET /api/config`, `GET /api/states`,
  `GET /api/states/<entity_id>`, `GET /api/services` and
  `POST /api/services/<domain>/<service>` for `lock`, `light`,
  `alarm_control_panel`, `camera`, `climate` and generic `homeassistant`
  services. Service calls mutate state and return the updated state objects.
* **Exploit traps:** `/api/hassio*`, `/api/hassio_ingress/*`,
  `/api/error_log`, `/local/*`, `/hacsfiles/*` and path-traversal probes return
  realistic decoy responses tagged with dedicated `Angriffskategorie` values.
* **MQTT mirroring:** successful state changes are published best-effort to
  `homeassistant/<domain>/<object_id>/state` on the MQTT mock broker
  (`HONEYPOT_MQTT_HOST`/`HONEYPOT_MQTT_PORT`, 0.5 s timeout). Broker errors
  never affect HTTP responses; mirroring is skipped when `TESTING` is set or
  the host is empty.
* **Header scrubbing:** `Server` defaults to `nginx/1.18.0 (Ubuntu)` and
  `X-Powered-By` is removed; Werkzeug's transport banner is suppressed.

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `HONEYPOT_LOG_DIR` | `/logs/mock-ha` | Directory for `requests.jsonl` |
| `HONEYPOT_MQTT_HOST` | `""` (`mqtt-mock` in Compose) | MQTT mirroring target host |
| `HONEYPOT_MQTT_PORT` | `1883` | MQTT mirroring target port |
| `HONEYPOT_SERVER_HEADER` | `nginx/1.18.0 (Ubuntu)` | Decoy `Server` header |
| `HONEYPOT_JWT_SECRET` | `honeypot-decoy-signing-key` | Decoy JWT signing key |

Every request is appended to `requests.jsonl` with the canonical German fields
(`Log_ID`, `Zeitstempel`, `Angriffskategorie`, `Payload`, `Session_ID`,
`Startzeit`, `Endzeit`, `Protokoll`, `Port`, `IP-Adresse`,
`Zeitstempel_erster_Kontakt`, `Datum`, `bekannt`) plus legacy request details.
The first `X-Forwarded-For` entry is recorded as `IP-Adresse`. Full category
catalog: `docs/data-model.md`.

## Build and test

```bash
# Rebuild and start only the mock
docker compose up -d --build mock-ha

# Unit tests (from repository root)
make test
```

To reload code automatically while editing, uncomment the `develop.watch`
section for `mock-ha` in `docker-compose.yml` and run
`docker compose up --watch` (Compose watch syncs `app.py` into the container).
