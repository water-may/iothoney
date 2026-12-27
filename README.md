# iothoney - Smart-Home Hybrid IoT Honeypot

A four-layer honeypot that emulates a small smart-home installation (either a
Flask Home Assistant mock or a real Home Assistant behind a transparent capture
proxy, plus MQTT, SSH/Telnet, HTTP), filters scanner noise, quarantines dropped
ELF binaries, stores raw PCAPs, and ships every interaction into Elasticsearch
and Kibana using a fixed English `snake_case` data model.

Built for the TU Berlin "JS6" project. Every layer can be reasoned about on its
own; the only coupling between layers is the log directory and the shared
quarantine volume. Compose profiles plus the interactive `./iothoney` CLI make
the stack plug-and-play: pick a Home Assistant backend and toggle each optional
layer, then start only what you selected.

## Architecture in one table

| Layer | Directory | What it does | Local host ports (`docker-compose.yml`) | VPS public ports (`docker-compose.vps.yml`) |
|-------|-----------|--------------|------------------------------------------|---------------------------------------------|
| 1 - Perimeter | `layer1_perimeter/` | Nginx reverse proxy (dynamic `ha-backend` / `dionaea` resolution), Shodan/Censys noise filter, VPS egress blocking | `127.0.0.1:80` | `80` |
| 2 - Honeypots | `layer2_honeypots/` | Profile-selectable HA backend (`mock-ha` or `real-ha` + `ha-capture-proxy`), Cowrie SSH/Telnet, MQTT broker, Dionaea, orchestrator (manual/opt-in) | `127.0.0.1:2222` (SSH), `127.0.0.1:2223` (Telnet), `127.0.0.1:8123` (mock-ha), `127.0.0.1:1883`, `127.0.0.1:8080` (Dionaea) | `22` -> 2222, `23` -> 2223, `8123`, `1883`; Dionaea is internal via `/_dionaea/` |
| 3 - Quarantine | `layer3_quarantine/` | Decoupled watcher for `wget`/`curl`/`tftp`; SHA-256 + ELF metadata | - | - |
| 4 - Pipeline | `layer4_pipeline/` | Logstash -> Elasticsearch -> Kibana, index template, Kibana data view, raw PCAP sidecar | `127.0.0.1:9200` (ES), `127.0.0.1:5601` (Kibana); PCAP to `./pcaps/` | ES/Kibana stay loopback-only; PCAP to `./pcaps/` |

All local host ports are bound to `127.0.0.1`. Real Home Assistant has no host
port at all - it is only reachable through Nginx (`ha-backend`) via the capture
proxy. The VPS override replaces the honeypot bindings with macvlan containers
and the public ports above; see `docs/vps-deployment.md`. The specification's
exposed service ports are TCP 22, 23, 80, 1883 and 8123 (on the VPS public
surface); locally Cowrie listens on 2222/2223 and Dionaea on 8080 to avoid
privileged local ports.

## Quickstart

```bash
conda create -n iothoney python=3.11
conda run -n iothoney python -m pip install -r requirements.txt
make setup   # ./iothoney setup: interactively pick HA mode + layers, writes .env
./iothoney up        # docker compose up -d --build using saved COMPOSE_PROFILES
make test    # conda run -n iothoney pytest tests/ (84 tests)
make demo    # attacker simulation + correlated Elasticsearch results
make ps      # container status
make logs    # follow logs
make down    # stop everything (keeps volumes)
make clean   # stop and delete volumes
```

Requirements: Docker with Compose v2, and the Conda environment `iothoney` with
the packages in `requirements.txt` (`flask`, `aiohttp`, `pytest`).

`./iothoney setup` writes `COMPOSE_PROFILES=...` to the gitignored `.env`.
`./iothoney up`, `./iothoney down` and `./iothoney status` wrap `docker compose`
using that `.env`; `make up` / `docker compose up` also pick up the saved
profiles because Compose reads `.env` automatically.

First start takes a minute: Elasticsearch needs to become healthy before the
one-shot provisioners (`quarantine-init`, `cowrie-log-init`,
`elk-provisioner`) finish and the pipeline starts.

Useful endpoints after `./iothoney up` (with `mock-ha`, the default):

* `http://127.0.0.1:80/` - Home Assistant login UI through Nginx
* `http://127.0.0.1:80/api/states` - emulated entity states
* `http://127.0.0.1:5601/` - Kibana ("Honeypot Logs" data view)
* `http://127.0.0.1:9200/` - Elasticsearch REST API
* `ssh -p 2222 root@127.0.0.1` - Cowrie (Telnet on 2223, any password for listed users)
* `nc 127.0.0.1 1883` - MQTT broker

## Profiles and the `./iothoney` CLI

| Profile | Services | Notes |
|---------|----------|-------|
| *(none)* | `perimeter-nginx` | Always on; dynamically resolves `ha-backend` / `dionaea` and starts cleanly even if optional profiles are disabled |
| `mock-ha` | `mock-ha` (alias `ha-backend`) | Flask Home Assistant mock on `127.0.0.1:8123`; provides login flow, stateful devices and MQTT mirroring |
| `real-ha` | `real-ha`, `ha-capture-proxy` (alias `ha-backend`) | Real Home Assistant (`default_config:` + `demo:`) behind the transparent HTTP/WebSocket capture proxy; no host port |
| `cowrie` | `cowrie-log-init`, `cowrie` | SSH/Telnet honeypot (`127.0.0.1:2222`/`2223`) |
| `dionaea` | `dionaea` | HTTP payload capture (`127.0.0.1:8080`, routed as `/_dionaea/` on the VPS) |
| `mqtt` | `mqtt-mock` | Minimal MQTT 3.1.1 broker (`127.0.0.1:1883`) |
| `quarantine` | `quarantine-init`, `quarantine-watcher` | Layer 3 ELF download watcher |
| `elk` | `elasticsearch`, `logstash`, `kibana`, `elk-provisioner` | Layer 4 pipeline (`127.0.0.1:9200`, `127.0.0.1:5601`) |
| `pcap` | `pcap-mock-ha` | Ring-buffered tcpdump sidecar; shares `mock-ha`'s network namespace, so it requires `mock-ha` |

`./iothoney setup` asks for the Home Assistant mode (`mock-ha`, `real-ha`, or
`none`) and toggles `cowrie`, `dionaea`, `mqtt`, `quarantine`, `elk`, and
`pcap`, then writes `COMPOSE_PROFILES=...` to `.env`. Defaults are `mock-ha`
with all layers enabled (including `pcap`); in `real-ha` mode `pcap` is skipped
because it captures `mock-ha`'s namespace. Example:

```bash
COMPOSE_PROFILES=mock-ha,cowrie,elk docker compose config -q
COMPOSE_PROFILES=real-ha,cowrie,elk docker compose config -q
```

Nginx uses `resolver 127.0.0.11 valid=30s` with variables
(`$ha_upstream http://ha-backend:8123`, `$dionaea_upstream http://dionaea:80`)
and forwards WebSocket upgrades, so it starts even when both HA backends or
Dionaea are disabled.

## Home Assistant simulation (profile `mock-ha`)

`layer2_honeypots/smarthome/home-assistant-mock/app.py` emulates a believable
Home Assistant installation behind Nginx:

* **Login UI and auth flow:** `/`, `/lovelace`, `/dashboard`, `/auth`,
  `/auth/authorize` and `/login` serve a Home Assistant-styled login page.
  The page drives the real JSON protocol: `POST /auth/login_flow` creates a
  flow, `POST /auth/login_flow/<flow_id>` validates credentials, and
  `POST /auth/token` exchanges the resulting code (or a refresh token) for a
  JWT-shaped access token and refresh token. Wrong credentials return
  `errors.base = invalid_auth`; submitted usernames, passwords, codes and
  refresh tokens are captured in the request log (`credentials` and `payload`).
* **Decoy accounts:** `admin` with `admin`, `homeassistant`, `password` or
  `12345`; `homeassistant` with `homeassistant`. They grant only access to the
  emulated shell-less UI/API surface.
* **Seven stateful entities:** `lock.front_door`,
  `alarm_control_panel.home_alarm`, `camera.living_room`,
  `climate.thermostat`, `light.living_room`, `sensor.power_consumption` and
  `binary_sensor.motion_hallway`.
* **Stateful REST API:** `GET /api/`, `GET /api/config`, `GET /api/states`,
  `GET /api/states/<entity_id>`, `GET /api/services` and
  `POST /api/services/<domain>/<service>` (`lock`, `light`,
  `alarm_control_panel`, `camera`, `climate`, `homeassistant`). Service calls
  mutate the entity state and return the updated state objects.
* **Exploit-probe traps:** `/api/hassio*`, `/api/hassio_ingress/*`,
  `/api/error_log`, `/local/*`, `/hacsfiles/*` and path-traversal probes each
  get a realistic response and their own `attack_category`.
* **MQTT mirroring:** successful service calls publish the new state to the
  MQTT mock at `homeassistant/<domain>/<object_id>/state` (best effort; the
  HTTP response never depends on the broker).
* **Header scrubbing:** `Server` is rewritten to a plausible nginx banner
  (`HONEYPOT_SERVER_HEADER` overrides it) and `X-Powered-By` is removed.

## Real Home Assistant (profile `real-ha`)

`layer2_honeypots/smarthome/real-ha/configuration.yaml` enables `default_config:`
(real frontend/Lovelace, auth flow, API, history, ...) and `demo:` for
authentic interactive lights, locks, climate, alarm and sensor entities.

* The compose service `real-ha` runs the official
  `ghcr.io/home-assistant/home-assistant:stable` image on the internal network
  with no host ports, `TZ=UTC`, `no-new-privileges:true`, a named
  `real-ha-config:/config` volume for `.storage/` and `home-assistant_v2.db`,
  and the config file bind-mounted read-only (`:ro,z`).
* `ha-capture-proxy/proxy.py` (aiohttp) listens on `0.0.0.0:8123` as the
  `ha-backend` network alias and transparently forwards all HTTP requests and
  `/api/websocket` upgrades to `UPSTREAM_URL` (default `http://real-ha:8123`).
* It reads the attacker IP from `X-Real-IP` / `X-Forwarded-For` for logging,
  then strips both headers (plus hop-by-hop headers) before forwarding so real
  Home Assistant never rejects the proxy with `400 Bad Request`.
* Every request and WebSocket upgrade is appended to
  `logs/mock-ha/requests.jsonl` with the same canonical English snake_case
  schema, including captured credentials/tokens from `/auth/login_flow` and
  `/auth/token` and the route `attack_category`.

The full `attack_category` catalog and mapping details are in
`docs/data-model.md`.

## What a run produces

| Artifact | Location | Format |
|----------|----------|--------|
| Cowrie SSH/Telnet events | `logs/cowrie/cowrie.json*` (JSON events, daily rotation) and `logs/cowrie/audit.log` | JSON lines / text |
| Home Assistant web requests | `logs/mock-ha/requests.jsonl` (written by `mock-ha` or `ha-capture-proxy`) | JSONL, canonical English snake_case fields plus request details and captured credentials |
| MQTT events | `logs/mqtt/mqtt.jsonl` | JSONL |
| Dionaea events | `logs/dionaea/dionaea.log`, `logs/dionaea/dionaea-errors.log` | text, normalized by Logstash |
| Quarantine metadata | `logs/quarantine/events.jsonl` (+ tail state `logs/quarantine/cowrie.offset.json`) | JSONL with `sha256`, `e_machine`, `architecture`, `is_elf` |
| Orchestrator config / reset | `logs/orchestrator/config.jsonl`, `logs/orchestrator/reset.jsonl` | JSONL written by the manual scripts |
| Quarantined samples | `quarantine/` on the host (`HONEYPOT_QUARANTINE_PATH`, default `./quarantine`); `/quarantine` in containers | content-addressed `<sha256>.elf` / `.bin`, mode 0600 |
| Raw packets | `pcaps/honeypot.pcap0..4` | ring buffer, 10 MB per file, 5 files |
| Kibana documents | indices `honeypot-<source_type>-YYYY.MM.dd` | mapped by the installed index template; unmapped strings use Elasticsearch's dynamic `text` + `.keyword` mapping |

`logs/`, `pcaps/`, `quarantine/` and `.env` are gitignored: nothing captured or
configured at runtime is committed.

## Directory map

```
.
├── AGENTS.md                     # project spec + grading rules
├── Makefile                      # setup / up / down / test / demo / logs / ps / config / clean
├── iothoney                      # interactive profile setup + docker compose wrapper CLI
├── requirements.txt              # Conda `iothoney` dependencies (flask, aiohttp, pytest)
├── docker-compose.yml            # profile-based local stack, bridge network, loopback ports
├── docker-compose.vps.yml        # macvlan + public ports override
├── examples/simulate_attack.py   # end-to-end demo (make demo)
├── layer1_perimeter/
│   ├── nginx/default.conf        # dynamic reverse proxy, header scrubbing, /_dionaea/ route
│   ├── noise_filter/             # Shodan/Censys CIDR classifier + CLI
│   └── iptables/egress_block.sh  # VPS egress allow-list (IPv4 + optional IPv6)
├── layer2_honeypots/
│   ├── cowrie/                   # deployed cowrie.cfg, userdb.txt, honeyfs/; entrypoint.py + Dockerfile reference-only
│   ├── smarthome/home-assistant-mock/   # Flask Home Assistant mock (profile mock-ha)
│   ├── smarthome/real-ha/               # real Home Assistant configuration.yaml (profile real-ha)
│   ├── smarthome/ha-capture-proxy/      # transparent HTTP/WebSocket capture proxy (profile real-ha)
│   ├── smarthome/mqtt-mock/broker.py    # minimal MQTT 3.1.1 broker (profile mqtt)
│   ├── dionaea/                  # app.py + Dockerfile reference-only; stack runs upstream image
│   └── orchestrator/             # Honeypot_Config loader + reset loop (manual/opt-in)
├── layer3_quarantine/quarantine_elf.py  # log watcher, fetcher, ELF parser (profile quarantine)
├── layer4_pipeline/
│   ├── logstash/pipeline/honeypot.conf  # inputs + canonical field normalization
│   └── provisioning/             # index template, data view, installer script
├── tests/                        # pytest suite (make test, 84 tests)
└── docs/                         # architecture, tech choices, data model, VPS guide
```

## Environment variables

| Variable | Default | Used by |
|----------|---------|---------|
| `COMPOSE_PROFILES` | written to `.env` by `./iothoney setup` | Docker Compose service selection |
| `HONEYPOT_UID` / `HONEYPOT_GID` | `1000` / `1000` | Compose: `quarantine-watcher` and `mqtt-mock` user, `quarantine-init` group, Cowrie `group_add` |
| `HONEYPOT_QUARANTINE_PATH` | `${PWD}/quarantine` | Compose bind device for the `quarantine-data` volume |
| `HONEYPOT_MACVLAN_PARENT` / `HONEYPOT_MACVLAN_SUBNET` / `HONEYPOT_MACVLAN_GATEWAY` | `eth0` / `192.0.2.0/24` / `192.0.2.1` | VPS override network configuration |
| `HONEYPOT_QUARANTINE_WATCHER_IP` | `192.0.2.20` | VPS override static address for the Layer 3 downloader |
| `HONEYPOT_MQTT_HOST` / `HONEYPOT_MQTT_PORT` | `""` / `1883` (`mqtt-mock` / `1883` in Compose) | Home Assistant mock MQTT mirroring |
| `HONEYPOT_SERVER_HEADER` / `HONEYPOT_JWT_SECRET` / `HONEYPOT_LOG_DIR` | nginx banner / decoy key / `/logs/mock-ha` | Home Assistant mock and capture proxy |
| `UPSTREAM_URL` | `http://real-ha:8123` | `ha-capture-proxy` forwarding target |
| `HONEYPOT_SUBNET` / `HONEYPOT_SUBNET_V6` | none (v4 required) / none | `egress_block.sh` source CIDRs |
| `MANAGEMENT_CIDRS` / `MANAGEMENT_TCP_PORTS` | `""` / `22,443` | `egress_block.sh` allow-list |
| `QUARANTINE_WATCHER_IP` | `""` | `egress_block.sh` downloader exception |
| `ELASTICSEARCH_URL` / `KIBANA_URL` / `TEMPLATE_FILE` / `DATA_VIEW_FILE` / `MAX_ATTEMPTS` | container URLs / provisioning JSON / `90` | `provision-elk.sh` |
| `CONDA_ENV` | `iothoney` | Makefile test/demo |

The complete tables (including script-only variables) are in
`docs/vps-deployment.md`.

## Documentation

* `docs/architecture.md` - file-by-file breakdown and layer isolation rules
* `docs/tech-choices.md` - why each technology and workaround was chosen
* `docs/data-model.md` - the five entities, mappings, log filenames, full `attack_category` catalog and examples
* `docs/vps-deployment.md` - VPS deployment: macvlan, egress blocking, noexec, environment variables

## Safety notes

* The honeypot fetches attacker-supplied URLs. The fetcher only talks to public
  HTTP(S)/TFTP endpoints, refuses redirects and credentials, caps payloads at
  10 MB, and never executes what it downloads.
* Quarantine samples are written mode 0600 and the volume is mounted read-only
  in Logstash. Docker's local volume driver currently ignores the volume's
  `noexec` bind option - mount the host directory (or its filesystem) with
  `noexec` on the VPS. Details in `docs/tech-choices.md`.
* Cowrie writes logs as UID 999; the one-shot `cowrie-log-init` service prepares
  `./logs/cowrie` before Cowrie starts. Cowrie's host keys live on `tmpfs` and
  rotate on every container start.
* The orchestrator reset loop is manual/opt-in; it is not started by
  `docker compose up`.
