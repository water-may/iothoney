# iothoney - Smart-Home Hybrid IoT Honeypot

A four-layer honeypot that emulates a small smart-home installation (Home
Assistant with a decoy login flow and stateful devices, MQTT, SSH/Telnet, HTTP),
filters scanner noise, quarantines dropped ELF binaries, stores raw PCAPs, and
ships every interaction into Elasticsearch and Kibana using a fixed English snake_case data
model.

Built for the TU Berlin "JS6" project. Every layer can be reasoned about on its
own; the only coupling between layers is the log directory and the shared
quarantine volume.

## Architecture in one table

| Layer | Directory | What it does | Local host ports (`docker-compose.yml`) | VPS public ports (`docker-compose.vps.yml`) |
|-------|-----------|--------------|------------------------------------------|---------------------------------------------|
| 1 - Perimeter | `layer1_perimeter/` | Nginx reverse proxy, Shodan/Censys noise filter, VPS egress blocking | `127.0.0.1:80` | `80` |
| 2 - Honeypots | `layer2_honeypots/` | Cowrie SSH/Telnet, Home Assistant mock, MQTT broker, Dionaea, orchestrator (manual/opt-in) | `127.0.0.1:2222` (SSH), `127.0.0.1:2223` (Telnet), `127.0.0.1:8123`, `127.0.0.1:1883`, `127.0.0.1:8080` (Dionaea) | `22` -> 2222, `23` -> 2223, `8123`, `1883`; Dionaea is internal via `/_dionaea/` |
| 3 - Quarantine | `layer3_quarantine/` | Decoupled watcher for `wget`/`curl`/`tftp`; SHA-256 + ELF metadata | - | - |
| 4 - Pipeline | `layer4_pipeline/` | Logstash -> Elasticsearch -> Kibana, index template, Kibana data view, raw PCAP sidecar | `127.0.0.1:9200` (ES), `127.0.0.1:5601` (Kibana); PCAP to `./pcaps/` | ES/Kibana stay loopback-only; PCAP to `./pcaps/` |

All local host ports are bound to `127.0.0.1`. The VPS override replaces the
honeypot bindings with macvlan containers and the public ports above; see
`docs/vps-deployment.md`. The specification's exposed service ports are TCP 22,
23, 80, 1883 and 8123 (on the VPS public surface); locally Cowrie listens on
2222/2223 and Dionaea on 8080 to avoid privileged local ports.

## Quickstart

```bash
conda create -n iothoney python=3.11
conda run -n iothoney python -m pip install -r requirements.txt
make up      # docker compose up -d --build; builds the mocks, starts the full stack
make test    # conda run -n iothoney pytest tests/ (71 tests)
make demo    # attacker simulation + correlated Elasticsearch results
make ps      # container status
make logs    # follow logs
make down    # stop everything (keeps volumes)
make clean   # stop and delete volumes
```

Requirements: Docker with Compose v2, and the Conda environment `iothoney` with
the packages in `requirements.txt` (`flask`, `pytest`).

First start takes a minute: Elasticsearch needs to become healthy before the
one-shot provisioners (`quarantine-init`, `cowrie-log-init`,
`elk-provisioner`) finish and the pipeline starts.

Useful endpoints after `make up`:

* `http://127.0.0.1:80/` - Home Assistant login UI through Nginx
* `http://127.0.0.1:80/api/states` - emulated entity states
* `http://127.0.0.1:5601/` - Kibana ("Honeypot Logs" data view)
* `http://127.0.0.1:9200/` - Elasticsearch REST API
* `ssh -p 2222 root@127.0.0.1` - Cowrie (Telnet on 2223, any password for listed users)
* `nc 127.0.0.1 1883` - MQTT broker

## Home Assistant simulation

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

The full `attack_category` catalog and mapping details are in
`docs/data-model.md`.

## What a run produces

| Artifact | Location | Format |
|----------|----------|--------|
| Cowrie SSH/Telnet events | `logs/cowrie/cowrie.json*` (JSON events, daily rotation) and `logs/cowrie/audit.log` | JSON lines / text |
| Home Assistant web requests | `logs/mock-ha/requests.jsonl` | JSONL, canonical English snake_case fields plus request details and captured credentials |
| MQTT events | `logs/mqtt/mqtt.jsonl` | JSONL |
| Dionaea events | `logs/dionaea/dionaea.log`, `logs/dionaea/dionaea-errors.log` | text, normalized by Logstash |
| Quarantine metadata | `logs/quarantine/events.jsonl` (+ tail state `logs/quarantine/cowrie.offset.json`) | JSONL with `sha256`, `e_machine`, `architecture`, `is_elf` |
| Orchestrator config / reset | `logs/orchestrator/config.jsonl`, `logs/orchestrator/reset.jsonl` | JSONL written by the manual scripts |
| Quarantined samples | `quarantine/` on the host (`HONEYPOT_QUARANTINE_PATH`, default `./quarantine`); `/quarantine` in containers | content-addressed `<sha256>.elf` / `.bin`, mode 0600 |
| Raw packets | `pcaps/honeypot.pcap0..4` | ring buffer, 10 MB per file, 5 files |
| Kibana documents | indices `honeypot-<source_type>-YYYY.MM.dd` | mapped by the installed index template; unmapped strings use Elasticsearch's dynamic `text` + `.keyword` mapping |

`logs/`, `pcaps/` and `quarantine/` are gitignored: nothing captured at runtime
is committed.

## Directory map

```
.
├── AGENTS.md                     # project spec + grading rules
├── Makefile                      # up / down / test / demo / logs / ps / config / clean
├── requirements.txt              # Conda `iothoney` dependencies (flask, pytest)
├── docker-compose.yml            # local stack, bridge network, loopback ports
├── docker-compose.vps.yml        # macvlan + public ports override
├── examples/simulate_attack.py   # end-to-end demo (make demo)
├── layer1_perimeter/
│   ├── nginx/default.conf        # reverse proxy, header scrubbing, /_dionaea/ route
│   ├── noise_filter/             # Shodan/Censys CIDR classifier + CLI
│   └── iptables/egress_block.sh  # VPS egress allow-list (IPv4 + optional IPv6)
├── layer2_honeypots/
│   ├── cowrie/                   # deployed cowrie.cfg, userdb.txt, honeyfs/; entrypoint.py + Dockerfile reference-only
│   ├── smarthome/home-assistant-mock/   # Flask Home Assistant mock (deployed)
│   ├── smarthome/mqtt-mock/broker.py    # minimal MQTT 3.1.1 broker (deployed)
│   ├── dionaea/                  # app.py + Dockerfile reference-only; stack runs upstream image
│   └── orchestrator/             # Honeypot_Config loader + reset loop (manual/opt-in)
├── layer3_quarantine/quarantine_elf.py  # log watcher, fetcher, ELF parser (deployed)
├── layer4_pipeline/
│   ├── logstash/pipeline/honeypot.conf  # inputs + canonical field normalization
│   └── provisioning/             # index template, data view, installer script
├── tests/                        # pytest suite (make test, 71 tests)
└── docs/                         # architecture, tech choices, data model, VPS guide
```

## Environment variables

| Variable | Default | Used by |
|----------|---------|---------|
| `HONEYPOT_UID` / `HONEYPOT_GID` | `1000` / `1000` | Compose: `quarantine-watcher` and `mqtt-mock` user, `quarantine-init` group, Cowrie `group_add` |
| `HONEYPOT_QUARANTINE_PATH` | `${PWD}/quarantine` | Compose bind device for the `quarantine-data` volume |
| `HONEYPOT_MACVLAN_PARENT` / `HONEYPOT_MACVLAN_SUBNET` / `HONEYPOT_MACVLAN_GATEWAY` | `eth0` / `192.0.2.0/24` / `192.0.2.1` | VPS override network configuration |
| `HONEYPOT_QUARANTINE_WATCHER_IP` | `192.0.2.20` | VPS override static address for the Layer 3 downloader |
| `HONEYPOT_MQTT_HOST` / `HONEYPOT_MQTT_PORT` | `""` / `1883` (`mqtt-mock` / `1883` in Compose) | Home Assistant mock MQTT mirroring |
| `HONEYPOT_SERVER_HEADER` / `HONEYPOT_JWT_SECRET` / `HONEYPOT_LOG_DIR` | nginx banner / decoy key / `/logs/mock-ha` | Home Assistant mock |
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
