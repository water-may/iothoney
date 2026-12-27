# Architecture

The repository is split into four layers with a strict dependency direction:
Layer 1..4 may write to `logs/`, nothing reaches back up. A layer can be
replaced or disabled without touching the others.

```
attacker
   |
   v
[Layer 1] Nginx :80  ---->  [Layer 2] Home Assistant mock :8123
          noise filter                Cowrie :2222/:2223
          egress block (VPS)          MQTT :1883
                                      Dionaea :8080 (internal on VPS)
   |                                      |
   |  logs/* + quarantine volume          |
   v                                      v
[Layer 3] quarantine watcher  ------>  [Layer 4] Logstash -> Elasticsearch -> Kibana
                                                   + tcpdump sidecar -> ./pcaps/
```

Local host ports are loopback-only (`127.0.0.1`). On the VPS the override in
`docker-compose.vps.yml` publishes the public honeypot ports (22, 23, 80, 1883,
8123); Elasticsearch (9200) and Kibana (5601) remain loopback-only.

## Layer 1 - `layer1_perimeter/`

| File | Responsibility |
|------|----------------|
| `nginx/default.conf` | Reverse proxy on `127.0.0.1:80` in front of the Home Assistant mock. `server_tokens off`, upstream `Server`/`X-Powered-By` stripped, `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto` set, `/_dionaea/` routed to the payload-capture service. |
| `noise_filter/noise_filter.py` | Standalone classifier. Loads Shodan/Censys CIDRs from a pinned JSON snapshot, returns a `FilterDecision` with `action` (`tag`/`drop`) and tags. Has no third-party dependencies and a CLI (`python noise_filter.py 71.6.135.131`). |
| `noise_filter/scanner_cidrs.json` | Pinned, reviewed snapshot of the scanner ranges, so the module never fetches the network at runtime. |
| `iptables/egress_block.sh` | VPS-only. Installs a dedicated chain hooked into `FORWARD` for the honeypot subnet, allows established/related traffic, DNS, allow-listed management endpoints and the quarantine downloader, and drops everything else. Supports optional IPv6 via `HONEYPOT_SUBNET_V6` and `ip6tables`. |

The noise filter is deliberately *not* wired into Nginx via Lua: keeping it a
plain Python module makes it unit-testable and lets an operator use it from any
ingress adapter (Nginx `access_by_lua`, an upstream proxy, or a log post-filter)
without changing the core logic. In `tag` mode nothing is dropped, which is the
safe default for a research honeypot.

## Layer 2 - `layer2_honeypots/`

| File | Responsibility |
|------|----------------|
| `cowrie/etc/` | Deployed operator config mounted read-only at `/cowrie/cowrie-git/etc:ro,z`: `cowrie.cfg` (scrubbed SSH/Telnet banners, BusyBox verification, JSON logging to `var/log/cowrie/cowrie.json`, downloads into `/quarantine/cowrie/downloads`) and `userdb.txt` (permissive catch-all shell accounts). Mounting the directory avoids the upstream image's `VOLUME /cowrie/cowrie-git/etc` shadowing single-file mounts. |
| `cowrie/honeyfs/` | Deployed read-only at `/cowrie/cowrie-git/honeyfs:ro,z`. Canned filesystem shown to the attacker (`/etc/issue.net`, `/bin/sh`, `/bin/busybox`, `/usr/bin/dash`); the stack was verified to start cleanly with it mounted. |
| `cowrie/entrypoint.py`, `cowrie/Dockerfile` | **Reference-only** helper image for operators who want to rebuild Cowrie with a custom entrypoint. The deployed stack uses the upstream `cowrie/cowrie:latest` image unchanged; `var/lib/cowrie` is `tmpfs` (uid/gid 999), so Cowrie mints fresh SSH host keys on every container start. |
| `smarthome/home-assistant-mock/app.py` | Deployed Flask app emulating Home Assistant: login UI, `/auth/login_flow` + `/auth/token` flow with decoy accounts, 7 stateful entities, `/api/*` including `POST /api/services/<domain>/<service>`, exploit-probe traps, and best-effort MQTT state mirroring. Logs every request to `logs/mock-ha/requests.jsonl` with the canonical English snake_case fields plus captured credentials; scrubs `Server`/`X-Powered-By`. |
| `smarthome/mqtt-mock/broker.py` | Deployed dependency-free MQTT 3.1.1 broker: CONNECT/CONNACK, PUBLISH with QoS 0/1, SUBSCRIBE/SUBACK, UNSUBSCRIBE, PING, DISCONNECT. Logs connections, subscriptions and messages to `logs/mqtt/mqtt.jsonl`; publishes dummy device state on a timer and receives mirrored Home Assistant state changes. |
| `dionaea/app.py`, `dionaea/Dockerfile` | **Reference-only** payload-capture service assets. The deployed stack runs the upstream `dinotools/dionaea` image with logs mounted into `logs/dionaea/` (`dionaea.log`, `dionaea-errors.log`). |
| `orchestrator/config.yaml` | The `Honeypot_Config` source of truth: `container_count`, `logging_level`, `active_services`, reset services, exposed ports, `simulated_services`. |
| `orchestrator/config_loader.py` | Dependency-free YAML subset parser, validation and JSONL export of the entity to `logs/orchestrator/config.jsonl` (manual/CLI). |
| `orchestrator/reset_loop.py` | Periodic `docker restart` of the configured services, logged as `orchestrator_reset` to `logs/orchestrator/reset.jsonl` (also writes the current config record there at start). Manual/opt-in, not a Compose service. |

### Home Assistant simulation details

* **Login UI:** `/`, `/lovelace`, `/dashboard`, `/auth`, `/auth/authorize`,
  `/login` and unknown routes return a Home Assistant-styled login page.
* **Auth protocol:** `POST /auth/login_flow` creates a flow (or accepts inline
  credentials), `POST /auth/login_flow/<flow_id>` validates credentials, and
  `POST /auth/token` supports `authorization_code` and `refresh_token`
  grants. Decoy accounts are `admin` (`admin`, `homeassistant`, `password`,
  `12345`) and `homeassistant` (`homeassistant`); any wrong password returns
  `errors.base = invalid_auth`. Credentials, codes and refresh tokens are
  captured in `credentials` and `payload`.
* **Entities (7):** `lock.front_door`, `alarm_control_panel.home_alarm`,
  `camera.living_room`, `climate.thermostat`, `light.living_room`,
  `sensor.power_consumption`, `binary_sensor.motion_hallway`.
* **Service calls:** `GET /api/services` lists domains `lock`, `light`,
  `alarm_control_panel`, `camera`, `climate`, `homeassistant`;
  `POST /api/services/<domain>/<service>` mutates matching entities and returns
  the updated state objects. Unknown entities return 400 `invalid_format`.
* **Exploit traps:** `/api/hassio*`, `/api/hassio_ingress/*`, `/api/error_log`,
  `/local/*`, `/hacsfiles/*` and traversal probes return realistic decoy
  responses and get dedicated `attack_category` values.
* **MQTT mirroring:** each successful state change publishes
  `homeassistant/<domain>/<object_id>/state` to
  `HONEYPOT_MQTT_HOST:HONEYPOT_MQTT_PORT` with a 0.5 s best-effort timeout;
  broker failures never affect HTTP responses.

### Cowrie runtime wiring

* `cowrie.cfg`, `userdb.txt` and `honeyfs/` are mounted `:ro,z`; `logs/cowrie`
  is mounted `:z` at `/cowrie/cowrie-git/var/log/cowrie`.
* `cowrie-log-init` (one-shot, root with only `CHOWN`/`FOWNER`) chowns
  `./logs/cowrie` to `999:999` and mode `0755` before Cowrie starts, matching
  Cowrie's image UID/GID; this removes the `PermissionError` on
  `var/log/cowrie/cowrie.json`.
* Cowrie's `/cowrie/cowrie-git/var` is an image `VOLUME`; the state directory
  `/cowrie/cowrie-git/var/lib/cowrie` is a separate `tmpfs` mounted with
  `uid=999,gid=999`, so host keys and session state never persist across
  container restarts.
* The quarantine volume is group-shared through `HONEYPOT_GID` (default 1000)
  and `quarantine-init` (`chown 0:1000`, `chmod 2770`).

## Layer 3 - `layer3_quarantine/`

`quarantine_elf.py` is a single module with three responsibilities that are
kept separable:

1. **Command parsing** - `extract_download_targets()` turns `wget`, `curl` and
   `tftp` command lines into `DownloadTarget` objects. It never executes them.
2. **Bounded fetching** - `fetch_url()` accepts only public HTTP(S)/TFTP on
   default ports, rejects credentials and redirects, caps payloads at 10 MB and
   resolves the host once so the connection cannot be rebound (SSRF guard).
3. **Storage and metadata** - `store_payload()` writes the sample
   content-addressed under the quarantine directory as `<sha256>.elf` or
   `<sha256>.bin` with mode 0600, computes SHA-256, parses ELF
   class/endianness/`e_machine`, and appends one JSONL record carrying both the
   canonical English fields and the ELF specifics to
   `logs/quarantine/events.jsonl`.

`CowrieLogWatcher` tails `/logs/cowrie/cowrie.json` with a persisted
inode/offset state file (`logs/quarantine/cowrie.offset.json`), so a restart
neither replays old events nor misses new ones. On first sight it starts at the
current end of the log. It runs as its own container (`quarantine-watcher`)
with a read-only root filesystem, no capabilities and a 256 MB memory limit -
decoupled from the honeypot, so a crash of the watcher cannot take down Cowrie.

## Layer 4 - `layer4_pipeline/`

| File | Responsibility |
|------|----------------|
| `logstash/pipeline/honeypot.conf` | Six file inputs: cowrie (`/logs/cowrie/cowrie.json*`), mock-ha (`/logs/mock-ha/requests.jsonl`), mqtt (`/logs/mqtt/mqtt.jsonl`), dionaea (`/logs/dionaea/dionaea.log*`), quarantine (`/logs/quarantine/events.jsonl`), orchestrator (`/logs/orchestrator/*.jsonl`, covering both `config.jsonl` and `reset.jsonl`). Normalizes to the canonical English entity fields, maps timestamps, defaults `known`, serializes structured payloads, and writes `honeypot-%{source_type}-%{+YYYY.MM.dd}`. |
| `provisioning/honeypot-index-template.json` | `honeypot-*` index template with explicit types for every canonical entity field. `dynamic: true`: unmapped string fields get Elasticsearch's default dynamic mapping (`text` with a `.keyword` subfield), as documented in `docs/data-model.md`. |
| `provisioning/honeypot-data-view.json` | Kibana data view definition (`honeypot-*`, time field `@timestamp`). |
| `provisioning/provision-elk.sh` | Idempotent one-shot installer: waits for Elasticsearch and Kibana, installs the template, creates the data view if missing. |

Raw capture is an additional, independent path: the `pcap-mock-ha` sidecar
shares mock-ha's network namespace, runs `tcpdump -C 10 -W 5` and writes a ring
buffer into `./pcaps/` (`honeypot.pcap0` .. `honeypot.pcap4`). It feeds nothing
else - the ELK pipeline is unaffected by it, and losing packets never loses log
documents.

### Log and artifact filenames

| Producer | Path | Notes |
|----------|------|-------|
| Cowrie | `logs/cowrie/cowrie.json*`, `logs/cowrie/audit.log` | JSON event stream (daily rotation) and text audit log |
| Home Assistant mock | `logs/mock-ha/requests.jsonl` | one JSON object per request; auth records include `credentials` |
| MQTT broker | `logs/mqtt/mqtt.jsonl` | connects, subscriptions, publishes, device timer events |
| Dionaea | `logs/dionaea/dionaea.log`, `logs/dionaea/dionaea-errors.log` | upstream text logs, parsed by Logstash |
| Quarantine | `logs/quarantine/events.jsonl`, `logs/quarantine/cowrie.offset.json` | metadata JSONL and watcher offset state |
| Orchestrator | `logs/orchestrator/config.jsonl`, `logs/orchestrator/reset.jsonl` | written only when the manual scripts run |
| Quarantine samples | host `HONEYPOT_QUARANTINE_PATH` (default `./quarantine`), container `/quarantine` | `<sha256>.elf` / `<sha256>.bin`, mode 0600 |
| Raw PCAP | `pcaps/honeypot.pcap0..4` | 5 x 10 MB ring buffer |

## Deployed vs. reference-only assets

| Asset | Status |
|-------|--------|
| `layer1_perimeter/nginx/default.conf`, `noise_filter/`, `iptables/egress_block.sh` | Deployed / operator-run |
| `layer2_honeypots/cowrie/etc/{cowrie.cfg,userdb.txt}`, `cowrie/honeyfs/` | Mounted read-only (`:ro,z`) |
| `layer2_honeypots/cowrie/{entrypoint.py,Dockerfile}` | Reference-only (upstream image + tmpfs used) |
| `layer2_honeypots/smarthome/home-assistant-mock/` | Built and deployed (`mock-ha`) |
| `layer2_honeypots/smarthome/mqtt-mock/` | Built and deployed (`mqtt-mock`) |
| `layer2_honeypots/dionaea/{app.py,Dockerfile}` | Reference-only (upstream `dinotools/dionaea` used) |
| `layer2_honeypots/orchestrator/` | Manual/opt-in scripts, not a Compose service |
| `layer3_quarantine/quarantine_elf.py` | Mounted into `quarantine-watcher` |
| `layer4_pipeline/logstash/pipeline/honeypot.conf`, `provisioning/` | Mounted into Logstash / `elk-provisioner` |
| `tests/` | Host test suite only (`make test`) |

## Layer isolation rules

* Layer 1 never imports Layer 2 code; the proxy only forwards traffic.
* Layer 2 writes only into `logs/<service>/` and the quarantine volume.
* Layer 3 only reads `logs/cowrie/` and writes `logs/quarantine/` plus samples.
* Layer 4 only reads `logs/` and the quarantine volume.
* `tests/` mirrors this split: one test module per layer component, no test
  needs Docker, the network, or a running stack (71 tests via `make test`).
