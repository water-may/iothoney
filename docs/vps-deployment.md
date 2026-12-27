# VPS deployment

The local stack stays on a Docker bridge with loopback bindings. The VPS
deployment swaps the network layer for macvlan and publishes the honeypot
ports on the public interface - the honeypots themselves are unchanged.

## 0. Prerequisites

* Docker Engine + Compose v2, root or a user in the `docker` group.
* A provider-assigned "external" or "additional" IP block (`/29` is enough) or
  permission to use macvlan on the main interface.
* Ports 22, 23, 80, 1883, 8123 free on the host. Docker's own SSH must move if
  Cowrie takes port 22 (see the warning below).
* The repository checked out at `/srv/iothoney` and Compose commands run from
  that directory, so the relative `./logs`, `./pcaps` and `./layer*` bind mounts
  resolve under `/srv/iothoney` (only the quarantine host path is configurable
  via `HONEYPOT_QUARANTINE_PATH`).

## 1. Environment variables

### Compose / `.env` variables

Create `.env` next to `docker-compose.yml` (or export these in the shell):

| Variable | Default | Purpose |
|----------|---------|---------|
| `HONEYPOT_MACVLAN_PARENT` | `eth0` | Host interface that carries the public IPs (`ip -br addr`) |
| `HONEYPOT_MACVLAN_SUBNET` | `192.0.2.0/24` (documentation placeholder) | Provider IPv4 block for the macvlan network |
| `HONEYPOT_MACVLAN_GATEWAY` | `192.0.2.1` (documentation placeholder) | Gateway of the macvlan subnet |
| `HONEYPOT_QUARANTINE_WATCHER_IP` | `192.0.2.20` (documentation placeholder) | Fixed IPv4 address for the Layer 3 downloader; must be inside the subnet |
| `HONEYPOT_QUARANTINE_PATH` | `${PWD}/quarantine` | Host directory bound as the `quarantine-data` volume (use `/srv/iothoney/quarantine`) |
| `HONEYPOT_UID` | `1000` | UID for `quarantine-watcher` and `mqtt-mock` |
| `HONEYPOT_GID` | `1000` | GID for `quarantine-watcher`/`mqtt-mock`, `quarantine-init` group ownership, and Cowrie `group_add` |

```dotenv
# Host interface that carries the public IPs (check with `ip -br addr`)
HONEYPOT_MACVLAN_PARENT=eth0
# Provider IP block and its gateway
HONEYPOT_MACVLAN_SUBNET=203.0.113.0/24
HONEYPOT_MACVLAN_GATEWAY=203.0.113.1
# Fixed address for the Layer 3 downloader (must be inside the subnet)
HONEYPOT_QUARANTINE_WATCHER_IP=203.0.113.20
# Host path that becomes the quarantine (noexec) volume
HONEYPOT_QUARANTINE_PATH=/srv/iothoney/quarantine
# Optional: match the host operator account when it is not 1000:1000
HONEYPOT_UID=1000
HONEYPOT_GID=1000
```

The `192.0.2.0/24` values in `docker-compose.vps.yml` are reserved
documentation addresses; the stack will not be reachable until real values are
set. Validate the merged configuration before starting anything:

```bash
docker compose -f docker-compose.yml -f docker-compose.vps.yml config -q
```

### Container environment variables

| Variable | Compose / code default | Consumer |
|----------|------------------------|----------|
| `HONEYPOT_MQTT_HOST` | `mqtt-mock` in Compose (`""` in the app) | Home Assistant mock MQTT mirroring |
| `HONEYPOT_MQTT_PORT` | `1883` | Home Assistant mock MQTT mirroring |
| `HONEYPOT_SERVER_HEADER` | `nginx/1.18.0 (Ubuntu)` | Home Assistant mock `Server` banner (and reference Dionaea app) |
| `HONEYPOT_JWT_SECRET` | `honeypot-decoy-signing-key` | Home Assistant mock decoy JWT signing |
| `HONEYPOT_LOG_DIR` | `/logs/mock-ha` | Home Assistant mock / capture proxy JSONL output directory |
| `UPSTREAM_URL` | `http://real-ha:8123` | `ha-capture-proxy` forwarding target (profile `real-ha`) |
| `DIONAEA_SERVER_HEADER` | `nginx/1.18.0 (Ubuntu)` | Reference-only `dionaea/app.py` |
| `ORCHESTRATOR_LOG` | `/logs/orchestrator/config.jsonl` | `orchestrator/config_loader.py` `--log` default |

### Provisioning script variables (`provision-elk.sh`)

| Variable | Default | Purpose |
|----------|---------|---------|
| `ELASTICSEARCH_URL` | `http://elasticsearch:9200` | Elasticsearch base URL |
| `KIBANA_URL` | `http://kibana:5601` | Kibana base URL |
| `TEMPLATE_FILE` | `/provisioning/honeypot-index-template.json` | Index template to `PUT` |
| `DATA_VIEW_FILE` | `/provisioning/honeypot-data-view.json` | Kibana data view to create |
| `MAX_ATTEMPTS` | `90` | Readiness polling attempts (2 s apart) |

### Egress script variables (`layer1_perimeter/iptables/egress_block.sh`)

| Variable | Default | Purpose |
|----------|---------|---------|
| `HONEYPOT_SUBNET` | required (IPv4 CIDR) | Source subnet hooked into `FORWARD` |
| `HONEYPOT_SUBNET_V6` | unset | Optional IPv6 source CIDR; enables the same policy via `ip6tables` |
| `MANAGEMENT_CIDRS` | `""` | Comma-separated allow-listed CIDRs (IPv4 and/or IPv6; filtered by family) |
| `MANAGEMENT_TCP_PORTS` | `22,443` | Comma-separated TCP ports allowed to management CIDRs |
| `QUARANTINE_WATCHER_IP` | `""` | IPv4 address allowed outbound TCP 80/443 and UDP 69 (ingress/egress exception) |
| `IPTABLES_BIN` | `iptables` | IPv4 binary override |
| `IP6TABLES_BIN` | `ip6tables` | IPv6 binary override |

### CLI / profile variable

`./iothoney setup` (`make setup`) writes `COMPOSE_PROFILES=...` to the
gitignored `.env`; Docker Compose reads it automatically, and `./iothoney
up|down|status` pass it explicitly. Select one HA mode (`mock-ha` or
`real-ha`) plus optional `cowrie`, `dionaea`, `mqtt`, `quarantine`, `elk`,
and `pcap` (requires `mock-ha`).

### Makefile variable

| Variable | Default | Purpose |
|----------|---------|---------|
| `CONDA_ENV` | `iothoney` | Conda environment used by `make test` and `make demo` |

## 2. Prepare the host directories and bind paths

```bash
sudo mkdir -p /srv/iothoney/{quarantine,pcaps}
sudo mkdir -p /srv/iothoney/logs/{cowrie,mock-ha,mqtt,dionaea,quarantine,orchestrator}
sudo chown -R "${HONEYPOT_UID:-1000}:${HONEYPOT_GID:-1000}" \
  /srv/iothoney/logs/mqtt /srv/iothoney/logs/quarantine /srv/iothoney/logs/orchestrator
sudo chown 0:"${HONEYPOT_GID:-1000}" /srv/iothoney/quarantine
sudo chmod 2770 /srv/iothoney/quarantine
```

How the bind paths map (run Compose from `/srv/iothoney`):

| Host path | Container mount | Writer(s) |
|-----------|-----------------|-----------|
| `/srv/iothoney/logs` | Logstash `/logs:ro,z`; individual services mount their own subdirectories | All layers |
| `/srv/iothoney/logs/cowrie` | Cowrie `/cowrie/cowrie-git/var/log/cowrie:z`; watcher `/logs/cowrie:ro,z` | Cowrie UID/GID 999; `cowrie-log-init` sets ownership `999:999` mode `0755` on every start |
| `/srv/iothoney/logs/mqtt` | `mqtt-mock` `/logs/mqtt` | `HONEYPOT_UID`:`HONEYPOT_GID` (default 1000:1000) |
| `/srv/iothoney/logs/quarantine` | `quarantine-watcher` `/logs/quarantine:rw,z` | `HONEYPOT_UID`:`HONEYPOT_GID` (default 1000:1000) |
| `/srv/iothoney/logs/mock-ha`, `/srv/iothoney/logs/dionaea`, `/srv/iothoney/logs/orchestrator` | `mock-ha`, `dionaea`, optional orchestrator scripts | Containers run as root; orchestrator scripts run as the operator |
| `/srv/iothoney/pcaps` | `pcap-mock-ha` `/pcaps:Z` | tcpdump sidecar (root) |
| `/srv/iothoney/quarantine` | `quarantine-data` `/quarantine:rw,z` | `quarantine-init` sets `0:${HONEYPOT_GID}` mode `2770`; Cowrie UID 999 + group `HONEYPOT_GID`, watcher UID/GID 1000 |

Cowrie's config, credentials and honeyfs are mounted read-only from the
repository (`layer2_honeypots/cowrie/etc` and `honeyfs` at `:ro,z`), so no host
copy is needed. Cowrie's `tmpfs` state directory regenerates SSH host keys on
each restart.

## 3. Mount the quarantine noexec

This is the step that actually makes dropped binaries non-executable. Docker's
local volume driver ignores a `noexec` bind option, so the kernel flag must come
from the host mount:

```bash
# Dedicated filesystem (recommended)
sudo mkfs.ext4 /dev/vdb1
sudo mount -o noexec,nosuid,nodev /dev/vdb1 /srv/iothoney/quarantine

# Persist it
echo '/dev/vdb1 /srv/iothoney/quarantine ext4 noexec,nosuid,nodev 0 2' | sudo tee -a /etc/fstab
```

Verify from inside the container after startup:

```bash
docker compose -f docker-compose.yml -f docker-compose.vps.yml exec quarantine-watcher \
  grep ' /quarantine ' /proc/mounts
# expect: ... noexec ...
```

If the host filesystem cannot be remounted, the fallback is the code-level
protection already in place: every sample is written mode 0600 and the volume is
mounted read-only in Logstash.

## 4. Start the stack

Configure profiles first (`./iothoney setup` or `COMPOSE_PROFILES=...` in `.env`),
then start the merged stack:

```bash
docker compose -f docker-compose.yml -f docker-compose.vps.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.vps.yml ps -a
```

One-shot init services should show `Exited (0)`: `quarantine-init`,
`cowrie-log-init` and `elk-provisioner`. Cowrie must start with
`Reading configuration from ['etc/cowrie.cfg']` and without any
`PermissionError` or `Failed to load output engine: jsonlog` lines:

```bash
docker compose logs cowrie | grep -Ei 'permissionerror|failed to load output|reading configuration'
```

Expected public surface:

| Port | Service |
|------|---------|
| 22 | Cowrie SSH (container port 2222) |
| 23 | Cowrie Telnet (container port 2223) |
| 80 | Nginx -> Home Assistant mock (login UI, `/auth/*`, `/api/*`) / `/_dionaea/` |
| 1883 | MQTT broker |
| 8123 | Home Assistant mock |

Dionaea has no published host port on the VPS (reached through Nginx
`/_dionaea/`). Elasticsearch (9200) and Kibana (5601) stay private
(`127.0.0.1` loopback). Reach Kibana through an SSH tunnel rather than
publishing it:

```bash
ssh -L 5601:127.0.0.1:5601 admin@vps
# then open http://127.0.0.1:5601
```

> **Warning:** binding Cowrie to port 22 on the public interface means Docker's
> own SSH daemon must listen elsewhere (for example `Port 2222` in
> `/etc/ssh/sshd_config`) before you start the honeypot, otherwise you lose
> administrative access.

## 5. Apply the egress block

The honeypot subnet must not be usable as a pivot. After the network exists:

```bash
sudo QUARANTINE_WATCHER_IP=203.0.113.20 \
     HONEYPOT_SUBNET=203.0.113.0/24 \
     HONEYPOT_SUBNET_V6=2001:db8:1::/64 \
     MANAGEMENT_CIDRS=198.51.100.10/32,2001:db8:2::10/128 \
     MANAGEMENT_TCP_PORTS=22,443 \
     bash layer1_perimeter/iptables/egress_block.sh
```

`HONEYPOT_SUBNET_V6` is optional; when set, the same chain policy is installed
for IPv6 via `ip6tables`. Management entries without `:` go to the IPv4 chain
and entries with `:` go to the IPv6 chain; the downloader exception applies to
IPv4 only (the watcher gets a fixed IPv4 macvlan address).

What the script allows:

* established/related traffic (so replies reach the honeypot),
* DNS over UDP/TCP 53,
* the quarantine watcher address to TCP 80/443 and UDP 69 only,
* allow-listed management CIDRs on the configured TCP ports.

Everything else from the honeypot subnet is dropped. The script owns only the
`HONEYPOT-EGRESS` chain plus one jump rule in `FORWARD` per family; it never
flushes Docker's chains, so it is safe to re-run. Inspect it with:

```bash
sudo iptables -S HONEYPOT-EGRESS
sudo ip6tables -S HONEYPOT-EGRESS   # when HONEYPOT_SUBNET_V6 was set
```

Persist it across reboots with a systemd unit that runs the same command after
`docker.service`, or add the chain to your existing firewall manager.

## 6. Verify the deployment

```bash
# Public surface
curl -sSI http://<vps-ip>/api/states          # HTTP/1.1 200, Server: nginx
curl -sS  http://<vps-ip>/api/states | head    # 7 stateful entities
curl -sS  -X POST http://<vps-ip>/auth/login_flow \
  -H 'Content-Type: application/json' \
  -d '{"client_id":"http://<vps-ip>/","handler":["homeassistant",null]}'
ssh-keyscan -p 22 <vps-ip> | head -3          # Cowrie host key
nc -vz <vps-ip> 1883                          # MQTT reachable

# Raw capture is running
ls -l ./pcaps/                                # honeypot.pcap0 .. honeypot.pcap4

# Pipeline is receiving
curl -s 'http://127.0.0.1:9200/_cat/indices/honeypot-*?v'

# Host test suite (84 tests)
make test

# Noise filter classifies a known scanner
python -m layer1_perimeter.noise_filter.noise_filter 71.6.135.131
```

## 7. Operational notes

* **Disk:** `pcaps/` is a 5 x 10 MB ring buffer (50 MB). `logs/` and
  `quarantine/` grow without bound - rotate them or move them to the noexec
  volume's filesystem.
* **Log files:** Cowrie writes `logs/cowrie/cowrie.json*` and
  `logs/cowrie/audit.log`; Home Assistant mock writes
  `logs/mock-ha/requests.jsonl`; MQTT writes `logs/mqtt/mqtt.jsonl`; Dionaea
  writes `logs/dionaea/dionaea.log` and `dionaea-errors.log`; quarantine writes
  `logs/quarantine/events.jsonl` (state `cowrie.offset.json`); orchestrator
  writes `logs/orchestrator/config.jsonl` and `reset.jsonl`. Logstash tails
  `/logs/orchestrator/*.jsonl`, so both orchestrator files are ingested.
* **Reset loop:** the orchestrator reset script is manual/opt-in. `config.yaml`
  lives in `layer2_honeypots/orchestrator/`; run e.g.
  `python layer2_honeypots/orchestrator/reset_loop.py --config layer2_honeypots/orchestrator/config.yaml --log /srv/iothoney/logs/orchestrator/reset.jsonl --once`.
  It needs the Docker socket and restarts honeypots, so do not enable it before
  the deployment is stable.
* **Real Home Assistant:** profile `real-ha` runs `real-ha` (no host port)
  behind `ha-capture-proxy`; both register the `ha-backend` network alias in
  place of `mock-ha`. The VPS public port 8123 still reaches the configured
  HA backend through Docker, while real HA itself stays internal.
* **Smart-home emulation:** the Home Assistant mock serves the login UI,
  `/auth/login_flow` + `/auth/token` (decoy accounts `admin` /
  `homeassistant`), 7 stateful entities and `POST /api/services/...`, and mirrors
  state changes to the MQTT broker on `homeassistant/<domain>/<object_id>/state`.
  The full `attack_category` catalog is in `docs/data-model.md`.
* **Logstash restarts:** sincedb offsets live on the `logstash-data` volume, so
  restarting Logstash does not re-ingest the whole log directory.
* **Mapping:** the index template explicitly maps the canonical fields and
  known extras; unmapped strings use Elasticsearch's dynamic `text` + `.keyword`
  mapping. Use `.keyword` for exact filters/aggregations in Kibana.
* **Noise filter mode:** keep `tag` while collecting measurement data; switch to
  `drop` only when you also block the scanner ranges at the proxy/firewall, since
  the module itself does not drop packets.
* **Updates:** the pinned scanner CIDR snapshot
  (`layer1_perimeter/noise_filter/scanner_cidrs.json`) is intentionally static.
  Refresh it from the MISP warning lists on a schedule you control.
