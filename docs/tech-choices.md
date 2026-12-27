# Technology choices and trade-offs

Every choice below is either required by the project spec or was made to keep
one specific failure mode away from the honeypot. The alternative is named in
each entry, so the decision can be re-litigated without guessing.

## Cowrie (SSH/Telnet) - upstream image, mounted config/honeyfs, keys on `tmpfs`

**Choice:** run `cowrie/cowrie:latest` unchanged; mount the operator `etc/`
directory (`cowrie.cfg`, `userdb.txt`) read-only at
`/cowrie/cowrie-git/etc:ro,z`, mount `honeyfs/` read-only at
`/cowrie/cowrie-git/honeyfs:ro,z`, mount `./logs/cowrie` at
`/cowrie/cowrie-git/var/log/cowrie:z`, and mount
`/cowrie/cowrie-git/var/lib/cowrie` as `tmpfs` with uid/gid 999. A one-shot
`cowrie-log-init` service chowns `./logs/cowrie` to `999:999` before Cowrie
starts.

**Why:** the upstream image is distroless - no `/bin/sh`, no package manager -
so a custom entrypoint cannot simply run there. Its Dockerfile declares
`VOLUME /cowrie/cowrie-git/etc` and `VOLUME /cowrie/cowrie-git/var`; mounting
single files under those paths is shadowed by the anonymous volume (observed:
Cowrie logged "No operator config file found" and the mounted config was absent
inside the container). Mounting the whole `etc/` directory read-only fixes that
and delivers both `cowrie.cfg` and `userdb.txt`. `honeyfs/` is mounted and was
verified to start cleanly; `contents_path` points at it so `cat /bin/sh` and
friends return the BusyBox verification files.

The state directory is `tmpfs`, so Cowrie mints fresh SSH host keys on every
container boot: a static key lets an attacker correlate the box across days and
recognise the honeypot. `./logs/cowrie` is prepared by `cowrie-log-init`
because Cowrie runs as UID/GID 999 while the host directory starts owned by the
operator's UID; without the init step the jsonlog engine fails with
`PermissionError: 'var/log/cowrie/cowrie.json'`.

**Alternative rejected:** building a custom image with a shell entrypoint to
generate keys. The repository keeps `layer2_honeypots/cowrie/entrypoint.py` and
`Dockerfile` as reference-only assets for operators who want that route, but
the default stack does not build them. It adds an attack surface inside the
honeypot and breaks on upstream image updates.

## Home Assistant mock - Flask with auth flow, stateful entities and header scrubbing

**Choice:** a small Flask app that emulates the UI, the real login/token
protocol and the `/api/*` surface:

* Home Assistant-styled login UI on `/`, `/lovelace`, `/dashboard`, `/auth`,
  `/auth/authorize`, `/login` and catch-all routes;
* `POST /auth/login_flow`, `POST /auth/login_flow/<flow_id>` and
  `POST /auth/token` (`authorization_code` and `refresh_token` grants) with
  two decoy accounts (`admin` and `homeassistant`) so bots walk the full
  authentication chain while every username, password, code and refresh token
  is captured;
* seven stateful entities (`lock.front_door`,
  `alarm_control_panel.home_alarm`, `camera.living_room`,
  `climate.thermostat`, `light.living_room`, `sensor.power_consumption`,
  `binary_sensor.motion_hallway`) modified by
  `POST /api/services/<domain>/<service>`;
* exploit-probe traps for Supervisor, ingress, error-log, local/HACS files and
  path traversal;
* best-effort MQTT mirroring of state changes to the broker;
* an `after_request` hook that rewrites `Server` to a plausible nginx banner
  and removes `X-Powered-By`, plus a `ScrubbedRequestHandler` that suppresses
  the Werkzeug banner at the HTTP transport level.

**Why:** a stock Werkzeug banner (`Werkzeug/3.1 Python/3.12`) is an instant
honeypot tell, and the API responses are what make a scanner come back with an
exploit. A stateful login flow and mutable device states are what make the
surface look like a real installation instead of a static mock. Flask is small
enough to keep the mock readable, and both hook points are needed: the handler
covers the WSGI server, the `after_request` hook covers the application. MQTT
mirroring is fire-and-forget with a 0.5 s timeout so the HTTP response never
depends on the broker, and it is skipped under `TESTING` so unit tests never
touch the network.

**Trade-off:** this is an emulation, not Home Assistant. It answers plausible
routes instead of running the real product, so it cannot be exploited as deeply
- but it also cannot be used as a pivot onto the host.

## MQTT - hand-written broker instead of Mosquitto

**Choice:** implement the subset of MQTT 3.1.1 that scanners and clients
actually use (CONNECT, PUBLISH QoS 0/1, SUBSCRIBE, UNSUBSCRIBE, PING,
DISCONNECT) in ~400 lines of asyncio.

**Why:** a real broker with permissive defaults would happily accept a client
that then tries to use it as a message bus; more importantly, Mosquitto does not
log in our data model. Owning the packet loop means every CONNECT, SUBSCRIBE and
PUBLISH is written as one JSONL record with `IP-Adresse`, `Session_ID` and
`Angriffskategorie`, and the dummy device publisher can be part of the same
process. The broker also receives Home Assistant's mirrored state changes on
`homeassistant/<domain>/<object_id>/state`, so the two smart-home services
look like one system.

**Trade-off:** no TLS, no retained messages, no QoS 2. Those are out of scope
for an attacker-facing decoy and would each need their own logging path.

## Dionaea for HTTP payload capture

**Choice:** run the upstream `dinotools/dionaea` image and route `/_dionaea/`
through the same Nginx. The local `layer2_honeypots/dionaea/app.py` and
`Dockerfile` are reference-only assets, not part of the deployed stack.

**Why:** Dionaea already handles malformed HTTP and protocol confusion far
better than a Flask route can, and it is the standard tool for capture. Reusing
Nginx for the route keeps a single public port (80), so the site looks like one
web server rather than two services glued together. On the VPS the Dionaea
host port is removed and only the internal `expose: 80` remains.

## Nginx reverse proxy + separate CIDR noise filter

**Choice:** one Nginx on `127.0.0.1:80` in front of Home Assistant, and a
standalone Python module for scanner classification instead of an Nginx Lua
block or a firewall set.

**Why:** the proxy gives header scrubbing and a single entry point with almost
no code. The classifier stays out of the request path because dropping scanner
traffic is a *policy* decision that a researcher may want to flip per
experiment: `tag` keeps the data (default, useful for measurement), `drop` marks
it for blocking. A Python module can be unit-tested with pinned CIDRs and reused
by any ingress adapter; an Nginx Lua filter cannot be tested without Nginx.

**Trade-off:** the filter is a library plus CLI, not an inline enforcement
point. The VPS egress script and the operator's proxy config are where the
decision is actually applied.

## Decoupled ELF quarantine

**Choice:** a separate watcher container that tails Cowrie's JSON log and
re-downloads the URLs itself, instead of hooking Cowrie's `download` command.

**Why:** decoupling means the watcher can crash, restart or be upgraded without
disturbing the honeypot, and it also captures downloads from shell commands that
Cowrie merely emulates. The fetcher is defensive by construction: public
destinations only, no redirects, no credentials, 10 MB cap, pinned resolution,
no execution. The watcher starts at the current end of `cowrie.json` on first
sight (persisted in `logs/quarantine/cowrie.offset.json`) so restarts neither
replay history nor miss new lines, and it tolerates rotation/truncation by
inode and size checks.

**Trade-off (noexec):** samples are stored on a host bind mount that the volume
definition requests with `noexec`. Docker 29's local volume driver ignores that
bind option - verified by executing a 0755 probe inside the watcher - so the
guarantee rests on two other mechanisms: the writer stores every sample mode
0600, and Logstash mounts the volume read-only. On a VPS the host directory (or
its filesystem) must additionally be mounted `noexec`; see
`docs/vps-deployment.md`. The one-shot `quarantine-init` sets the volume to
`0:${HONEYPOT_GID}` mode `2770` so Cowrie (UID 999, group via `group_add`) and
the watcher (UID/GID 1000) can write while keeping the shared directory
group-controlled.

## ELK for correlation, raw PCAP alongside it

**Choice:** Logstash file inputs -> Elasticsearch -> Kibana, with a
`honeypot-<source_type>-<date>` per source (cowrie, mock-ha, mqtt, dionaea,
quarantine, orchestrator) and one index template. The orchestrator input is
`/logs/orchestrator/*.jsonl`, so both `config.jsonl` and `reset.jsonl` are
ingested. Raw packets are written by a `tcpdump` sidecar in mock-ha's network
namespace with `-C 10 -W 5`.

**Why:** JSONL on disk is the durable source of truth - if Elasticsearch dies,
nothing is lost, Logstash simply resumes from its sincedb offset (persisted on a
named volume so restarts do not duplicate documents). Elasticsearch gives the
cross-source correlation the demo needs. PCAP is kept because JSON logs cannot
answer "what did the packet really look like"; it is ring-buffered so it can
never fill the disk, and it is not a pipeline stage, so losing packets never
loses documents.

**Mapping trade-off:** the canonical five-entity fields and known quarantine
extras are explicitly mapped by the index template, which leaves
`"dynamic": true` without dynamic templates. Unmapped strings therefore fall
back to Elasticsearch's default `text` + `.keyword` mapping; exact filters and
aggregations on those fields (for example `architecture` or
`credentials.username`) use the `.keyword` subfield. This keeps new producer
fields indexable without silently rejecting documents, at the cost of needing
`.keyword` in Kibana queries.

**Trade-off:** no Filebeat. Filebeat would add a shipper per container and a
second configuration format for zero benefit at this scale; the same argument is
why Logstash reads the files directly. Logstash also keeps `manage_template =>
false` so the one-shot `elk-provisioner` is the single owner of template and
data-view installation.

## Local bridge network vs. VPS macvlan

**Choice:** `docker-compose.yml` is the local stack - bridge network, all ports
bound to `127.0.0.1` (Nginx 80, Cowrie 2222/2223, Home Assistant 8123, MQTT
1883, Dionaea 8080, Elasticsearch 9200, Kibana 5601). `docker-compose.vps.yml`
is an override that puts the honeypot services on macvlan with static addresses
and public port bindings (80, Cowrie 22->2222 and 23->2223, 8123, 1883; Dionaea
internal only; Elasticsearch/Kibana stay loopback-only).

**Why:** local reproducibility is a grading requirement and a bridge network
needs no host NIC tuning. On a VPS, macvlan gives each honeypot its own
layer-2 presence and real source addresses, which is what makes the captured
data comparable to a physical device. Keeping the two in separate files means
`make up` can never accidentally expose the honeypot.

**Trade-off:** macvlan containers cannot talk to their own host, so the watcher
gets a fixed address and the egress script has to allow that one address
explicitly. The egress script supports IPv4 (`HONEYPOT_SUBNET`) and optionally
IPv6 (`HONEYPOT_SUBNET_V6` via `ip6tables`), filtering management CIDRs by
address family.

## Test environment and Makefile

**Choice:** a named Conda environment (`iothoney`, overridable with
`CONDA_ENV`), dependencies pinned in `requirements.txt` (`flask`, `pytest`),
and `make test` / `make demo` running through `conda run -n iothoney`. The
Makefile clears inherited `CONDA_SHLVL`/`CONDA_DEFAULT_ENV`/`CONDA_PROMPT_MODIFIER`
so activation stays deterministic from a stale shell. The suite currently
collects 71 tests; no test needs Docker, the network, or a running stack.

**Why:** the grading environment requires `conda run -n iothoney`, and a
`requirements.txt` makes the environment reproducible without installing into
`(base)`. The unused `audit` Make target was removed so every `.PHONY` entry
has a recipe.
