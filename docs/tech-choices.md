# Technology choices and trade-offs

Every choice below is either required by the project spec or was made to keep
one specific failure mode away from the honeypot. The alternative is named in
each entry, so the decision can be re-litigated without guessing.

## Cowrie (SSH/Telnet) - upstream image, host keys on `tmpfs`

**Choice:** run `cowrie/cowrie:latest` unchanged, mount `cowrie.cfg` read-only,
and mount `/cowrie/cowrie-git/var/lib/cowrie` as `tmpfs` with uid/gid 999.

**Why:** the upstream image is distroless - no `/bin/sh`, no package manager -
so a custom entrypoint script cannot run there, and every file the attacker can
write is thrown away at restart. `tmpfs` also regenerates the SSH host keys on
each boot, which is what makes the fingerprint rotate between sessions (a static
key lets an attacker correlate the box across days and recognise the honeypot).

**Alternative rejected:** building a custom image with a shell entrypoint to
generate keys. It adds an attack surface inside the honeypot and breaks on
upstream image updates.

## Home Assistant mock - Flask with header scrubbing

**Choice:** a small Flask app that emulates the UI and the `/api/*` surface,
with an `after_request` hook that rewrites `Server` to a plausible nginx banner
and removes `X-Powered-By`, plus a `ScrubbedRequestHandler` that suppresses the
Werkzeug banner at the HTTP transport level.

**Why:** a stock Werkzeug banner (`Werkzeug/3.1 Python/3.12`) is an instant
honeypot tell, and the API responses are what make a scanner come back with an
exploit. Flask is small enough to keep the mock readable, and both hook points
are needed: the handler covers the WSGI server, the `after_request` hook covers
the application.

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
process.

**Trade-off:** no TLS, no retained messages, no QoS 2. Those are out of scope
for an attacker-facing decoy and would each need their own logging path.

## Dionaea for HTTP payload capture

**Choice:** run the upstream `dinotools/dionaea` image and route `/_dionaea/`
through the same Nginx.

**Why:** Dionaea already handles malformed HTTP and protocol confusion far
better than a Flask route can, and it is the standard tool for capture. Reusing
Nginx for the route keeps a single public port (80), so the site looks like one
web server rather than two services glued together.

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
no execution.

**Trade-off (noexec):** samples are stored on a host bind mount that the volume
definition requests with `noexec`. Docker 29's local volume driver ignores that
bind option - verified by executing a 0755 probe inside the watcher - so the
guarantee rests on two other mechanisms: the writer stores every sample mode
0600, and Logstash mounts the volume read-only. On a VPS the host directory (or
its filesystem) must additionally be mounted `noexec`; see
`docs/vps-deployment.md`.

## ELK for correlation, raw PCAP alongside it

**Choice:** Logstash file inputs -> Elasticsearch -> Kibana, with a
`honeypot-<source>-<date>` per source and one index template. Raw packets are
written by a `tcpdump` sidecar in mock-ha's network namespace with `-C 10 -W 5`.

**Why:** JSONL on disk is the durable source of truth - if Elasticsearch dies,
nothing is lost, Logstash simply resumes from its sincedb offset (persisted on a
named volume so restarts do not duplicate documents). Elasticsearch gives the
cross-source correlation the demo needs. PCAP is kept because JSON logs cannot
answer "what did the packet really look like"; it is ring-buffered so it can
never fill the disk, and it is not a pipeline stage, so losing packets never
loses documents.

**Trade-off:** no Filebeat. Filebeat would add a shipper per container and a
second configuration format for zero benefit at this scale; the same argument is
why Logstash reads the files directly.

## Local bridge network vs. VPS macvlan

**Choice:** `docker-compose.yml` is the local stack - bridge network, all ports
bound to `127.0.0.1`. `docker-compose.vps.yml` is an override that puts the
honeypot services on macvlan with static addresses and public port bindings.

**Why:** local reproducibility is a grading requirement and a bridge network
needs no host NIC tuning. On a VPS, macvlan gives each honeypot its own
layer-2 presence and real source addresses, which is what makes the captured
data comparable to a physical device. Keeping the two in separate files means
`make up` can never accidentally expose the honeypot.

**Trade-off:** macvlan containers cannot talk to their own host, so the watcher
gets a fixed address and the egress script has to allow that one address
explicitly.
