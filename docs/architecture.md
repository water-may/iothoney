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
                                      Dionaea :8080
   |                                      |
   |  logs/*.jsonl + quarantine volume    |
   v                                      v
[Layer 3] quarantine watcher  ------>  [Layer 4] Logstash -> Elasticsearch -> Kibana
                                                   + tcpdump sidecar -> ./pcaps/
```

## Layer 1 - `layer1_perimeter/`

| File | Responsibility |
|------|----------------|
| `nginx/default.conf` | Reverse proxy on `127.0.0.1:80` in front of the Home Assistant mock. `server_tokens off`, upstream `Server`/`X-Powered-By` stripped, `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto` set, `/_dionaea/` routed to the payload-capture service. |
| `noise_filter/noise_filter.py` | Standalone classifier. Loads Shodan/Censys CIDRs from a pinned JSON snapshot, returns a `FilterDecision` with `action` (`tag`/`drop`) and tags. Has no third-party dependencies and a CLI (`python noise_filter.py 71.6.135.131`). |
| `noise_filter/scanner_cidrs.json` | Pinned, reviewed snapshot of the scanner ranges, so the module never fetches the network at runtime. |
| `iptables/egress_block.sh` | VPS-only. Installs a dedicated chain hooked into `FORWARD` for the honeypot subnet, allows established/related traffic, DNS, allow-listed management endpoints and the quarantine downloader, and drops everything else. |

The noise filter is deliberately *not* wired into Nginx via Lua: keeping it a
plain Python module makes it unit-testable and lets an operator use it from any
ingress adapter (Nginx `access_by_lua`, an upstream proxy, or a log post-filter)
without changing the core logic. In `tag` mode nothing is dropped, which is the
safe default for a research honeypot.

## Layer 2 - `layer2_honeypots/`

| File | Responsibility |
|------|----------------|
| `cowrie/etc/cowrie.cfg` | SSH/Telnet configuration: scrubbed banners, BusyBox verification (`echo`, `cat /bin/sh`), JSON logging to `var/log/cowrie/cowrie.json`, downloads into `/quarantine/cowrie/downloads`. |
| `cowrie/honeyfs/` | Canned filesystem shown to the attacker (`/etc/issue.net`, `/bin/sh`, `/bin/busybox`, `/usr/bin/dash`). |
| `cowrie/entrypoint.py`, `cowrie/Dockerfile` | Helper image definition kept for operators who want to rebuild Cowrie with the bundled honeyfs; the default stack uses the upstream `cowrie/cowrie` image with `tmpfs` host keys. |
| `smarthome/home-assistant-mock/app.py` | Flask app that answers like Home Assistant (`/`, `/api/states`, `/api/config`, catch-all login page), logs every request as JSONL with the German field names, and scrubs `Server`/`X-Powered-By`. |
| `smarthome/mqtt-mock/broker.py` | Dependency-free MQTT 3.1.1 broker: CONNECT/CONNACK, PUBLISH with QoS 0/1, SUBSCRIBE/SUBACK, UNSUBSCRIBE, PING, DISCONNECT. Logs connections, subscriptions and messages; publishes dummy device state on a timer. |
| `dionaea/app.py`, `dionaea/Dockerfile` | Reference payload-capture service assets; the stack runs the upstream `dinotools/dionaea` image with logs mounted into `logs/dionaea/`. |
| `orchestrator/config.yaml` | The `Honeypot_Config` source of truth: `Anzahl_Container`, `Logginglevel`, `aktive_Dienste`, reset services, exposed ports, `simulierte_dienste`. |
| `orchestrator/config_loader.py` | Dependency-free YAML subset parser, validation and JSONL export of the entity. |
| `orchestrator/reset_loop.py` | Periodic `docker restart` of the configured services, logged as `orchestrator_reset`. Manual/opt-in. |

## Layer 3 - `layer3_quarantine/`

`quarantine_elf.py` is a single module with three responsibilities that are
kept separable:

1. **Command parsing** - `extract_download_targets()` turns `wget`, `curl` and
   `tftp` command lines into `DownloadTarget` objects. It never executes them.
2. **Bounded fetching** - `fetch_url()` accepts only public HTTP(S)/TFTP on
   default ports, rejects credentials and redirects, caps payloads at 10 MB and
   resolves the host once so the connection cannot be rebound (SSRF guard).
3. **Storage and metadata** - `store_payload()` writes the sample
   content-addressed under the quarantine directory with mode 0600, computes
   SHA-256, parses ELF class/endianness/`e_machine`, and appends one JSONL
   record carrying both the canonical German fields and the ELF specifics.

`CowrieLogWatcher` tails `cowrie.json` with a persisted inode/offset state file,
so a restart neither replays old events nor misses new ones. It runs as its own
container (`quarantine-watcher`) with a read-only root filesystem, no
capabilities and a 256 MB memory limit - decoupled from the honeypot, so a
crash of the watcher cannot take down Cowrie.

## Layer 4 - `layer4_pipeline/`

| File | Responsibility |
|------|----------------|
| `logstash/pipeline/honeypot.conf` | Six file inputs (cowrie, mock-ha, mqtt, dionaea, quarantine, orchestrator), normalization to the German entity fields, timestamp mapping, `bekannt` default, payload serialization, and the `honeypot-%{source_type}-%{+YYYY.MM.dd}` index target. |
| `provisioning/honeypot-index-template.json` | `honeypot-*` index template with explicit types for every entity field. |
| `provisioning/honeypot-data-view.json` | Kibana data view definition. |
| `provisioning/provision-elk.sh` | Idempotent one-shot installer: waits for Elasticsearch and Kibana, installs the template, creates the data view if missing. |

Raw capture is an additional, independent path: the `pcap-mock-ha` sidecar
shares mock-ha's network namespace, runs `tcpdump -C 10 -W 5` and writes a ring
buffer into `./pcaps/`. It feeds nothing else - the ELK pipeline is unaffected
by it, and losing packets never loses log documents.

## Layer isolation rules

* Layer 1 never imports Layer 2 code; the proxy only forwards traffic.
* Layer 2 writes only into `logs/<service>/` and the quarantine volume.
* Layer 3 only reads `logs/cowrie/` and writes `logs/quarantine/` plus samples.
* Layer 4 only reads `logs/` and the quarantine volume.
* `tests/` mirrors this split: one test module per layer component, no test
  needs Docker, the network, or a running stack.
