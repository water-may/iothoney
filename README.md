# iothoney - Smart-Home Hybrid IoT Honeypot

A four-layer honeypot that emulates a small smart-home installation (Home
Assistant, MQTT, SSH/Telnet, HTTP), filters scanner noise, quarantines dropped
ELF binaries, stores raw PCAPs, and ships every interaction into Elasticsearch
and Kibana using a fixed German data model.

Built for the TU Berlin "JS6" project. Every layer can be reasoned about on its
own; the only coupling between layers is the log directory and the shared
quarantine volume.

## Architecture in one table

| Layer | Directory | What it does | Listens on |
|-------|-----------|--------------|------------|
| 1 - Perimeter | `layer1_perimeter/` | Nginx reverse proxy, Shodan/Censys noise filter, VPS egress blocking | TCP 80 (proxy) |
| 2 - Honeypots | `layer2_honeypots/` | Cowrie SSH/Telnet, Home Assistant mock, MQTT broker, Dionaea, orchestrator | TCP 2222, 2223, 8123, 1883, 8080 |
| 3 - Quarantine | `layer3_quarantine/` | Decoupled watcher for `wget`/`curl`/`tftp`; SHA-256 + ELF metadata | - |
| 4 - Pipeline | `layer4_pipeline/` | Logstash -> Elasticsearch -> Kibana, index template, Kibana data view, raw PCAP sidecar | TCP 9200, 5601, PCAP to `./pcaps/` |

All host ports are bound to `127.0.0.1` locally. The VPS deployment replaces
those bindings with macvlan containers; see `docs/vps-deployment.md`.

## Quickstart

```bash
make up      # docker compose up -d, builds the mocks, starts the full stack
make test    # conda run -n iothoney pytest tests/
make demo    # attacker simulation + correlated Elasticsearch results
make ps      # container status
make logs    # follow logs
make down    # stop everything (keeps volumes)
make clean   # stop and delete volumes
```

Requirements: Docker with Compose v2, and a Conda environment named `iothoney`
with `pytest` and `flask` (the unit tests import the Flask mock directly).

First start takes a minute: Elasticsearch needs to become healthy before the
one-shot provisioner can install the index template and the Kibana data view.

Useful endpoints after `make up`:

* `http://127.0.0.1:80/` - Home Assistant UI through Nginx
* `http://127.0.0.1:80/api/states` - emulated entity states
* `http://127.0.0.1:5601/` - Kibana ("Honeypot Logs" data view)
* `http://127.0.0.1:9200/` - Elasticsearch REST API
* `ssh -p 2222 root@127.0.0.1` - Cowrie
* `nc 127.0.0.1 1883` - MQTT broker

## What a run produces

| Artifact | Location | Format |
|----------|----------|--------|
| Web/MQTT/Cowrie/Dionaea events | `logs/<service>/*.jsonl` | one JSON object per line, German field names |
| Quarantine metadata | `logs/quarantine/events.jsonl` | JSONL with `sha256`, `e_machine`, `architecture` |
| Quarantined samples | `quarantine/` (Docker volume) | content-addressed `.elf` / `.bin`, mode 0600 |
| Raw packets | `pcaps/honeypot.pcap0..4` | ring buffer, 10 MB per file, 5 files |
| Kibana documents | indices `honeypot-<source>-<date>` | mapped by the installed index template |

`logs/`, `pcaps/` and `quarantine/` are gitignored: nothing captured at runtime
is committed.

## Directory map

```
.
├── AGENTS.md                     # project spec + grading rules
├── Makefile                      # up / down / test / demo / logs / ps / config / clean
├── docker-compose.yml            # local stack, bridge network, loopback ports
├── docker-compose.vps.yml        # macvlan + public ports override
├── examples/simulate_attack.py   # end-to-end demo (make demo)
├── layer1_perimeter/
│   ├── nginx/default.conf        # reverse proxy, header scrubbing, /_dionaea/ route
│   ├── noise_filter/             # Shodan/Censys CIDR classifier + CLI
│   └── iptables/egress_block.sh  # VPS egress allow-list
├── layer2_honeypots/
│   ├── cowrie/                   # cowrie.cfg, honeyfs, host-key entrypoint
│   ├── smarthome/home-assistant-mock/   # Flask Home Assistant mock
│   ├── smarthome/mqtt-mock/broker.py    # minimal MQTT 3.1.1 broker
│   ├── dionaea/                  # payload capture service assets
│   └── orchestrator/             # Honeypot_Config loader + reset loop
├── layer3_quarantine/quarantine_elf.py  # log watcher, fetcher, ELF parser
├── layer4_pipeline/
│   ├── logstash/pipeline/honeypot.conf  # inputs + German-field normalization
│   └── provisioning/             # index template, data view, installer script
├── tests/                        # pytest suite (make test)
└── docs/                         # architecture, tech choices, data model, VPS guide
```

## Documentation

* `docs/architecture.md` - file-by-file breakdown and layer isolation rules
* `docs/tech-choices.md` - why each technology and workaround was chosen
* `docs/data-model.md` - the five entities, their types, mappings and examples
* `docs/vps-deployment.md` - VPS deployment: macvlan, egress blocking, noexec

## Safety notes

* The honeypot fetches attacker-supplied URLs. The fetcher only talks to public
  HTTP(S)/TFTP endpoints, refuses redirects and credentials, caps payloads at
  10 MB, and never executes what it downloads.
* Quarantine samples are written mode 0600 and the volume is mounted read-only
  in Logstash. Docker currently ignores the volume's `noexec` bind option - mount
  the host directory (or its filesystem) with `noexec` on the VPS. Details in
  `docs/tech-choices.md`.
* The orchestrator reset loop is manual/opt-in; it is not started by
  `docker compose up`.
