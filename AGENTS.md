# Project: Smart-Home Hybrid IoT Honeypot (TU Berlin - JS6)

## Architecture (Strict 4-Layer Separation)
1. `layer1_perimeter/`: Reverse-Proxy + Noise-Filter (tag/drop Shodan & Censys IPs) + VPS `iptables` egress-blocking scripts. Exposed ports: TCP 22, 23, 80, 1883, 8123.
2. `layer2_honeypots/`:
   - `smarthome/`: Home Assistant (:8123) + MQTT (:1883) with realistic dummy devices and scrubbed headers.
   - `cowrie/`: SSH/Telnet with BusyBox verification (`echo`, `cat /bin/sh`), scrubbed banners, and fresh SSH host-keys on every container start.
   - `dionaea/`: HTTP/Payload capture with scrubbed banners.
   - `orchestrator/`: Config loader + periodic container reset script.
3. `layer3_quarantine/`: Decoupled watcher for `wget`/`curl`/`tftp` commands; downloads ELF binaries into a `noexec` volume, computes SHA-256 + ELF architecture, logs JSON.
4. `layer4_pipeline/`: Filebeat/Logstash -> Elasticsearch + Kibana. No raw PCAP storage.

## Data Model (Use Exact Field Names in Logs & Pipelines)
- `Attacker`: IP-Adresse, Zeitstempel_erster_Kontakt, Datum, bekannt
- `Session`: Session_ID, Startzeit, Endzeit, Protokoll, Port
- `Log_Entry`: Log_ID, Zeitstempel, Angriffskategorie, Payload
- `Honeypot_Config`: Anzahl_Container, Logginglevel, aktive_Dienste
- `simulierter_Dienst`: Service_ID, Kategorie, Exposed_Port, Docker_Container_ID, Status

## Hard Rules (Grading Requirements)
- Local Reproducibility: `docker-compose.yml` MUST run locally on a standard Docker bridge network (`make up`). Put VPS `macvlan` and `iptables` overrides in `docker-compose.vps.yml`.
- Testing: Every module must have unit tests in `tests/` runnable via `make test`.
- Demo: `examples/simulate_attack.py` (`make demo`) must trigger scanner, SSH/ELF, and Smart-Home probes and print correlated ELK results.
- Documentation: Add clear docstrings/comments to all key functions.
```[cite: 4, 5, 6, 7, 13, 14]

---

### 3. Your First Prompt to Hermes
`cd` into your repo folder, run `hermes`, and paste this exact prompt to scaffold the project:

> Read `AGENTS.md`. Create the directory structure (`layer1_perimeter`, `layer2_honeypots`, `layer3_quarantine`, `layer4_pipeline`, `examples`, `tests`, `docs`), a starter `Makefile` (`up`, `down`, `test`, `demo`), and a minimal `docker-compose.yml` skeleton for local bridge mode. Do not write the full service implementations yet—just the clean skeleton and README outline.

Once Hermes generates that skeleton, tell me which layer you want to build first (Layer 1 Noise-Filter, Layer 2 Smart-Home/Cowrie, Layer 3 ELF Quarantine, or Layer 4 ELK) and I'll give you the exact prompt for it.