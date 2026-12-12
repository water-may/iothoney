# Project: Smart-Home Hybrid IoT Honeypot (TU Berlin - JS6)

## Architecture (Strict 4-Layer Separation)
1. `layer1_perimeter/`: Reverse-Proxy + Noise-Filter (tag/drop Shodan & Censys IPs) + VPS `iptables` egress-blocking scripts. Exposed ports: TCP 22, 23, 80, 1883, 8123.
2. `layer2_honeypots/`:
   - `smarthome/`: Home Assistant (:8123) + MQTT (:1883) with realistic dummy devices and scrubbed headers.
   - `cowrie/`: SSH/Telnet with BusyBox verification (`echo`, `cat /bin/sh`), scrubbed banners, and fresh SSH host-keys on every container start.
   - `dionaea/`: HTTP/Payload capture with scrubbed banners.
   - `orchestrator/`: Config loader + periodic container reset script.
3. `layer3_quarantine/`: Decoupled watcher for `wget`/`curl`/`tftp` commands; downloads ELF binaries, computes SHA-256 + ELF architecture, logs JSON. Samples are written to the shared quarantine volume; mount that filesystem `noexec` on the host/VPS.
4. `layer4_pipeline/`: Logstash -> Elasticsearch + Kibana, plus raw PCAP capture. Raw PCAPs are captured to `./pcaps/` by a tcpdump sidecar (ring-buffered: 10 MB per file, 5 files) alongside the ELK pipeline; `pcaps/` stays gitignored.

## Data Model (Use Exact Field Names in Logs & Pipelines)
- `Attacker`: IP-Adresse, Zeitstempel_erster_Kontakt, Datum, bekannt
- `Session`: Session_ID, Startzeit, Endzeit, Protokoll, Port
- `Log_Entry`: Log_ID, Zeitstempel, Angriffskategorie, Payload
- `Honeypot_Config`: Anzahl_Container, Logginglevel, aktive_Dienste
- `simulierter_Dienst`: Service_ID, Kategorie, Exposed_Port, Docker_Container_ID, Status

## Hard Rules (Grading Requirements)
- Local Reproducibility: `docker-compose.yml` MUST run locally on a standard Docker bridge network (`make up`). Put VPS `macvlan` and `iptables` overrides in `docker-compose.vps.yml`.
- Raw Capture: PCAP capture runs by default (`make up`) and rotates files in `./pcaps/`; it must never be committed and must not replace the ELK pipeline.
- Testing: Every module must have unit tests in `tests/` runnable via `make test`.
- Demo: `examples/simulate_attack.py` (`make demo`) must trigger scanner, SSH/ELF, and Smart-Home probes and print correlated ELK results.
- Documentation: Add clear docstrings/comments to all key functions.


## Agent Execution & Anti-Loop Rules
- **Circuit Breaker:** If the same command, script, or URL fetch fails **2 times**, STOP immediately, explain the exact error, and ask me what to do. Never loop or guess GitHub URLs.
- **Python Environment:** Always run Python and `pytest` via `conda run -n iothoney python ...` (or `conda run -n iothoney pytest`). Do not install packages into `(base)`.
- **Self-Verification:** After finishing a phase, run `docker compose config -q`, `docker compose up -d --build`, `conda run -n iothoney pytest`, and the relevant `curl`/`ssh-keyscan` checks yourself. Report only verified results.