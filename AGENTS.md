# Project: Smart-Home Hybrid IoT Honeypot (TU Berlin - JS6)

## Architecture (Strict 4-Layer Separation)
1. `layer1_perimeter/`: Reverse-Proxy + Noise-Filter (tag/drop Shodan & Censys IPs) + VPS `iptables` egress-blocking scripts. Exposed ports: TCP 22, 23, 80, 1883, 8123.
2. `layer2_honeypots/`:
   - `smarthome/`: Home Assistant mock (:8123) with login UI, `/auth/login_flow` + `/auth/token` flow and decoy accounts, 7 stateful entities, `POST /api/services/...`, exploit-probe traps, and MQTT state mirroring; MQTT broker (:1883) with dummy devices; both scrub framework headers.
   - `cowrie/`: SSH/Telnet with BusyBox verification (`echo`, `cat /bin/sh`), scrubbed banners, and fresh SSH host-keys on every container start (tmpfs state). `cowrie.cfg`, `userdb.txt` and `honeyfs/` are mounted read-only (`:ro,z`); `logs/cowrie` is prepared by a one-shot `cowrie-log-init` for UID 999.
   - `dionaea/`: HTTP/Payload capture with scrubbed banners. The stack runs the upstream `dinotools/dionaea` image; the local `app.py` and `Dockerfile` are reference-only.
   - `orchestrator/`: Config loader + periodic container reset script (manual/opt-in). Logstash ingests both `config.jsonl` and `reset.jsonl`.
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
- Testing: Every module must have unit tests in `tests/` runnable via `make test` (currently 71 tests). Python dependencies for the `iothoney` Conda environment are listed in `requirements.txt`.
- Demo: `examples/simulate_attack.py` (`make demo`) must trigger scanner, SSH/ELF, and Smart-Home probes and print correlated ELK results.
- Documentation: Add clear docstrings/comments to all key functions.

## Agent Execution & Anti-Loop Rules
- **Hard Stop on System/Host Errors:** If you hit `Permission denied`, SELinux denials, `shell busy`, missing Conda/Docker access, or any host OS error, **STOP IMMEDIATELY on the first failure**. Do NOT retry, do NOT run extra diagnostic commands, and do NOT debate scope. Print the exact error in 3 lines and ask me to fix it.
- **Tool-Call Budget:** Never run more than **3 read/diagnostic commands** in a row without either editing a file or asking me a question.
- **Circuit Breaker:** If any test or build command fails **2 times**, stop immediately, report the exact error, and wait for instructions.
- **Python Environment:** Always run Python and `pytest` via `conda run -n iothoney ...`; install dependencies from `requirements.txt`.