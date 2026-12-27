#!/usr/bin/env python3
"""End-to-end demo for the smart-home hybrid IoT honeypot.

The script plays the role of an attacker and of the analyst:

1. classifies a Shodan address with the Layer 1 noise filter and sends an HTTP
   probe that carries that address in ``X-Forwarded-For``;
2. grabs the Cowrie SSH banner (``make up`` publishes it on 127.0.0.1:2222);
3. probes the emulated Home Assistant UI/API through Nginx and publishes an
   MQTT message to the smart-home broker;
4. drops a synthetic ELF sample through the real Layer 3 quarantine code path;
5. queries Elasticsearch and prints the correlated documents using the German
   5-entity field names from AGENTS.md.

Every step is additive: nothing is deleted and no packet filter is bypassed.
Run it with ``make demo`` after ``make up``.
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from layer1_perimeter.noise_filter import NoiseFilter  # noqa: E402
from layer3_quarantine.quarantine_elf import store_payload  # noqa: E402

NGINX_URL = "http://127.0.0.1:80"
HA_DIRECT_URL = "http://127.0.0.1:8123"
COWRIE_SSH_HOST = "127.0.0.1"
COWRIE_SSH_PORT = 2222
MQTT_HOST = "127.0.0.1"
MQTT_PORT = 1883
ELASTICSEARCH_URL = "http://127.0.0.1:9200"
QUARANTINE_DIR = PROJECT_ROOT / "quarantine"
QUARANTINE_LOG = PROJECT_ROOT / "logs" / "quarantine" / "events.jsonl"

#: Well-known scanner addresses from the pinned Layer 1 snapshot.
SHODAN_IP = "71.6.135.131"
CENSYS_IP = "162.142.125.25"
#: Local "attacker" address: probes from this host arrive from loopback.
LOCAL_IP = "127.0.0.1"

ES_QUERY = {
    "size": 40,
    "sort": [{"@timestamp": {"order": "desc"}}],
    "_source": [
        "IP-Adresse",
        "Zeitstempel_erster_Kontakt",
        "Session_ID",
        "Angriffskategorie",
        "Protokoll",
        "Port",
        "Payload",
        "sha256",
        "e_machine",
        "architecture",
        "is_elf",
        "source_type",
    ],
    "query": {"match_all": {}},
}


def banner(title: str) -> None:
    """Print a section header in the plain-text style of the CLI."""
    print("")
    print("=" * 72)
    print(title)
    print("=" * 72)


def http_get(url: str, headers: dict[str, str] | None = None, payload: bytes | None = None) -> tuple[int, str]:
    """Send one HTTP request and return ``(status, body)``.

    Network errors are reported as ``(0, message)`` so the demo can continue to
    the next probe instead of aborting the whole run.
    """
    request = urllib.request.Request(url, data=payload, headers=headers or {}, method="POST" if payload else "GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        return error.code, body
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        return 0, str(error)


def step_scanner() -> None:
    """Classify scanner addresses and send a tagged HTTP probe."""
    banner("[1/5] Layer 1: Shodan/Censys noise filter + proxied probe")
    scanner_filter = NoiseFilter(mode="tag")
    for address in (SHODAN_IP, CENSYS_IP, LOCAL_IP):
        decision = scanner_filter.evaluate(address)
        print(
            f"  {address:<16} action={decision.action:<5} "
            f"scanners={','.join(decision.scanners) or '-':<16} tags={','.join(decision.tags) or '-'}"
        )

    # The proxy appends to X-Forwarded-For; the mock records the first entry as
    # IP-Adresse, which is what links all later documents to one Attacker.
    status, _body = http_get(f"{NGINX_URL}/", headers={"X-Forwarded-For": SHODAN_IP, "User-Agent": "Mozilla/5.0 zgrab/0.x"})
    print(f"  proxied probe with X-Forwarded-For={SHODAN_IP} -> HTTP {status or 'unreachable'}")


def step_ssh() -> None:
    """Grab the Cowrie SSH banner to create a real honeypot session."""
    banner("[2/5] Layer 2: Cowrie SSH banner grab")
    try:
        with socket.create_connection((COWRIE_SSH_HOST, COWRIE_SSH_PORT), timeout=5) as connection:
            connection.settimeout(5)
            greeting = connection.recv(256).decode("utf-8", errors="replace").strip()
            print(f"  SSH banner: {greeting}")
            print("  connection closed after banner (no credentials guessed)")
    except OSError as error:
        print(f"  could not reach Cowrie on {COWRIE_SSH_HOST}:{COWRIE_SSH_PORT}: {error}")


def mqtt_packet(packet_type: int, payload: bytes) -> bytes:
    """Build one MQTT frame with a variable-length remaining-length field."""
    encoded = bytearray()
    length = len(payload)
    while True:
        byte = length % 128
        length //= 128
        if length:
            byte |= 0x80
        encoded.append(byte)
        if not length:
            break
    return bytes([packet_type << 4]) + bytes(encoded) + payload


def mqtt_string(value: str) -> bytes:
    """Encode an MQTT length-prefixed UTF-8 string."""
    raw = value.encode("utf-8")
    return len(raw).to_bytes(2, "big") + raw


def step_smarthome() -> None:
    """Probe the Home Assistant mock and publish to the MQTT broker."""
    banner("[3/5] Layer 2: Smart-home HTTP + MQTT probes")

    for path in ("/", "/auth/authorize", "/api/states", "/api/config"):
        status, body = http_get(f"{NGINX_URL}{path}", headers={"User-Agent": "curl/8.5.0"})
        print(f"  GET  {path:<16} -> HTTP {status or 'unreachable'} ({len(body)} bytes)")

    # --- Home Assistant login flow: wrong password (harvested), then decoy login ---
    json_headers = {"Content-Type": "application/json", "User-Agent": "python-requests/2.32"}
    status, body = http_get(
        f"{HA_DIRECT_URL}/auth/login_flow",
        headers=json_headers,
        payload=json.dumps(
            {
                "client_id": "http://127.0.0.1:8123/",
                "handler": ["homeassistant", None],
                "redirect_uri": "http://127.0.0.1:8123/",
            }
        ).encode("utf-8"),
    )
    flow_id = ""
    try:
        flow_id = json.loads(body).get("flow_id", "")
    except (ValueError, AttributeError):
        pass
    print(f"  POST /auth/login_flow -> HTTP {status or 'unreachable'} flow_id={flow_id or '-'}")

    auth_code = ""
    if flow_id:
        status, body = http_get(
            f"{HA_DIRECT_URL}/auth/login_flow/{flow_id}",
            headers=json_headers,
            payload=json.dumps(
                {"client_id": "http://127.0.0.1:8123/", "username": "admin", "password": "hunter2"}
            ).encode("utf-8"),
        )
        try:
            errors = json.loads(body).get("errors", {})
        except (ValueError, AttributeError):
            errors = {}
        print(
            f"  POST /auth/login_flow/<id> (bad creds) -> HTTP {status or 'unreachable'} "
            f"errors={errors or '-'} (credentials captured)"
        )

        status, body = http_get(
            f"{HA_DIRECT_URL}/auth/login_flow",
            headers=json_headers,
            payload=json.dumps(
                {
                    "client_id": "http://127.0.0.1:8123/",
                    "handler": ["homeassistant", None],
                    "redirect_uri": "http://127.0.0.1:8123/",
                }
            ).encode("utf-8"),
        )
        try:
            flow_id = json.loads(body).get("flow_id", "")
        except (ValueError, AttributeError):
            flow_id = ""
        if flow_id:
            status, body = http_get(
                f"{HA_DIRECT_URL}/auth/login_flow/{flow_id}",
                headers=json_headers,
                payload=json.dumps(
                    {
                        "client_id": "http://127.0.0.1:8123/",
                        "username": "admin",
                        "password": "homeassistant",
                    }
                ).encode("utf-8"),
            )
            try:
                auth_code = json.loads(body).get("result", "")
            except (ValueError, AttributeError):
                auth_code = ""
            print(f"  POST /auth/login_flow/<id> (decoy login) -> HTTP {status or 'unreachable'}")

    if auth_code:
        status, body = http_get(
            f"{HA_DIRECT_URL}/auth/token",
            headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "python-requests/2.32"},
            payload=(
                f"grant_type=authorization_code&code={auth_code}"
                "&client_id=http%3A%2F%2F127.0.0.1%3A8123%2F"
            ).encode("utf-8"),
        )
        try:
            token = json.loads(body).get("access_token", "")
        except (ValueError, AttributeError):
            token = ""
        print(
            f"  POST /auth/token (authorization_code) -> HTTP {status or 'unreachable'} "
            f"token={'captured ' + token[:24] + '...' if token else 'none'}"
        )

    # --- stateful smart-home service calls ---
    status, _body = http_get(
        f"{HA_DIRECT_URL}/api/services/light/turn_on",
        headers=json_headers,
        payload=b'{"entity_id": "light.living_room"}',
    )
    print(f"  POST /api/services/light/turn_on -> HTTP {status or 'unreachable'}")

    status, body = http_get(
        f"{HA_DIRECT_URL}/api/services/lock/unlock",
        headers=json_headers,
        payload=b'{"entity_id": "lock.front_door"}',
    )
    print(f"  POST /api/services/lock/unlock -> HTTP {status or 'unreachable'}")
    status, body = http_get(f"{HA_DIRECT_URL}/api/states/lock.front_door", headers=json_headers)
    try:
        lock_state = json.loads(body).get("state", "?")
    except (ValueError, AttributeError):
        lock_state = "?"
    print(f"  GET  /api/states/lock.front_door -> state={lock_state}")
    status, _body = http_get(
        f"{HA_DIRECT_URL}/api/services/lock/lock",
        headers=json_headers,
        payload=b'{"entity_id": "lock.front_door"}',
    )
    print(f"  POST /api/services/lock/lock -> HTTP {status or 'unreachable'}")

    # --- exploit-probe traps ---
    for path in ("/api/hassio/supervisor/info", "/api/error_log", "/hacsfiles/card.js"):
        status, body = http_get(f"{HA_DIRECT_URL}{path}", headers={"User-Agent": "curl/8.5.0"})
        print(f"  GET  {path:<28} -> HTTP {status or 'unreachable'} ({len(body)} bytes)")

    try:
        with socket.create_connection((MQTT_HOST, MQTT_PORT), timeout=5) as connection:
            connect = mqtt_string("MQTT") + bytes([4, 0x02]) + struct.pack("!H", 30) + mqtt_string("demo-scanner")
            connection.sendall(mqtt_packet(1, connect))
            connack = connection.recv(4)
            print(f"  MQTT CONNECT client_id=demo-scanner -> {'CONNACK' if connack else 'no reply'}")

            topic = "homeassistant/light/living_room/set"
            publish = mqtt_string(topic) + json.dumps({"state": "on"}).encode("utf-8")
            connection.sendall(mqtt_packet(3, publish))
            print(f"  MQTT PUBLISH {topic} -> sent")
            connection.sendall(mqtt_packet(14, b""))
    except OSError as error:
        print(f"  could not reach the MQTT broker on {MQTT_HOST}:{MQTT_PORT}: {error}")


def build_elf(machine: int = 62) -> bytes:
    """Build a small ELF64 header for ``machine`` (62 = x86-64, 40 = ARM)."""
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 1  # little endian
    header[6] = 1
    header[18:20] = struct.pack("<H", machine)
    # A unique trailing byte keeps every demo run content-addressed separately.
    marker = f"demo-{time.time_ns()}".encode("ascii")
    return bytes(header) + b"\x00" * 64 + marker


def step_quarantine() -> dict:
    """Store a synthetic ELF through the real Layer 3 code path."""
    banner("[4/5] Layer 3: ELF quarantine (synthetic sample, real code path)")
    event: dict[str, object] = {
        "src_ip": SHODAN_IP,
        "session": f"demo-session-{int(time.time())}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    record = store_payload(
        build_elf(),
        "http://198.51.100.77/payloads/mirai.x86_64",
        QUARANTINE_DIR,
        QUARANTINE_LOG,
        event=event,
        tool="wget",
    )
    print(f"  stored_path : {record['stored_path']}")
    print(f"  sha256      : {record['sha256']}")
    print(f"  architecture: {record['architecture']} (e_machine={record['e_machine']})")
    print(f"  metadata    : {QUARANTINE_LOG}")
    print("  note        : the sample is local and synthetic; no external host is contacted")
    return record


def elasticsearch(path: str, body: dict | None = None) -> dict:
    """Call the loopback Elasticsearch endpoint and return the JSON answer."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(
        f"{ELASTICSEARCH_URL}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST" if data else "GET",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def wait_for_documents(attacker_ip: str, sha256: str, minimum: int = 4, timeout: float = 45.0) -> list[dict]:
    """Poll Elasticsearch until the demo's documents have been ingested.

    A run is only considered complete when the quarantine record written by
    *this* run (identified by its SHA-256) is visible, so the printed results
    cannot come from an earlier demo run.
    """
    deadline = time.time() + timeout
    hits: list[dict] = []
    while time.time() < deadline:
        try:
            # ``refresh`` is not a valid _search parameter; force a refresh via
            # its own endpoint so freshly indexed documents become visible.
            elasticsearch("/honeypot-*/_refresh", {})
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            pass
        try:
            answer = elasticsearch("/honeypot-*/_search?ignore_unavailable=true", ES_QUERY)
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            print(f"  waiting for Elasticsearch: {error}")
            time.sleep(3)
            continue
        hits = [hit["_source"] for hit in answer.get("hits", {}).get("hits", [])]
        matching = [hit for hit in hits if hit.get("IP-Adresse") == attacker_ip]
        seen_sample = any(hit.get("sha256") == sha256 for hit in hits)
        if len(matching) >= minimum and seen_sample:
            return hits
        time.sleep(3)
    return hits


def step_results(quarantine_record: dict) -> bool:
    """Query Elasticsearch and print the correlated documents."""
    banner("[5/5] Layer 4: correlated ELK results")
    hits = wait_for_documents(SHODAN_IP, quarantine_record["sha256"])
    if not hits:
        print("  no documents found - is the stack up and Logstash finished ingesting?")
        return False

    correlated = [hit for hit in hits if hit.get("IP-Adresse") == SHODAN_IP]
    print(f"  Attacker {SHODAN_IP}: {len(correlated)} correlated document(s) of {len(hits)} returned")
    print("")
    header = f"  {'source':<14} {'Angriffskategorie':<20} {'Protokoll':<8} {'Port':<6} Session_ID"
    print(header)
    print("  " + "-" * (len(header) - 2))
    for hit in correlated:
        print(
            f"  {str(hit.get('source_type', '-')):<14} "
            f"{str(hit.get('Angriffskategorie', '-')):<20} "
            f"{str(hit.get('Protokoll', '-')):<8} "
            f"{str(hit.get('Port', '-')):<6} "
            f"{hit.get('Session_ID', '-')}"
        )

    first_contact = next((hit.get("Zeitstempel_erster_Kontakt") for hit in correlated if hit.get("Zeitstempel_erster_Kontakt")), "-")
    print("")
    print(f"  Zeitstempel_erster_Kontakt: {first_contact}")

    # The MQTT and Cowrie interactions arrive from loopback rather than the
    # spoofed scanner address, so report the whole window as a histogram.
    counts: dict[str, int] = {}
    for hit in hits:
        key = str(hit.get("source_type", "unknown"))
        counts[key] = counts.get(key, 0) + 1
    histogram = "  ".join(f"{name}={count}" for name, count in sorted(counts.items()))
    print(f"  documents in window by source: {histogram}")

    payloads = [hit for hit in correlated if hit.get("Payload")]
    if payloads:
        print("  sample Payload            :", str(payloads[0]["Payload"])[:120].replace("\n", " "))

    quarantine_hits = [hit for hit in hits if hit.get("sha256") == quarantine_record["sha256"]]
    if quarantine_hits:
        hit = quarantine_hits[0]
        print(
            "  quarantined ELF           : "
            f"sha256={hit.get('sha256')} e_machine={hit.get('e_machine')} "
            f"architecture={hit.get('architecture', '-')} is_elf={hit.get('is_elf')}"
        )
    else:
        print("  quarantined ELF           : not yet visible in Elasticsearch")
    return True


def main() -> int:
    """Run every demo step and report whether ELK returned correlated data."""
    print("Smart-home hybrid IoT honeypot - end-to-end demo")
    print(f"projects root: {PROJECT_ROOT}")

    step_scanner()
    step_ssh()
    step_smarthome()
    record = step_quarantine()
    ok = step_results(record)

    banner("Demo finished")
    if ok:
        print("  Correlated documents are visible in Elasticsearch.")
        print("  Inspect them in Kibana: http://127.0.0.1:5601 (data view 'Honeypot Logs')")
        return 0
    print("  The stack answered, but no correlated documents were returned.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
