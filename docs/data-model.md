# Data model

Five entities are used verbatim across logs, Logstash and the Elasticsearch
index template. Field names are English `snake_case` and must not be renamed;
producer-specific source keys (for example `src_ip`, `session`, `eventid`) are
normalized by Logstash into the canonical fields below.

Index naming: `honeypot-<source_type>-YYYY.MM.dd`, where `source_type` is one of
`cowrie`, `mock-ha`, `mqtt`, `dionaea`, `quarantine`, `orchestrator`.

## Elasticsearch mappings

The index template (`layer4_pipeline/provisioning/honeypot-index-template.json`,
installed by `elk-provisioner`) explicitly maps every canonical field and the
known quarantine/dionaea extras. Logstash uses `manage_template => false`.

The template sets `"dynamic": true` and does **not** define dynamic templates,
so any unmapped string field (for example `architecture`, `source_url`,
`stored_path`, `tool`, `endianness`, `route`, `method`, `Topic`, `Client-ID`,
`credentials.username`, `dionaea_module` or `dionaea_message`) receives
Elasticsearch's default dynamic mapping: a `text` field with a `.keyword`
multifield (`ignore_above: 256`). Use the `.keyword` subfield for exact
filters, aggregations and Kibana visualizations; `payload` is the one explicit
`text` + `payload.raw` (`keyword`, `ignore_above: 2048`) pair.

`simulated_service` is nested in the template, so an orchestrator document can
carry several services and still be queried per service.

## 1. Attacker

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `source_ip` | source address of the attacker | string | `ip` |
| `first_contact_timestamp` | first time this address was seen | ISO-8601 string | `date` |
| `date` | date of the record | ISO-8601 string | `date` |
| `known` | whether the address is already known | boolean | `boolean` |

## 2. Session

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `session_id` | protocol-level session / connection id | string | `keyword` |
| `start_time` | session start | ISO-8601 string | `date` |
| `end_time` | session end (null/absent while open) | ISO-8601 string | `date` |
| `protocol` | `ssh`, `telnet`, `http`, `https`, `mqtt`, `tftp`, `unknown` | string | `keyword` |
| `port` | destination/service port (e.g. 8123 for the HA backend, 80 for the proxy) | integer | `integer` |

## 3. Log_Entry

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `log_id` | unique id of this log record | UUID string | `keyword` |
| `timestamp` | event time | ISO-8601 string | `date` |
| `attack_category` | coarse attack category (see catalog below) | string | `keyword` |
| `payload` | request body, command, or message text; structured JSON values are serialized to text by Logstash | string | `text` + `payload.raw` keyword |

## 4. Honeypot_Config

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `container_count` | number of honeypot containers | integer | `integer` |
| `logging_level` | `DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL` | string | `keyword` |
| `active_services` | names of the active honeypot services | list of strings | `keyword` |

## 5. simulated_service

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `service_id` | stable service identifier | string | `keyword` |
| `category` | service category (`smart_home`, `shell_honeypot`, ...) | string | `keyword` |
| `exposed_port` | port the service emulates | integer | `integer` |
| `docker_container_id` | container id or name (empty string in the shipped `config.yaml`) | string | `keyword` |
| `status` | `active` / `inactive` | string | `keyword` |

`config.yaml` stores the list under `simulated_services`; Logstash renames the
field to the nested `simulated_service` on ingest.

## Source-specific extras

These fields are additional to the five entities. Explicitly mapped fields use
the types in the template; everything else strings into dynamic `text` +
`.keyword`.

| Field | Produced by | ES mapping |
|-------|-------------|------------|
| `sha256` | quarantine | `keyword` |
| `e_machine` | quarantine | `integer` |
| `elf_class` | quarantine | `integer` |
| `is_elf` | quarantine | `boolean` |
| `size_bytes` | quarantine | `long` |
| `architecture`, `source_url`, `stored_path`, `tool`, `endianness` | quarantine | dynamic `text` + `.keyword` |
| `source_type` | Logstash | `keyword` |
| `tags` | Logstash | `keyword` |
| `logging_level` | dionaea / orchestrator | `keyword` |
| `Topic`, `Client-ID` | MQTT | dynamic `text` + `.keyword` |
| `route`, `method`, `headers.*`, `credentials.*` | Home Assistant mock | dynamic `text` + `.keyword` |
| `dionaea_module`, `dionaea_source`, `dionaea_line`, `dionaea_level`, `dionaea_message` | Logstash (dionaea parse) | dynamic `text` + `.keyword` |

## Log files

| Producer | File(s) | Producer `source_type` |
|----------|---------|------------------------|
| Cowrie | `logs/cowrie/cowrie.json*` (JSON events) and `logs/cowrie/audit.log` (text) | `cowrie` |
| Home Assistant mock | `logs/mock-ha/requests.jsonl` | `mock-ha` |
| MQTT broker | `logs/mqtt/mqtt.jsonl` | `mqtt` |
| Dionaea | `logs/dionaea/dionaea.log`, `logs/dionaea/dionaea-errors.log` | `dionaea` |
| Quarantine watcher | `logs/quarantine/events.jsonl`; offset state `logs/quarantine/cowrie.offset.json` | `quarantine` |
| Orchestrator | `logs/orchestrator/config.jsonl`, `logs/orchestrator/reset.jsonl` | `orchestrator` |

Logstash tails `/logs/orchestrator/*.jsonl`, so both orchestrator files are
ingested.

## `attack_category` catalog

Every document carries `attack_category`. When a producer does not set it (for
example `config.jsonl`), Logstash falls back to `<source_type>_event` (for
example `orchestrator_event`).

### Home Assistant mock (`source_type = mock-ha`)

Classification order matters: traversal and exploit probes are checked before
the generic API/UI buckets.

| `attack_category` | Trigger |
|---------------------|---------|
| `path_traversal` | raw or URL-decoded `..` (also `%2e%2e`, `%252e%252e`, backslash variants) in path or query |
| `hassio_ingress_probe` | `/api/hassio_ingress*` |
| `hassio_probe` | `/api/hassio*` (excluding ingress) |
| `error_log_probe` | `/api/error_log` or `/api/error_log/*` |
| `local_file_probe` | `/local` or `/local/*` |
| `hacs_probe` | `/hacsfiles` or `/hacsfiles/*` |
| `web_ui` | `/`, `/lovelace`, `/dashboard` |
| `api_states` | `/api/states*` |
| `api_config` | `/api/config*` |
| `api_probe` | `/api/*` including `/api/services*` and unknown API paths |
| `auth_probe` | any path containing `auth` or `login` (`/auth/login_flow`, `/auth/login_flow/<id>`, `/auth/token`, `/auth/authorize`, `/auth/providers`) |
| `catch_all` | any other path (returns the login page) |

### MQTT broker (`source_type = mqtt`)

| `attack_category` | Trigger |
|---------------------|---------|
| `mqtt_connect` | CONNECT packet |
| `mqtt_publish` | client PUBLISH (any QoS) |
| `mqtt_subscribe` | SUBSCRIBE packet (one record per filter) |
| `mqtt_unsubscribe` | UNSUBSCRIBE packet |
| `mqtt_disconnect` | connection end |
| `mqtt_device_publish` | timer-driven dummy device state |
| `mqtt_broker_start` | broker startup |

### Quarantine watcher (`source_type = quarantine`)

| `attack_category` | Trigger |
|---------------------|---------|
| `download_capture` | payload successfully fetched/stored (ELF metadata attached) |
| `download_capture_failed` | recognized download command failed to fetch/store |

### Orchestrator (`source_type = orchestrator`)

| `attack_category` | Trigger |
|---------------------|---------|
| `orchestrator_reset` | one `docker restart` attempt from `reset_loop.py` |
| `orchestrator_event` | config record without a category (Logstash fallback) |

### Cowrie (`source_type = cowrie`)

`cowrie.command.input` is normalized to `shell_command`; every other Cowrie
`eventid` is copied unchanged, for example `cowrie.session.connect`,
`cowrie.client.version`, `cowrie.client.fingerprint`, `cowrie.login.success`,
`cowrie.login.failed`, `cowrie.command.failed`,
`cowrie.session.file_download`, `cowrie.session.file_upload`,
`cowrie.direct-tcpip.request` and `cowrie.session.closed`.

### Dionaea (`source_type = dionaea`)

Logstash parses the upstream text log line and sets
`attack_category = dionaea_<module>` when the module token is present (for
example `dionaea_http`); otherwise the fallback is `dionaea_event`. The
reference-only local mock (`layer2_honeypots/dionaea/app.py`, not deployed)
uses the finer categories `rce_attempt`, `cgi_probe`, `upnp_probe`,
`php_exploit`, `payload_upload` and `http_probe`.

## Example documents

Quarantine record (as written to `logs/quarantine/events.jsonl` and indexed):

```json
{
  "log_id": "3f6b0f0e-2a1f-4a4f-9a4a-1f0f3f5f9a10",
  "timestamp": "2026-12-12T22:58:57.673469+00:00",
  "attack_category": "download_capture",
  "payload": "{\"url\": \"http://198.51.100.77/payloads/mirai.x86_64\", \"sha256\": \"cf460bf1...\", \"size_bytes\": 128}",
  "protocol": "http",
  "port": 80,
  "sha256": "cf460bf1a2a5bdf6c172b919f946b40c9e41edc91c66a558827e14c505416024",
  "size_bytes": 128,
  "source_url": "http://198.51.100.77/payloads/mirai.x86_64",
  "stored_path": "/quarantine/cf460bf1a2a5bdf6c172b919f946b40c9e41edc91c66a558827e14c505416024.elf",
  "tool": "wget",
  "is_elf": true,
  "elf_class": 64,
  "endianness": "little",
  "e_machine": 62,
  "architecture": "x86_64",
  "source_ip": "71.6.135.131",
  "first_contact_timestamp": "2026-12-12T22:58:57Z",
  "date": "2026-12-12T22:58:57Z",
  "start_time": "2026-12-12T22:58:57Z",
  "session_id": "demo-session-1797116337",
  "known": false
}
```

Web record (Home Assistant mock, `logs/mock-ha/requests.jsonl`):

```json
{
  "log_id": "ffcfcd27-23ec-43d8-9cdf-300ed4693891",
  "timestamp": "2026-12-12T21:51:55.699075+00:00",
  "attack_category": "api_states",
  "payload": "",
  "session_id": "a5b7d912-4b18-4841-9782-759107ffa615",
  "start_time": "2026-12-12T21:51:55.699075+00:00",
  "end_time": "2026-12-12T21:51:55.699075+00:00",
  "protocol": "http",
  "port": 8123,
  "source_ip": "71.6.135.131",
  "first_contact_timestamp": "2026-12-12T21:51:55.699075+00:00",
  "date": "2026-12-12T21:51:55.699075+00:00",
  "known": false,
  "route": "api/states",
  "method": "GET",
  "headers": {"Host": "127.0.0.1", "X-Forwarded-For": "71.6.135.131"}
}
```

Auth record (login flow / token exchange; both `credentials` and
`captured_credentials` carry the same object):

```json
{
  "attack_category": "auth_probe",
  "route": "auth/login_flow/8f0c...",
  "method": "POST",
  "payload": "{\"client_id\": \"http://127.0.0.1:8123/\", \"username\": \"admin\", \"password\": \"homeassistant\"}",
  "credentials": {"username": "admin", "password": "homeassistant", "client_id": "http://127.0.0.1:8123/"},
  "captured_credentials": {"username": "admin", "password": "homeassistant", "client_id": "http://127.0.0.1:8123/"},
  "source_ip": "71.6.135.131",
  "protocol": "http",
  "port": 8123
}
```

MQTT record (`logs/mqtt/mqtt.jsonl`):

```json
{
  "log_id": "0d2f5f67-93ff-4d1f-b0e3-c4d1a1b2e3f4",
  "timestamp": "2026-12-12T22:10:00.000000+00:00",
  "attack_category": "mqtt_publish",
  "payload": {"topic": "homeassistant/light/living_room/set", "payload": "{\"state\": \"on\"}", "qos": 0},
  "session_id": "b6a6c6f0-3b1d-4e9a-9d3b-5e9c8f0a1b2c",
  "start_time": "2026-12-12T22:09:58.000000+00:00",
  "protocol": "mqtt",
  "port": 1883,
  "source_ip": "127.0.0.1",
  "first_contact_timestamp": "2026-12-12T22:09:58.000000+00:00",
  "date": "2026-12-12T22:09:58.000000+00:00",
  "known": false,
  "Client-ID": "demo-scanner",
  "Topic": "homeassistant/light/living_room/set"
}
```

Honeypot_Config record (`logs/orchestrator/config.jsonl`, matching the shipped
`layer2_honeypots/orchestrator/config.yaml`; Logstash renames
`simulated_services` to `simulated_service`):

```json
{
  "container_count": 4,
  "logging_level": "INFO",
  "active_services": ["honeypot-cowrie", "honeypot-mock-ha", "honeypot-mqtt", "honeypot-dionaea"],
  "reset_services": ["honeypot-cowrie", "honeypot-mock-ha", "honeypot-mqtt", "honeypot-dionaea"],
  "reset_interval": 900,
  "exposed_ports": [22, 23, 80, 1883, 8123],
  "simulated_services": [
    {
      "service_id": "smarthome-home-assistant",
      "category": "smart_home",
      "exposed_port": 8123,
      "docker_container_id": "",
      "status": "active"
    },
    {
      "service_id": "smarthome-mqtt",
      "category": "smart_home",
      "exposed_port": 1883,
      "docker_container_id": "",
      "status": "active"
    },
    {
      "service_id": "ssh-telnet",
      "category": "shell_honeypot",
      "exposed_port": 22,
      "docker_container_id": "",
      "status": "active"
    },
    {
      "service_id": "http-payload-capture",
      "category": "payload_capture",
      "exposed_port": 80,
      "docker_container_id": "",
      "status": "active"
    }
  ],
  "timestamp": "2026-12-12T22:33:00+00:00"
}
```

## Correlation

`source_ip` is the join key across sources. The demo sends the scanner address
in `X-Forwarded-For`, so the resulting web documents and the quarantine record
share one `source_ip` and can be pivoted in Kibana:

* Attack timeline: `source_ip: "71.6.135.131"`, sorted by `@timestamp`.
* Captured binaries: `attack_category: "download_capture"`, then group by
  `sha256` / `e_machine`.
* Credential stuffing: `attack_category: "auth_probe"` with
  `credentials.username` / `credentials.password` (use the `.keyword`
  subfields for exact filters).
* Smart-home actions: `attack_category: "api_probe"` and `route` starting
  with `api/services/`.
* Live service inventory: `container_count` documents over time, or the nested
  `simulated_service.status`.
* Scanner noise share: `tags: "scanner_noise"` versus all documents.

The index template (`layer4_pipeline/provisioning/honeypot-index-template.json`)
is the single place where canonical and known source-specific types are
declared; Logstash has `manage_template => false` and the one-shot
`elk-provisioner` installs it.
