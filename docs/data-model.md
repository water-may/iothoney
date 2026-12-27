# Data model

Five entities are used verbatim across logs, Logstash and the Elasticsearch
index template. Field names are German and must not be renamed; the English
source keys (`src_ip`, `session`, `timestamp`, ...) exist only inside individual
producers and are normalized by Logstash.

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
filters, aggregations and Kibana visualizations; `Payload` is the one explicit
`text` + `Payload.raw` (`keyword`, `ignore_above: 2048`) pair.

`simulierter_Dienst` is nested in the template, so an orchestrator document can
carry several services and still be queried per service.

## 1. Attacker

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `IP-Adresse` | source address of the attacker | string | `ip` |
| `Zeitstempel_erster_Kontakt` | first time this address was seen | ISO-8601 string | `date` |
| `Datum` | date of the record | ISO-8601 string | `date` |
| `bekannt` | whether the address is already known | boolean | `boolean` |

## 2. Session

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `Session_ID` | protocol-level session / connection id | string | `keyword` |
| `Startzeit` | session start | ISO-8601 string | `date` |
| `Endzeit` | session end (null/absent while open) | ISO-8601 string | `date` |
| `Protokoll` | `ssh`, `telnet`, `http`, `https`, `mqtt`, `tftp`, `unknown` | string | `keyword` |
| `Port` | destination/service port (e.g. 8123 for the HA backend, 80 for the proxy) | integer | `integer` |

## 3. Log_Entry

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `Log_ID` | unique id of this log record | UUID string | `keyword` |
| `Zeitstempel` | event time | ISO-8601 string | `date` |
| `Angriffskategorie` | coarse attack category (see catalog below) | string | `keyword` |
| `Payload` | request body, command, or message text; structured JSON values are serialized to text by Logstash | string | `text` + `Payload.raw` keyword |

## 4. Honeypot_Config

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `Anzahl_Container` | number of honeypot containers | integer | `integer` |
| `Logginglevel` | `DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL` | string | `keyword` |
| `aktive_Dienste` | names of the active honeypot services | list of strings | `keyword` |

## 5. simulierter_Dienst

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `Service_ID` | stable service identifier | string | `keyword` |
| `Kategorie` | service category (`smart_home`, `shell_honeypot`, ...) | string | `keyword` |
| `Exposed_Port` | port the service emulates | integer | `integer` |
| `Docker_Container_ID` | container id or name (empty string in the shipped `config.yaml`) | string | `keyword` |
| `Status` | `aktiv` / `inaktiv` | string | `keyword` |

`config.yaml` stores the list under `simulierte_dienste`; Logstash renames the
field to the nested `simulierter_Dienst` on ingest.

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
| `Logginglevel` | dionaea / orchestrator | `keyword` |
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

## `Angriffskategorie` catalog

Every document carries `Angriffskategorie`. When a producer does not set it (for
example `config.jsonl`), Logstash falls back to `<source_type>_event` (for
example `orchestrator_event`).

### Home Assistant mock (`source_type = mock-ha`)

Classification order matters: traversal and exploit probes are checked before
the generic API/UI buckets.

| `Angriffskategorie` | Trigger |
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

| `Angriffskategorie` | Trigger |
|---------------------|---------|
| `mqtt_connect` | CONNECT packet |
| `mqtt_publish` | client PUBLISH (any QoS) |
| `mqtt_subscribe` | SUBSCRIBE packet (one record per filter) |
| `mqtt_unsubscribe` | UNSUBSCRIBE packet |
| `mqtt_disconnect` | connection end |
| `mqtt_device_publish` | timer-driven dummy device state |
| `mqtt_broker_start` | broker startup |

### Quarantine watcher (`source_type = quarantine`)

| `Angriffskategorie` | Trigger |
|---------------------|---------|
| `download_capture` | payload successfully fetched/stored (ELF metadata attached) |
| `download_capture_failed` | recognized download command failed to fetch/store |

### Orchestrator (`source_type = orchestrator`)

| `Angriffskategorie` | Trigger |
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
`Angriffskategorie = dionaea_<module>` when the module token is present (for
example `dionaea_http`); otherwise the fallback is `dionaea_event`. The
reference-only local mock (`layer2_honeypots/dionaea/app.py`, not deployed)
uses the finer categories `rce_attempt`, `cgi_probe`, `upnp_probe`,
`php_exploit`, `payload_upload` and `http_probe`.

## Example documents

Quarantine record (as written to `logs/quarantine/events.jsonl` and indexed):

```json
{
  "Log_ID": "3f6b0f0e-2a1f-4a4f-9a4a-1f0f3f5f9a10",
  "Zeitstempel": "2026-12-12T22:58:57.673469+00:00",
  "Angriffskategorie": "download_capture",
  "Payload": "{\"url\": \"http://198.51.100.77/payloads/mirai.x86_64\", \"sha256\": \"cf460bf1...\", \"size_bytes\": 128}",
  "Protokoll": "http",
  "Port": 80,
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
  "IP-Adresse": "71.6.135.131",
  "Zeitstempel_erster_Kontakt": "2026-12-12T22:58:57Z",
  "Datum": "2026-12-12T22:58:57Z",
  "Startzeit": "2026-12-12T22:58:57Z",
  "Session_ID": "demo-session-1797116337",
  "bekannt": false
}
```

Web record (Home Assistant mock, `logs/mock-ha/requests.jsonl`):

```json
{
  "Log_ID": "ffcfcd27-23ec-43d8-9cdf-300ed4693891",
  "Zeitstempel": "2026-12-12T21:51:55.699075+00:00",
  "Angriffskategorie": "api_states",
  "Payload": "",
  "Session_ID": "a5b7d912-4b18-4841-9782-759107ffa615",
  "Startzeit": "2026-12-12T21:51:55.699075+00:00",
  "Endzeit": "2026-12-12T21:51:55.699075+00:00",
  "Protokoll": "http",
  "Port": 8123,
  "IP-Adresse": "71.6.135.131",
  "Zeitstempel_erster_Kontakt": "2026-12-12T21:51:55.699075+00:00",
  "Datum": "2026-12-12T21:51:55.699075+00:00",
  "bekannt": false,
  "route": "api/states",
  "method": "GET",
  "headers": {"Host": "127.0.0.1", "X-Forwarded-For": "71.6.135.131"}
}
```

Auth record (login flow / token exchange; both `credentials` and
`captured_credentials` carry the same object):

```json
{
  "Angriffskategorie": "auth_probe",
  "route": "auth/login_flow/8f0c...",
  "method": "POST",
  "Payload": "{\"client_id\": \"http://127.0.0.1:8123/\", \"username\": \"admin\", \"password\": \"homeassistant\"}",
  "credentials": {"username": "admin", "password": "homeassistant", "client_id": "http://127.0.0.1:8123/"},
  "captured_credentials": {"username": "admin", "password": "homeassistant", "client_id": "http://127.0.0.1:8123/"},
  "IP-Adresse": "71.6.135.131",
  "Protokoll": "http",
  "Port": 8123
}
```

MQTT record (`logs/mqtt/mqtt.jsonl`):

```json
{
  "Log_ID": "0d2f5f67-93ff-4d1f-b0e3-c4d1a1b2e3f4",
  "Zeitstempel": "2026-12-12T22:10:00.000000+00:00",
  "Angriffskategorie": "mqtt_publish",
  "Payload": {"topic": "homeassistant/light/living_room/set", "payload": "{\"state\": \"on\"}", "qos": 0},
  "Session_ID": "b6a6c6f0-3b1d-4e9a-9d3b-5e9c8f0a1b2c",
  "Startzeit": "2026-12-12T22:09:58.000000+00:00",
  "Protokoll": "mqtt",
  "Port": 1883,
  "IP-Adresse": "127.0.0.1",
  "Zeitstempel_erster_Kontakt": "2026-12-12T22:09:58.000000+00:00",
  "Datum": "2026-12-12T22:09:58.000000+00:00",
  "bekannt": false,
  "Client-ID": "demo-scanner",
  "Topic": "homeassistant/light/living_room/set"
}
```

Honeypot_Config record (`logs/orchestrator/config.jsonl`, matching the shipped
`layer2_honeypots/orchestrator/config.yaml`; Logstash renames
`simulierte_dienste` to `simulierter_Dienst`):

```json
{
  "Anzahl_Container": 4,
  "Logginglevel": "INFO",
  "aktive_Dienste": ["honeypot-cowrie", "honeypot-mock-ha", "honeypot-mqtt", "honeypot-dionaea"],
  "reset_dienste": ["honeypot-cowrie", "honeypot-mock-ha", "honeypot-mqtt", "honeypot-dionaea"],
  "reset_interval": 900,
  "exposed_ports": [22, 23, 80, 1883, 8123],
  "simulierte_dienste": [
    {
      "Service_ID": "smarthome-home-assistant",
      "Kategorie": "smart_home",
      "Exposed_Port": 8123,
      "Docker_Container_ID": "",
      "Status": "aktiv"
    },
    {
      "Service_ID": "smarthome-mqtt",
      "Kategorie": "smart_home",
      "Exposed_Port": 1883,
      "Docker_Container_ID": "",
      "Status": "aktiv"
    },
    {
      "Service_ID": "ssh-telnet",
      "Kategorie": "shell_honeypot",
      "Exposed_Port": 22,
      "Docker_Container_ID": "",
      "Status": "aktiv"
    },
    {
      "Service_ID": "http-payload-capture",
      "Kategorie": "payload_capture",
      "Exposed_Port": 80,
      "Docker_Container_ID": "",
      "Status": "aktiv"
    }
  ],
  "Zeitstempel": "2026-12-12T22:33:00+00:00"
}
```

## Correlation

`IP-Adresse` is the join key across sources. The demo sends the scanner address
in `X-Forwarded-For`, so the resulting web documents and the quarantine record
share one `IP-Adresse` and can be pivoted in Kibana:

* Attack timeline: `IP-Adresse: "71.6.135.131"`, sorted by `@timestamp`.
* Captured binaries: `Angriffskategorie: "download_capture"`, then group by
  `sha256` / `e_machine`.
* Credential stuffing: `Angriffskategorie: "auth_probe"` with
  `credentials.username` / `credentials.password` (use the `.keyword`
  subfields for exact filters).
* Smart-home actions: `Angriffskategorie: "api_probe"` and `route` starting
  with `api/services/`.
* Live service inventory: `Anzahl_Container` documents over time, or the nested
  `simulierter_Dienst.Status`.
* Scanner noise share: `tags: "scanner_noise"` versus all documents.

The index template (`layer4_pipeline/provisioning/honeypot-index-template.json`)
is the single place where canonical and known source-specific types are
declared; Logstash has `manage_template => false` and the one-shot
`elk-provisioner` installs it.
