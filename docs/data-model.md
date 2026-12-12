# Data model

Five entities are used verbatim across logs, Logstash and the Elasticsearch
index template. Field names are German and must not be renamed; the English
source keys (`src_ip`, `session`, `timestamp`, ...) exist only inside individual
producers and are normalized by Logstash.

Index naming: `honeypot-<source_type>-YYYY.MM.dd`, where `source_type` is one of
`cowrie`, `mock-ha`, `mqtt`, `dionaea`, `quarantine`, `orchestrator`.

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
| `Protokoll` | `ssh`, `telnet`, `http`, `mqtt`, `tftp` | string | `keyword` |
| `Port` | destination port | integer | `integer` |

## 3. Log_Entry

| Field | Meaning | JSON type | ES mapping |
|-------|---------|-----------|------------|
| `Log_ID` | unique id of this log record | UUID string | `keyword` |
| `Zeitstempel` | event time | ISO-8601 string | `date` |
| `Angriffskategorie` | coarse attack category | string | `keyword` |
| `Payload` | request body, command, or message text | string (JSON is serialized) | `text` + `Payload.raw` keyword |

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
| `Docker_Container_ID` | container id or name | string | `keyword` |
| `Status` | `aktiv` / `inaktiv` | string | `keyword` |

`simulierter_Dienst` is nested in the template, so an orchestrator document can
carry several services and still be queried per service.

## Source-specific extras

These fields are additional to the five entities and are mapped explicitly:

| Field | Produced by | ES mapping |
|-------|-------------|------------|
| `sha256` | quarantine | `keyword` |
| `e_machine` | quarantine | `integer` |
| `elf_class` | quarantine | `integer` |
| `is_elf` | quarantine | `boolean` |
| `architecture`, `source_url`, `stored_path`, `tool` | quarantine | dynamic (`keyword`-ish text) |
| `size_bytes` | quarantine | `long` |
| `source_type` | Logstash | `keyword` |
| `tags` | Logstash | `keyword` |
| `Logginglevel` | dionaea / orchestrator | `keyword` |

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
  "stored_path": "/quarantine/cf460bf1...elf",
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

Honeypot_Config record (`logs/orchestrator/config.jsonl`):

```json
{
  "Anzahl_Container": 4,
  "Logginglevel": "INFO",
  "aktive_Dienste": ["honeypot-cowrie", "honeypot-mock-ha", "honeypot-mqtt", "honeypot-dionaea"],
  "reset_dienste": ["honeypot-cowrie", "honeypot-mock-ha"],
  "reset_interval": 900,
  "exposed_ports": [22, 23, 80, 1883, 8123],
  "simulierte_dienste": [
    {
      "Service_ID": "smarthome-home-assistant",
      "Kategorie": "smart_home",
      "Exposed_Port": 8123,
      "Docker_Container_ID": "honeypot-mock-ha",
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
* Live service inventory: `Anzahl_Container` documents over time, or the nested
  `simulierter_Dienst.Status`.
* Scanner noise share: `tags: "scanner_noise"` versus all documents.

The index template (`layer4_pipeline/provisioning/honeypot-index-template.json`)
is the single place where these types are declared; Logstash has
`manage_template => false` and the one-shot `elk-provisioner` installs it.
