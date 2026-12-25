"""Unit tests for the MQTT honeypot broker (Layer 2, smart home).

The broker lives in a directory whose name contains a hyphen
(``mqtt-mock``), so it is imported by file path. The tests drive its packet
helpers and handlers with hand-built MQTT frames and a stub transport, which
keeps them fast and free of sockets.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import struct
from pathlib import Path
from typing import Any

import pytest

BROKER_PATH = (
    Path(__file__).resolve().parents[1]
    / "layer2_honeypots"
    / "smarthome"
    / "mqtt-mock"
    / "broker.py"
)


def load_broker_module():
    """Import ``mqtt-mock/broker.py`` under a unique module name.

    The module must be registered in ``sys.modules`` before execution, because
    its dataclasses resolve postponed annotations through that registry.
    """
    import sys

    spec = importlib.util.spec_from_file_location("mqtt_honeypot_broker", BROKER_PATH)
    assert spec and spec.loader, "could not load the MQTT broker module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def broker_module():
    """Return the imported broker module."""
    return load_broker_module()


class FakeWriter:
    """Minimal stand-in for ``asyncio.StreamWriter`` used by the broker."""

    def __init__(self, peer: tuple[str, int] = ("203.0.113.5", 51515)) -> None:
        self.written = bytearray()
        self.closed = False
        self._peer = peer

    def write(self, data: bytes) -> None:
        """Record bytes the broker sends to this client."""
        self.written.extend(data)

    async def drain(self) -> None:
        """No-op flow control for the stub transport."""
        return None

    def get_extra_info(self, name: str):
        """Report the peer address for the given info key."""
        return self._peer if name == "peername" else None

    def close(self) -> None:
        """Mark the stub transport as closed."""
        self.closed = True

    async def wait_closed(self) -> None:
        """No-op wait for the stub transport."""
        return None


def make_client(module, writer: FakeWriter, client_id: str = "") -> Any:
    """Build a broker ``Client`` bound to a stub writer."""
    return module.Client(
        client_id=client_id,
        peer_ip=writer.get_extra_info("peername")[0],
        session_id="session-test",
        reader=None,
        writer=writer,
    )


def read_log(module, broker) -> list[dict]:
    """Return every JSONL record the broker has written."""
    path: Path = broker.log_path
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def connect_payload(module, client_id: str = "scanner-1") -> bytes:
    """Build a minimal MQTT 3.1.1 CONNECT payload."""
    payload = module.MQTTBroker._encode_string("MQTT")
    payload += bytes([4, 0x02]) + struct.pack("!H", 60)
    payload += module.MQTTBroker._encode_string(client_id)
    return payload


def test_topic_matches_exact_and_wildcards(broker_module):
    """MQTT ``+`` and ``#`` subscription filters behave as specified."""
    assert broker_module.topic_matches("homeassistant/status", "homeassistant/status")
    assert broker_module.topic_matches("homeassistant/+/state", "homeassistant/light/state")
    assert broker_module.topic_matches("homeassistant/#", "homeassistant/light/state")
    assert broker_module.topic_matches("#", "anything/at/all")
    assert not broker_module.topic_matches("homeassistant/+/state", "homeassistant/light/state/extra")
    assert not broker_module.topic_matches("homeassistant/status", "homeassistant/other")


@pytest.mark.parametrize("length", [0, 1, 127, 128, 16383, 16384, 2_000_000])
def test_remaining_length_encoding_round_trips(broker_module, length):
    """The variable-length prefix encodes and decodes symmetrically."""
    encoded = broker_module.MQTTBroker._encode_remaining_length(length)

    async def decode() -> int:
        reader = asyncio.StreamReader()
        reader.feed_data(encoded)
        value = await broker_module.MQTTBroker._read_remaining_length(reader)
        assert value is not None
        return value

    assert asyncio.run(decode()) == length


def test_log_event_writes_canonical_german_fields(broker_module, tmp_path):
    """Connection records carry the exact 5-entity field names."""
    broker = broker_module.MQTTBroker(log_path=str(tmp_path / "mqtt.jsonl"))
    client = make_client(broker_module, FakeWriter())
    client.client_id = "attacker-client"

    broker.log_event("mqtt_connect", {"client_id": "attacker-client"}, client)

    record = read_log(broker_module, broker)[0]
    for field in (
        "Log_ID",
        "Zeitstempel",
        "Angriffskategorie",
        "Payload",
        "Session_ID",
        "Startzeit",
        "Protokoll",
        "Port",
        "IP-Adresse",
        "Datum",
        "Zeitstempel_erster_Kontakt",
        "bekannt",
    ):
        assert field in record, f"missing canonical field {field}"
    assert record["Protokoll"] == "mqtt"
    assert record["Port"] == 1883
    assert record["IP-Adresse"] == "203.0.113.5"
    assert record["bekannt"] is False


def test_connect_is_acknowledged_and_logged(broker_module, tmp_path):
    """A CONNECT frame gets CONNACK and produces a logged session."""
    broker = broker_module.MQTTBroker(log_path=str(tmp_path / "mqtt.jsonl"))
    writer = FakeWriter()
    client = make_client(broker_module, writer)

    broker._handle_connect(client, connect_payload(broker_module, "scanner-9"))

    assert client.client_id == "scanner-9"
    assert bytes(writer.written) == bytes([0x20, 0x02, 0x00, 0x00])
    assert read_log(broker_module, broker)[0]["Angriffskategorie"] == "mqtt_connect"


def test_publish_is_logged_and_fanned_out(broker_module, tmp_path):
    """Published messages are logged and delivered to matching subscribers."""
    broker = broker_module.MQTTBroker(log_path=str(tmp_path / "mqtt.jsonl"))
    publisher = make_client(broker_module, FakeWriter())
    subscriber_writer = FakeWriter(peer=("198.51.100.4", 40000))
    subscriber = make_client(broker_module, subscriber_writer)
    subscriber.subscriptions.append("homeassistant/#")
    broker.clients[subscriber_writer] = subscriber

    payload = broker_module.MQTTBroker._encode_string("homeassistant/light/state") + b'{"state": "on"}'
    broker._handle_publish(publisher, payload, flags=0)

    record = read_log(broker_module, broker)[0]
    assert record["Angriffskategorie"] == "mqtt_publish"
    assert record["Topic"] == "homeassistant/light/state"
    assert record["Payload"]["payload"] == '{"state": "on"}'
    assert bytes(subscriber_writer.written)[0] >> 4 == broker_module.PUBLISH


def test_subscribe_registers_filter_and_acknowledges(broker_module, tmp_path):
    """SUBSCRIBE stores the filter and replies with a SUBACK packet."""
    broker = broker_module.MQTTBroker(log_path=str(tmp_path / "mqtt.jsonl"))
    writer = FakeWriter()
    client = make_client(broker_module, writer)
    payload = struct.pack("!H", 7) + broker_module.MQTTBroker._encode_string("smart_home/+/state") + bytes([1])

    asyncio.run(broker._handle_subscribe(client, payload))

    assert client.subscriptions == ["smart_home/+/state"]
    assert bytes(writer.written)[0] >> 4 == broker_module.SUBACK
    assert read_log(broker_module, broker)[0]["Angriffskategorie"] == "mqtt_subscribe"


def test_disconnect_logs_end_of_session(broker_module, tmp_path):
    """Closing a client records ``Endzeit`` for the Session entity."""
    broker = broker_module.MQTTBroker(log_path=str(tmp_path / "mqtt.jsonl"))
    writer = FakeWriter()
    client = make_client(broker_module, writer)
    broker.clients[writer] = client

    asyncio.run(broker._close_client(client))

    record = read_log(broker_module, broker)[-1]
    assert record["Angriffskategorie"] == "mqtt_disconnect"
    assert "Endzeit" in record
    assert writer.closed is True
    assert writer not in broker.clients


def test_device_topics_look_like_a_real_smart_home(broker_module):
    """The dummy device topic tree covers sensors, lights, locks and switches."""
    topics = [topic for topic, _value in broker_module.DEVICE_TOPICS]

    assert len(topics) == len(set(topics))
    joined = " ".join(topics)
    for expected in ("sensor", "light", "lock", "switch", "status"):
        assert expected in joined
