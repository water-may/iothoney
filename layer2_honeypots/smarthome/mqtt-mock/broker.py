"""Minimal MQTT 3.1.1 broker for the smart-home honeypot.

The broker is intentionally small but protocol-correct enough for real MQTT
clients (mosquitto_pub, paho-mqtt, Home Assistant, scanners) to connect,
subscribe and publish.  It exists for two reasons:

1.  Attackers that probe port 1883 get a service that behaves like a real
    broker instead of a closed port, so their follow-up traffic is captured.
2.  Every connection, subscription and message is written as JSONL with the
    exact field names required by the project's data model
    (``Attacker``, ``Session``, ``Log_Entry``).

The broker also plays the role of the dummy smart-home devices: it publishes
state updates for a set of fictional devices on a timer, so the topic tree
looks alive even before anybody connects.

Run with::

    python3 broker.py --host 0.0.0.0 --port 1883 --log /logs/mqtt/mqtt.jsonl
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# MQTT control packet types (high nibble of the fixed header byte).
CONNECT = 1
CONNACK = 2
PUBLISH = 3
PUBACK = 4
SUBSCRIBE = 8
SUBACK = 9
UNSUBSCRIBE = 10
UNSUBACK = 11
PINGREQ = 12
PINGRESP = 13
DISCONNECT = 14

#: Topics published by the simulated smart-home devices.
DEVICE_TOPICS: list[tuple[str, str]] = [
    ("homeassistant/status", "online"),
    ("homeassistant/sensor/outdoor_temperature/state", '{"value": 14.7, "unit": "°C"}'),
    ("homeassistant/sensor/humidity_living_room/state", '{"value": 47, "unit": "%"}'),
    ("homeassistant/light/living_room/state", '{"state": "on", "brightness": 210}'),
    ("homeassistant/lock/front_door/state", '{"state": "locked"}'),
    ("homeassistant/sensor/power_consumption/state", '{"value": 231.4, "unit": "W"}'),
    ("homeassistant/binary_sensor/motion_hallway/state", '{"state": "off"}'),
    ("homeassistant/camera/living_room/state", '{"state": "idle"}'),
    ("homeassistant/climate/thermostat/state", '{"mode": "heat", "temperature": 21.0}'),
    ("homeassistant/alarm_control_panel/home_alarm/state", '{"state": "armed_away"}'),
    ("homeassistant/switch/irrigation/state", '{"state": "off"}'),
    ("smart_home/thermostat/attic/target", "21.5"),
]


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def topic_matches(filter_: str, topic: str) -> bool:
    """Return True when ``topic`` matches the MQTT subscription ``filter_``.

    Supports the two MQTT wildcards: ``+`` matches exactly one topic level
    and ``#`` matches the level and everything below it.
    """
    filter_parts = filter_.split("/")
    topic_parts = topic.split("/")

    for index, part in enumerate(filter_parts):
        if part == "#":
            return True
        if index >= len(topic_parts):
            return False
        if part != "+" and part != topic_parts[index]:
            return False

    return len(filter_parts) == len(topic_parts)


@dataclass
class Client:
    """State of one connected MQTT client."""

    client_id: str
    peer_ip: str
    session_id: str
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    subscriptions: list[str] = field(default_factory=list)
    connected_at: str = field(default_factory=utc_now)
    first_contact: str = field(default_factory=utc_now)


class MQTTBroker:
    """A small MQTT broker that logs everything it sees as JSONL."""

    def __init__(self, host: str = "0.0.0.0", port: int = 1883, log_path: str = "/logs/mqtt/mqtt.jsonl") -> None:
        """Initialize broker state and configure its JSONL output path."""
        self.host = host
        self.port = port
        self.log_path = Path(log_path)
        self.clients: dict[asyncio.StreamWriter, Client] = {}
        self._device_task: asyncio.Task[None] | None = None

    # ------------------------------------------------------------------
    # logging
    # ------------------------------------------------------------------
    def log_event(self, category: str, payload: Any, client: Client | None = None, **extra: Any) -> None:
        """Append one JSONL record for a honeypot event.

        The record carries the ``Log_Entry``, ``Session`` and ``Attacker``
        fields with the exact names mandated by AGENTS.md.
        """
        record: dict[str, Any] = {
            "Log_ID": str(uuid.uuid4()),
            "Zeitstempel": utc_now(),
            "Angriffskategorie": category,
            "Payload": payload,
        }

        if client is not None:
            record.update(
                {
                    "Session_ID": client.session_id,
                    "Startzeit": client.connected_at,
                    "Protokoll": "mqtt",
                    "Port": self.port,
                    "IP-Adresse": client.peer_ip,
                    "Datum": client.first_contact,
                    "Zeitstempel_erster_Kontakt": client.first_contact,
                    "bekannt": False,
                    "Client-ID": client.client_id,
                }
            )

        record.update(extra)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    # ------------------------------------------------------------------
    # packet helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _encode_remaining_length(length: int) -> bytes:
        """Encode a packet length using MQTT's variable-length encoding."""
        encoded = bytearray()
        while True:
            byte = length % 128
            length //= 128
            if length:
                byte |= 0x80
            encoded.append(byte)
            if not length:
                break
        return bytes(encoded)

    @staticmethod
    async def _read_remaining_length(reader: asyncio.StreamReader) -> int | None:
        """Read MQTT's variable-length length prefix from the stream."""
        multiplier = 1
        value = 0
        for _ in range(4):
            chunk = await reader.read(1)
            if not chunk:
                return None
            byte = chunk[0]
            value += (byte & 0x7F) * multiplier
            if not byte & 0x80:
                return value
            multiplier *= 128
        return None

    @staticmethod
    def _encode_string(value: str) -> bytes:
        """Encode a UTF-8 string with its two-byte length prefix."""
        raw = value.encode("utf-8")
        return len(raw).to_bytes(2, "big") + raw

    @staticmethod
    def _read_string(payload: bytes, offset: int) -> tuple[str, int]:
        """Read a length-prefixed UTF-8 string starting at ``offset``."""
        length = int.from_bytes(payload[offset : offset + 2], "big")
        start = offset + 2
        return payload[start : start + length].decode("utf-8", errors="replace"), start + length

    # ------------------------------------------------------------------
    # connection handling
    # ------------------------------------------------------------------
    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Serve a single MQTT client until it disconnects."""
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else "unknown"
        client = Client(
            client_id="",
            peer_ip=peer_ip,
            session_id=str(uuid.uuid4()),
            reader=reader,
            writer=writer,
        )
        self.clients[writer] = client

        try:
            while True:
                header = await reader.read(1)
                if not header:
                    break
                packet_type = header[0] >> 4
                flags = header[0] & 0x0F

                length = await self._read_remaining_length(reader)
                if length is None:
                    break
                payload = await reader.readexactly(length)

                if packet_type == CONNECT:
                    self._handle_connect(client, payload)
                elif packet_type == PUBLISH:
                    self._handle_publish(client, payload, flags)
                elif packet_type == SUBSCRIBE:
                    await self._handle_subscribe(client, payload)
                elif packet_type == UNSUBSCRIBE:
                    await self._handle_unsubscribe(client, payload)
                elif packet_type == PINGREQ:
                    writer.write(bytes([PINGRESP << 4, 0x00]))
                    await writer.drain()
                elif packet_type == DISCONNECT:
                    break
                else:
                    # Unsupported packet types are ignored, like a real broker
                    # does for optional extensions.
                    continue
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        finally:
            await self._close_client(client)

    def _handle_connect(self, client: Client, payload: bytes) -> None:
        """Process a CONNECT packet and reply with CONNACK."""
        offset = 0
        protocol_name, offset = self._read_string(payload, offset)
        offset += 1  # protocol level
        connect_flags = payload[offset]
        offset += 1
        offset += 2  # keep alive

        client_id, offset = self._read_string(payload, offset)
        if connect_flags & 0x04:  # will topic + will message
            _, offset = self._read_string(payload, offset)
            _, offset = self._read_string(payload, offset)
        if connect_flags & 0x80:  # username
            _, offset = self._read_string(payload, offset)
        if connect_flags & 0x40:  # password
            _, offset = self._read_string(payload, offset)

        client.client_id = client_id or f"anon-{client.session_id[:8]}"
        self.log_event(
            "mqtt_connect",
            {
                "protokoll": protocol_name,
                "client_id": client.client_id,
                "will": bool(connect_flags & 0x04),
            },
            client,
        )

        # CONNACK: no session present, return code 0 (accepted).
        client.writer.write(bytes([CONNACK << 4, 0x02, 0x00, 0x00]))

    def _handle_publish(self, client: Client, payload: bytes, flags: int) -> None:
        """Process a PUBLISH packet: log it and fan it out to subscribers."""
        qos = (flags & 0x06) >> 1
        topic, offset = self._read_string(payload, 0)
        packet_id = None
        if qos > 0:
            packet_id = int.from_bytes(payload[offset : offset + 2], "big")
            offset += 2
        message = payload[offset:]

        self.log_event(
            "mqtt_publish",
            {"topic": topic, "payload": message.decode("utf-8", errors="replace"), "qos": qos},
            client,
            Topic=topic,
        )

        if qos == 1 and packet_id is not None:
            client.writer.write(bytes([PUBACK << 4, 0x02]) + packet_id.to_bytes(2, "big"))

        self._fan_out(topic, message, qos)

    async def _handle_subscribe(self, client: Client, payload: bytes) -> None:
        """Process a SUBSCRIBE packet and acknowledge every requested filter."""
        packet_id = payload[0:2]
        offset = 2
        granted = bytearray()

        while offset < len(payload):
            topic_filter, offset = self._read_string(payload, offset)
            requested_qos = payload[offset]
            offset += 1

            client.subscriptions.append(topic_filter)
            granted.append(min(requested_qos, 1))
            self.log_event(
                "mqtt_subscribe",
                {"topic_filter": topic_filter, "qos": requested_qos},
                client,
            )

        client.writer.write(bytes([SUBACK << 4]) + self._encode_remaining_length(len(granted) + 2) + packet_id + bytes(granted))
        await client.writer.drain()

    async def _handle_unsubscribe(self, client: Client, payload: bytes) -> None:
        """Process an UNSUBSCRIBE packet."""
        packet_id = payload[0:2]
        offset = 2
        while offset < len(payload):
            topic_filter, offset = self._read_string(payload, offset)
            if topic_filter in client.subscriptions:
                client.subscriptions.remove(topic_filter)
            self.log_event("mqtt_unsubscribe", {"topic_filter": topic_filter}, client)

        client.writer.write(bytes([UNSUBACK << 4, 0x02]) + packet_id)
        await client.writer.drain()

    def _fan_out(self, topic: str, message: bytes, qos: int) -> None:
        """Deliver a published message to every matching subscriber."""
        packet_id = random.randint(1, 0xFFFF) if qos > 0 else None
        for other in list(self.clients.values()):
            if not any(topic_matches(f, topic) for f in other.subscriptions):
                continue
            body = self._encode_string(topic)
            if packet_id is not None:
                body += packet_id.to_bytes(2, "big")
            body += message
            header = bytes([(PUBLISH << 4) | (qos << 1)]) + self._encode_remaining_length(len(body))
            try:
                other.writer.write(header + body)
            except (ConnectionResetError, RuntimeError):
                continue

    async def _close_client(self, client: Client) -> None:
        """Log the end of a session and remove the client from the registry."""
        self.clients.pop(client.writer, None)
        self.log_event(
            "mqtt_disconnect",
            {"subscriptions": client.subscriptions},
            client,
            Endzeit=utc_now(),
        )
        try:
            client.writer.close()
            await client.writer.wait_closed()
        except (ConnectionResetError, RuntimeError):
            pass

    # ------------------------------------------------------------------
    # dummy devices
    # ------------------------------------------------------------------
    async def publish_device_states(self, interval: float = 15.0) -> None:
        """Publish the state of the dummy smart-home devices on a timer."""
        while True:
            await asyncio.sleep(interval)
            topic, value = random.choice(DEVICE_TOPICS)
            message = value.encode("utf-8")
            self.log_event("mqtt_device_publish", {"topic": topic, "payload": value}, None, Topic=topic)
            self._fan_out(topic, message, 0)

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    async def serve(self) -> None:
        """Run the broker until cancelled."""
        server = await asyncio.start_server(self.handle_client, self.host, self.port)
        self.log_event("mqtt_broker_start", {"host": self.host, "port": self.port}, None)
        self._device_task = asyncio.create_task(self.publish_device_states())
        async with server:
            await server.serve_forever()


def parse_args() -> argparse.Namespace:
    """Parse the command line arguments of the broker."""
    parser = argparse.ArgumentParser(description="Minimal MQTT honeypot broker")
    parser.add_argument("--host", default="0.0.0.0", help="interface to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=1883, help="port to bind (default: 1883)")
    parser.add_argument("--log", default="/logs/mqtt/mqtt.jsonl", help="path of the JSONL log file")
    return parser.parse_args()


def main() -> None:
    """Entry point of the MQTT honeypot broker."""
    args = parse_args()
    broker = MQTTBroker(host=args.host, port=args.port, log_path=args.log)
    try:
        asyncio.run(broker.serve())
    except KeyboardInterrupt:
        print("MQTT broker stopped")


if __name__ == "__main__":
    main()
