"""Unit tests for the demo's protocol helpers (``examples/simulate_attack.py``).

The demo performs live network calls in ``main``; these tests only cover the
deterministic builders it uses to produce valid MQTT frames and a valid ELF
sample, so a broken frame encoding is caught before a demo run.
"""

from __future__ import annotations

import importlib.util
import json
import struct
from pathlib import Path

DEMO_PATH = Path(__file__).resolve().parents[1] / "examples" / "simulate_attack.py"


def load_demo_module():
    """Import the demo script under a unique module name."""
    spec = importlib.util.spec_from_file_location("simulate_attack_demo", DEMO_PATH)
    assert spec and spec.loader, "could not load the demo module"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_build_elf_has_magic_and_expected_machine():
    """The synthetic sample is a parseable ELF64 header with e_machine set."""
    demo = load_demo_module()
    data = demo.build_elf(machine=62)

    assert data[:4] == b"\x7fELF"
    assert data[4] == 2  # ELFCLASS64
    assert data[5] == 1  # little endian
    assert struct.unpack("<H", data[18:20])[0] == 62


def test_build_elf_is_unique_per_run():
    """A per-run marker keeps every demo sample content-addressed separately."""
    demo = load_demo_module()

    assert demo.build_elf() != demo.build_elf()


def test_mqtt_string_uses_two_byte_length_prefix():
    """MQTT strings are length-prefixed UTF-8."""
    demo = load_demo_module()

    encoded = demo.mqtt_string("abc")

    assert encoded == b"\x00\x03abc"


def test_mqtt_packet_encodes_remaining_length():
    """Frames use the variable-length remaining-length encoding."""
    demo = load_demo_module()

    frame = demo.mqtt_packet(3, b"x" * 130)

    assert frame[0] == 0x30
    assert frame[1] == 0x82 and frame[2] == 0x01
    assert frame[3:] == b"x" * 130


def test_es_query_targets_the_canonical_fields():
    """The demo only asks Elasticsearch for documented model fields."""
    demo = load_demo_module()

    assert "source_ip" in demo.ES_QUERY["_source"]
    assert "session_id" in demo.ES_QUERY["_source"]
    assert "attack_category" in demo.ES_QUERY["_source"]
    assert demo.ES_QUERY["query"] == {"match_all": {}}
    assert json.dumps(demo.ES_QUERY)  # stays JSON-serializable
