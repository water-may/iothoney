"""Unit tests for the honeypot orchestrator (Layer 2, ``layer2_honeypots/orchestrator``).

Covers the dependency-free YAML loader, the ``Honeypot_Config`` validation
rules, the JSONL config log and the reset loop. The Docker CLI is never
invoked: ``restart_container`` is patched or fed a stub binary.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from layer2_honeypots.orchestrator import config_loader, reset_loop

CONFIG_YAML = Path(__file__).resolve().parents[1] / "layer2_honeypots" / "orchestrator" / "config.yaml"

VALID_YAML = """
Anzahl_Container: 2
Logginglevel: INFO
aktive_Dienste:
  - honeypot-cowrie
  - honeypot-mock-ha
reset_interval: 60
reset_dienste:
  - honeypot-cowrie
exposed_ports:
  - 22
  - 8123
simulierte_dienste:
  - Service_ID: ssh-telnet
    Kategorie: shell_honeypot
    Exposed_Port: 22
    Status: aktiv
"""


def write_config(tmp_path: Path, text: str) -> Path:
    """Write a YAML fixture and return its path."""
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_repository_config_exposes_the_canonical_entity():
    """The shipped config.yaml loads and matches the Honeypot_Config entity."""
    config = config_loader.load_config(CONFIG_YAML)
    entity = config.to_entity()

    assert entity["Anzahl_Container"] == len(entity["aktive_Dienste"])
    assert entity["Logginglevel"] in config_loader.VALID_LOGGING_LEVELS
    assert {"honeypot-cowrie", "honeypot-mock-ha", "honeypot-mqtt", "honeypot-dionaea"} <= set(
        entity["aktive_Dienste"]
    )
    assert entity["simulierte_dienste"], "the shipped config must describe simulated services"
    service = entity["simulierte_dienste"][0]
    assert {"Service_ID", "Kategorie", "Exposed_Port", "Status"} <= set(service)


def test_parse_yaml_handles_scalars_lists_and_mappings():
    """The small YAML subset parser covers the shapes config.yaml uses."""
    parsed = config_loader.parse_yaml(
        """
name: value   # trailing comment
count: 4
ratio: 1.5
enabled: true
items:
  - one
  - two
nested:
  - Key: Value
    Number: 3
"""
    )

    assert parsed["name"] == "value"
    assert parsed["count"] == 4
    assert parsed["ratio"] == 1.5
    assert parsed["enabled"] is True
    assert parsed["items"] == ["one", "two"]
    assert parsed["nested"] == [{"Key": "Value", "Number": 3}]


def test_parse_yaml_rejects_unparseable_input():
    """Broken YAML fails loudly instead of silently dropping a field."""
    with pytest.raises(config_loader.ConfigError, match="cannot parse line"):
        config_loader.parse_yaml("this line has no colon")


def test_load_config_validates_container_count(tmp_path):
    """Anzahl_Container must match the number of aktive_Dienste."""
    path = write_config(
        tmp_path,
        """
Anzahl_Container: 5
Logginglevel: INFO
aktive_Dienste:
  - only-one
""",
    )

    with pytest.raises(config_loader.ConfigError, match="does not match"):
        config_loader.load_config(path)


def test_load_config_rejects_unknown_logginglevel(tmp_path):
    """Only the five standard logging levels are accepted."""
    path = write_config(tmp_path, VALID_YAML.replace("Logginglevel: INFO", "Logginglevel: CHATTY"))

    with pytest.raises(config_loader.ConfigError, match="Logginglevel must be one of"):
        config_loader.load_config(path)


def test_load_config_requires_the_canonical_fields(tmp_path):
    """A config without the German entity fields is rejected."""
    path = write_config(tmp_path, "Anzahl_Container: 1\nLogginglevel: INFO\n")

    with pytest.raises(config_loader.ConfigError, match="missing required field: aktive_Dienste"):
        config_loader.load_config(path)


def test_load_config_rejects_missing_file(tmp_path):
    """A non-existent config path raises instead of running with defaults."""
    with pytest.raises(config_loader.ConfigError, match="not found"):
        config_loader.load_config(tmp_path / "absent.yaml")


def test_validate_rejects_non_positive_reset_interval(tmp_path):
    """A zero or negative reset interval would spin the reset loop."""
    path = write_config(tmp_path, VALID_YAML.replace("reset_interval: 60", "reset_interval: 0"))

    with pytest.raises(config_loader.ConfigError, match="positive number of seconds"):
        config_loader.load_config(path)


def test_write_config_log_appends_entity_with_timestamp(tmp_path):
    """The orchestrator log carries the entity plus a Zeitstempel."""
    config = config_loader.load_config(write_config(tmp_path, VALID_YAML))
    log_path = tmp_path / "logs" / "config.jsonl"

    config_loader.write_config_log(config, log_path)
    config_loader.write_config_log(config, log_path)

    records = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 2
    assert records[0]["Anzahl_Container"] == 2
    assert "Zeitstempel" in records[0]


def test_restart_container_reports_success(monkeypatch):
    """A zero exit status from ``docker restart`` is reported as success."""
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "ok", ""),
    )

    success, message = reset_loop.restart_container("honeypot-cowrie")

    assert success is True
    assert "restarted" in message


def test_restart_container_reports_failure(monkeypatch):
    """A failing restart is reported, not raised, so the loop continues."""
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 1, "", "no such container"),
    )

    success, message = reset_loop.restart_container("honeypot-missing")

    assert success is False
    assert "no such container" in message


def test_restart_container_handles_missing_docker_binary(monkeypatch):
    """A missing Docker CLI must not crash the orchestrator."""

    def raise_filenotfound(*args, **kwargs):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", raise_filenotfound)

    success, message = reset_loop.restart_container("honeypot-cowrie")

    assert success is False
    assert "not found" in message


def test_reset_once_logs_every_attempt(tmp_path, monkeypatch):
    """One reset round logs a plausible result per configured service."""
    config = config_loader.load_config(write_config(tmp_path, VALID_YAML))
    log_path = tmp_path / "logs" / "reset.jsonl"
    monkeypatch.setattr(reset_loop, "restart_container", lambda name, docker_binary="docker": (True, f"{name} restarted"))

    results = reset_loop.reset_once(config, log_path)

    assert len(results) == len(config.reset_dienste)
    assert results[0]["Angriffskategorie"] == "orchestrator_reset"
    assert results[0]["Ergebnis"] == "erfolgreich"
    logged = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(logged) == len(results)
