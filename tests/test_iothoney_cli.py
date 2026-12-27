"""Unit tests for the interactive ``./iothoney`` profile CLI."""

from __future__ import annotations

import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

CLI_PATH = Path(__file__).resolve().parents[1] / "iothoney"


def load_cli_module():
    """Import the extensionless ``iothoney`` script as a Python module."""
    loader = importlib.machinery.SourceFileLoader("iothoney_cli", str(CLI_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec, "could not create a module spec for ./iothoney"
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def cli():
    """Return the imported iothoney CLI module."""
    return load_cli_module()


def test_build_profiles_orders_ha_then_features(cli):
    """Profiles are emitted in a stable order with the HA mode first."""
    assert cli.build_profiles("mock-ha", ["elk", "cowrie"]) == ["mock-ha", "cowrie", "elk"]
    assert cli.build_profiles("real-ha", ["mqtt", "elk"]) == ["real-ha", "mqtt", "elk"]
    assert cli.build_profiles("none", []) == []
    with pytest.raises(ValueError):
        cli.build_profiles("invalid-mode", [])
    with pytest.raises(ValueError):
        cli.build_profiles("mock-ha", ["unknown-feature"])


def test_build_profiles_drops_pcap_outside_mock_ha(cli):
    """pcap shares mock-ha's network namespace and is skipped for other modes."""
    assert cli.build_profiles("real-ha", ["pcap", "elk"]) == ["real-ha", "elk"]
    assert cli.build_profiles("none", ["pcap"]) == []
    assert cli.build_profiles("mock-ha", ["pcap"]) == ["mock-ha", "pcap"]


def test_write_profiles_creates_and_updates_env(cli, tmp_path):
    """COMPOSE_PROFILES is written and other .env entries are preserved."""
    env_path = tmp_path / ".env"
    content = cli.write_profiles(["mock-ha", "elk"], env_path)
    assert content == "COMPOSE_PROFILES=mock-ha,elk\n"
    assert cli.read_profiles(env_path) == "mock-ha,elk"

    env_path.write_text("HONEYPOT_UID=1001\nCOMPOSE_PROFILES=old\n# keep me\n", encoding="utf-8")
    cli.write_profiles(["real-ha", "cowrie", "elk"], env_path)
    lines = env_path.read_text(encoding="utf-8").splitlines()
    assert "HONEYPOT_UID=1001" in lines
    assert "# keep me" in lines
    assert [line for line in lines if line.startswith("COMPOSE_PROFILES=")] == [
        "COMPOSE_PROFILES=real-ha,cowrie,elk"
    ]


def test_read_profiles_missing_env_returns_none(cli, tmp_path):
    """A missing .env yields None so compose wrappers can ask for setup."""
    assert cli.read_profiles(tmp_path / "missing.env") is None


def test_run_setup_interactive_real_ha_writes_env(cli, tmp_path):
    """Interactive selections produce the expected COMPOSE_PROFILES line."""
    env_path = tmp_path / ".env"
    answers = iter(
        [
            "real-ha",  # HA mode
            "y",  # cowrie
            "n",  # dionaea
            "y",  # mqtt
            "n",  # quarantine
            "y",  # elk
            "y",  # pcap -> skipped with a warning, requires mock-ha
        ]
    )
    messages: list[str] = []
    profiles = cli.run_setup(
        input_fn=lambda _prompt: next(answers),
        output_fn=messages.append,
        env_path=env_path,
    )
    assert profiles == ["real-ha", "cowrie", "mqtt", "elk"]
    assert env_path.read_text(encoding="utf-8") == "COMPOSE_PROFILES=real-ha,cowrie,mqtt,elk\n"
    assert any("pcap" in message for message in messages)


def test_run_setup_defaults_to_mock_ha_with_all_features(cli, tmp_path):
    """Empty answers accept the mock-ha default and all default-on features."""
    env_path = tmp_path / ".env"
    answers = iter(["", "", "", "", "", "", ""])  # mode + six toggles
    profiles = cli.run_setup(
        input_fn=lambda _prompt: next(answers),
        output_fn=lambda _message: None,
        env_path=env_path,
    )
    assert profiles == ["mock-ha", "cowrie", "dionaea", "mqtt", "quarantine", "elk", "pcap"]
    assert env_path.read_text(encoding="utf-8").startswith(
        "COMPOSE_PROFILES=mock-ha,cowrie,dionaea,mqtt,quarantine,elk,pcap"
    )


def test_compose_wrappers_use_saved_env(cli, tmp_path, monkeypatch):
    """up/down/status pass COMPOSE_PROFILES from .env to docker compose."""
    env_path = tmp_path / ".env"
    cli.write_profiles(["mock-ha", "cowrie", "elk"], env_path)

    calls: list[tuple[list[str], dict[str, str]]] = []

    def fake_call(command, cwd=None, env=None):
        calls.append((command, env))
        return 0

    monkeypatch.setattr(cli.subprocess, "call", fake_call)
    assert cli.run_compose("up", env_path) == 0
    assert cli.run_compose("down", env_path) == 0
    assert cli.run_compose("status", env_path) == 0

    assert calls[0][0] == ["docker", "compose", "up", "-d", "--build"]
    assert calls[1][0] == ["docker", "compose", "down"]
    assert calls[2][0] == ["docker", "compose", "ps", "-a"]
    for _command, env in calls:
        assert env["COMPOSE_PROFILES"] == "mock-ha,cowrie,elk"


def test_compose_env_requires_env_file(cli, tmp_path):
    """Running a wrapper before setup reports a helpful error."""
    with pytest.raises(cli.CLIError):
        cli.compose_env(tmp_path / "missing.env")
