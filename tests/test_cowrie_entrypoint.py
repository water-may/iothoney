"""Unit tests for the Cowrie entrypoint (Layer 2, fresh SSH host keys).

The key-generation helpers are tested directly. Generation of real key material
needs Cowrie's runtime stack (``cryptography`` + ``twisted``), which is not part
of the test environment, so that test is skipped unless both are importable.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ENTRYPOINT_PATH = (
    Path(__file__).resolve().parents[1] / "layer2_honeypots" / "cowrie" / "entrypoint.py"
)


def load_entrypoint_module():
    """Import ``cowrie/entrypoint.py`` under a unique module name."""
    spec = importlib.util.spec_from_file_location("cowrie_entrypoint", ENTRYPOINT_PATH)
    assert spec and spec.loader, "could not load the Cowrie entrypoint module"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def entrypoint():
    """Return the imported entrypoint module."""
    return load_entrypoint_module()


def test_prune_stale_keys_removes_only_host_keys(entrypoint, tmp_path):
    """Old host keys are deleted; unrelated files in the state dir survive."""
    (tmp_path / "ssh_host_rsa_key").write_text("old", encoding="utf-8")
    (tmp_path / "ssh_host_rsa_key.pub").write_text("old", encoding="utf-8")
    (tmp_path / "tty").write_text("keep me", encoding="utf-8")

    entrypoint.prune_stale_keys(tmp_path)

    assert not list(tmp_path.glob("ssh_host_*"))
    assert (tmp_path / "tty").exists()


def test_write_key_pair_uses_secure_modes(entrypoint, tmp_path):
    """Private keys are 0600 (Twisted refuses looser), public keys are 0644."""
    entrypoint._write_key_pair(tmp_path, "ssh_host_rsa_key", b"public", b"private")

    private = tmp_path / "ssh_host_rsa_key"
    public = tmp_path / "ssh_host_rsa_key.pub"
    assert private.read_bytes() == b"private"
    assert public.read_bytes() == b"public"
    assert private.stat().st_mode & 0o777 == 0o600
    assert public.stat().st_mode & 0o777 == 0o644


def test_main_without_command_returns_usage(entrypoint):
    """The entrypoint refuses to start without a command to exec."""
    assert entrypoint.main(["entrypoint.py"]) == 2


def test_generate_host_keys_creates_all_three_pairs(entrypoint, tmp_path):
    """A full run writes RSA, ECDSA and Ed25519 host keys with rotating names."""
    pytest.importorskip("cryptography")
    pytest.importorskip("twisted")

    written = entrypoint.generate_host_keys(tmp_path)

    assert written == ["ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"]
    for name in written:
        assert (tmp_path / name).exists()
        assert (tmp_path / f"{name}.pub").exists()
