"""Cowrie entrypoint: mint fresh SSH host keys, then exec the Cowrie server.

Cowrie normally keeps its host keys in ``var/lib/cowrie`` and reuses them
across restarts.  A reused key fingerprint is a trivial honeypot tell for an
attacker who fingerprints the SSH host key twice, so this entrypoint removes
the previous keys and generates a brand new RSA / ECDSA / Ed25519 set on
*every* container start.

The key material is written in exactly the format Cowrie's own
``cowrie.ssh.keys`` module expects (OpenSSH format via Twisted's
``conch.ssh.keys``), so Cowrie simply loads the files it finds on disk.

The image this script runs in is distroless (no shell, no coreutils), so the
script is plain Python and is executed with the interpreter from the Cowrie
virtualenv.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

# NOTE: ``cryptography`` and ``twisted`` are imported inside
# ``generate_host_keys`` so that the deterministic file-handling helpers in this
# module can be unit tested on a host that does not ship Cowrie's runtime stack.

#: Directory the Cowrie sources live in (the image's WORKDIR).
#: Note: the image already sets COWRIE_HOME=/cowrie (the parent directory),
#: so a separate variable is used for the repository directory itself.
COWRIE_REPO_DIR = Path(os.environ.get("COWRIE_REPO_DIR", "/cowrie/cowrie-git"))

#: Directory Cowrie resolves ``${honeypot:state_path}`` to (see cowrie.cfg).
STATE_PATH = Path(
    os.environ.get("COWRIE_STATE_PATH", COWRIE_REPO_DIR / "var" / "lib" / "cowrie")
)

RSA_KEY_SIZE = 2048
RSA_PUBLIC_EXPONENT = 65537


def _write_key_pair(state_dir: Path, name: str, public_key: bytes, private_key: bytes) -> None:
    """Write one public/private host key pair into ``state_dir``.

    The private key is written with mode 0600 because Twisted refuses to load
    a private key that is group- or world-readable.
    """
    public_path = state_dir / f"{name}.pub"
    private_path = state_dir / name

    public_path.write_bytes(public_key)
    public_path.chmod(0o644)

    private_path.write_bytes(private_key)
    private_path.chmod(0o600)


def prune_stale_keys(state_dir: Path) -> None:
    """Remove previously generated host keys from ``state_dir``.

    Deleting the old pairs is what guarantees that a restart never reuses a
    fingerprint; the function is separate so it can be unit tested without the
    crypto stack.
    """
    state_dir.mkdir(parents=True, exist_ok=True)
    for stale in state_dir.glob("ssh_host_*"):
        stale.unlink(missing_ok=True)


def generate_host_keys(state_dir: Path) -> list[str]:
    """Generate a fresh set of SSH host keys below ``state_dir``.

    Returns the list of key names that were written.  Any previous key files
    are removed first so that a restart can never reuse an old fingerprint.
    """
    prune_stale_keys(state_dir)

    # Imported here so the module stays importable without Cowrie's runtime
    # dependencies (see the module docstring note).
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from twisted.conch.ssh import keys

    written: list[str] = []

    rsa_key = rsa.generate_private_key(
        public_exponent=RSA_PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
        backend=default_backend(),
    )
    _write_key_pair(
        state_dir,
        "ssh_host_rsa_key",
        keys.Key(rsa_key).public().toString("openssh"),
        keys.Key(rsa_key).toString("openssh"),
    )
    written.append("ssh_host_rsa_key")

    ecdsa_key = ec.generate_private_key(ec.SECP256R1(), backend=default_backend())
    _write_key_pair(
        state_dir,
        "ssh_host_ecdsa_key",
        keys.Key(ecdsa_key).public().toString("openssh"),
        keys.Key(ecdsa_key).toString("openssh"),
    )
    written.append("ssh_host_ecdsa_key")

    ed25519_key = Ed25519PrivateKey.generate()
    _write_key_pair(
        state_dir,
        "ssh_host_ed25519_key",
        keys.Key(ed25519_key).public().toString("openssh"),
        keys.Key(ed25519_key).toString("openssh"),
    )
    written.append("ssh_host_ed25519_key")

    return written


def main(argv: list[str]) -> int:
    """Regenerate host keys and exec the command passed by the image CMD."""
    if len(argv) < 2:
        print("usage: entrypoint.py <command> [args...]", file=sys.stderr)
        return 2

    # Cowrie resolves relative config paths against its own home directory.
    os.chdir(COWRIE_REPO_DIR)

    written = generate_host_keys(STATE_PATH)
    print(f"[entrypoint] fresh SSH host keys generated: {', '.join(written)}", flush=True)

    command = argv[1:]
    os.execv(command[0], command)
    return 0  # unreachable: execv replaces the process


if __name__ == "__main__":
    sys.exit(main(sys.argv))
