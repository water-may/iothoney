"""Periodic reset loop for the honeypot containers.

Long-running honeypot sessions accumulate state: half-finished downloads,
stale TTY logs and leaked file handles.  This script restarts the containers
listed under ``reset_dienste`` in the honeypot configuration every
``reset_interval`` seconds, so each container starts from a clean slate
while the log volumes on the host keep growing uninterrupted.

The reset is performed through the Docker CLI (``docker restart``), which
keeps the script independent of the Docker Python SDK.  When the Docker
socket is not reachable the loop logs the failure and continues instead of
crashing, so the orchestrator stays up.

Run with::

    python3 reset_loop.py --config config.yaml
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

try:  # pragma: no cover - import guard for direct execution
    from config_loader import ConfigError, HoneypotConfig, load_config, write_config_log
except ImportError:  # pragma: no cover
    from .config_loader import ConfigError, HoneypotConfig, load_config, write_config_log  # type: ignore[no-redef]


def utc_now() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def restart_container(name: str, docker_binary: str = "docker", timeout: int = 60) -> tuple[bool, str]:
    """Restart one container by name.

    Returns a tuple of ``(success, message)``; a failure is reported rather
    than raised so the reset loop can continue with the next container.
    """
    try:
        completed = subprocess.run(
            [docker_binary, "restart", name],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return False, f"{docker_binary} binary not found"
    except subprocess.TimeoutExpired:
        return False, f"timeout while restarting {name}"

    if completed.returncode == 0:
        return True, f"{name} restarted"
    return False, (completed.stderr or completed.stdout).strip()


def reset_once(config: HoneypotConfig, log_path: Path, docker_binary: str = "docker") -> list[dict[str, object]]:
    """Restart every service listed in ``reset_dienste`` once.

    Each attempt is written to the orchestrator's JSONL log so the ELK
    pipeline can show when a honeypot was recycled.
    """
    results: list[dict[str, object]] = []
    for name in config.reset_dienste:
        success, message = restart_container(name, docker_binary=docker_binary)
        record: dict[str, object] = {
            "Zeitstempel": utc_now(),
            "Angriffskategorie": "orchestrator_reset",
            "Dienst": name,
            "Ergebnis": "erfolgreich" if success else "fehlgeschlagen",
            "Meldung": message,
        }
        results.append(record)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return results


def run_loop(config: HoneypotConfig, log_path: Path, docker_binary: str = "docker") -> None:
    """Run the reset loop forever, sleeping between rounds."""
    print(
        f"[orchestrator] resetting {config.reset_dienste} every {config.reset_interval}s",
        flush=True,
    )
    while True:
        reset_once(config, log_path, docker_binary=docker_binary)
        time.sleep(config.reset_interval)


def parse_args() -> argparse.Namespace:
    """Parse the command line arguments of the reset loop."""
    parser = argparse.ArgumentParser(description="Periodic honeypot container reset")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).with_name("config.yaml")),
        help="path of the honeypot configuration file",
    )
    parser.add_argument(
        "--log",
        default="/logs/orchestrator/reset.jsonl",
        help="path of the orchestrator JSONL log",
    )
    parser.add_argument("--docker", default="docker", help="path of the docker binary")
    parser.add_argument(
        "--once",
        action="store_true",
        help="perform a single reset round and exit instead of looping",
    )
    return parser.parse_args()


def main() -> int:
    """Load the configuration and start the reset loop."""
    args = parse_args()
    log_path = Path(args.log)

    try:
        config = load_config(args.config)
    except ConfigError as error:
        print(f"config error: {error}")
        return 1

    write_config_log(config, log_path)

    if args.once:
        for record in reset_once(config, log_path, docker_binary=args.docker):
            print(json.dumps(record, ensure_ascii=False))
        return 0

    try:
        run_loop(config, log_path, docker_binary=args.docker)
    except KeyboardInterrupt:
        print("[orchestrator] stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
