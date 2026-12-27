"""Config loader for the honeypot orchestrator.

Reads ``config.yaml``, validates it and exposes the ``Honeypot_Config``
entity with the exact field names required by AGENTS.md:

*   ``container_count``
*   ``logging_level``
*   ``active_services``

The loader is deliberately dependency-free (no PyYAML) so it can run inside
the distroless-ish honeypot images and in the CI unit tests without extra
packages.  It supports the small YAML subset the config file uses: scalar
values, lists of scalars and lists of mappings.

Run with::

    python3 config_loader.py --config config.yaml --print
"""

from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: Valid values for the ``logging_level`` field of the Honeypot_Config entity.
VALID_LOGGING_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

#: Field names of the Honeypot_Config entity, in the order AGENTS.md lists
#: them.  They are used verbatim as JSON keys.
CONFIG_FIELDS = ("container_count", "logging_level", "active_services")


class ConfigError(ValueError):
    """Raised when the honeypot configuration is missing or inconsistent."""


@dataclass
class HoneypotConfig:
    """The ``Honeypot_Config`` entity plus the operational extras.

    The three fields named in AGENTS.md (``container_count``,
    ``logging_level``, ``active_services``) are the canonical ones; the
    remaining attributes drive the reset loop and the ELK output.
    """

    container_count: int
    logging_level: str
    active_services: list[str]
    reset_services: list[str] = field(default_factory=list)
    reset_interval: int = 900
    exposed_ports: list[int] = field(default_factory=list)
    simulated_services: list[dict[str, Any]] = field(default_factory=list)

    def to_entity(self) -> dict[str, Any]:
        """Return the entity as a plain dict using the canonical field names."""
        entity: dict[str, Any] = {
            "container_count": self.container_count,
            "logging_level": self.logging_level,
            "active_services": list(self.active_services),
            "reset_services": list(self.reset_services),
            "reset_interval": self.reset_interval,
            "exposed_ports": list(self.exposed_ports),
            "simulated_services": list(self.simulated_services),
        }
        return entity

    def validate(self) -> None:
        """Check the configuration for internal consistency.

        Raises ``ConfigError`` when the number of declared containers does not
        match the number of active services, when the logging level is
        unknown, or when the reset interval is not positive.
        """
        if self.container_count < 0:
            raise ConfigError("container_count must not be negative")
        if self.logging_level not in VALID_LOGGING_LEVELS:
            raise ConfigError(
                f"logging_level must be one of {VALID_LOGGING_LEVELS}, got {self.logging_level!r}"
            )
        if len(self.active_services) != self.container_count:
            raise ConfigError(
                f"container_count ({self.container_count}) does not match "
                f"the number of active_services ({len(self.active_services)})"
            )
        if self.reset_interval <= 0:
            raise ConfigError("reset_interval must be a positive number of seconds")


def _strip_comment(line: str) -> str:
    """Remove a trailing YAML comment from a line, respecting quotes."""
    result: list[str] = []
    quote: str | None = None
    for index, char in enumerate(line):
        if char in ("'", '"'):
            if quote is None:
                quote = char
            elif quote == char:
                quote = None
        elif char == "#" and quote is None and (index == 0 or line[index - 1] in " \t"):
            break
        result.append(char)
    return "".join(result).rstrip()


def _parse_scalar(value: str) -> Any:
    """Convert a YAML scalar into a Python value."""
    value = value.strip()
    if not value:
        return ""
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value.lower() in ("true", "yes"):
        return True
    if value.lower() in ("false", "no"):
        return False
    if value in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    if re.fullmatch(r"-?\d+\.\d+", value):
        return float(value)
    return value


def parse_yaml(text: str) -> dict[str, Any]:
    """Parse the small YAML subset used by the honeypot configuration.

    Supported constructs are top-level scalar keys, lists of scalars and
    lists of mappings (indented by two spaces).  Anything else raises
    ``ConfigError`` instead of being silently ignored.
    """
    result: dict[str, Any] = {}
    current_key: str | None = None
    current_list: list[Any] | None = None
    current_item: dict[str, Any] | None = None

    for raw_line in text.splitlines():
        line = _strip_comment(raw_line)
        if not line.strip():
            continue

        indented = line.startswith(" ") or line.startswith("\t")
        stripped = line.strip()

        if not indented:
            if ":" not in stripped:
                raise ConfigError(f"cannot parse line: {raw_line!r}")
            key, _, value = stripped.partition(":")
            key = key.strip()
            value = value.strip()
            current_key = key
            current_item = None
            if value == "":
                current_list = []
                result[key] = current_list
            else:
                result[key] = _parse_scalar(value)
                current_list = None
            continue

        if stripped.startswith("- "):
            if current_list is None:
                raise ConfigError(f"list item outside of a list: {raw_line!r}")
            item_value = stripped[2:].strip()
            if ":" in item_value and not item_value.startswith(('"', "'")):
                sub_key, _, sub_value = item_value.partition(":")
                current_item = {sub_key.strip(): _parse_scalar(sub_value)}
                current_list.append(current_item)
            else:
                current_list.append(_parse_scalar(item_value))
                current_item = None
            continue

        if current_item is not None and ":" in stripped:
            sub_key, _, sub_value = stripped.partition(":")
            current_item[sub_key.strip()] = _parse_scalar(sub_value)
            continue

        raise ConfigError(f"cannot parse line: {raw_line!r}")

    return result


def load_config(path: str | Path) -> HoneypotConfig:
    """Load and validate the honeypot configuration from a YAML file."""
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"configuration file not found: {config_path}")

    raw = parse_yaml(config_path.read_text(encoding="utf-8"))

    for field_name in CONFIG_FIELDS:
        if field_name not in raw:
            raise ConfigError(f"missing required field: {field_name}")

    services = raw["active_services"]
    if not isinstance(services, list) or not services:
        raise ConfigError("active_services must be a non-empty list")

    container_count = raw["container_count"]
    if not isinstance(container_count, int):
        raise ConfigError("container_count must be an integer")

    config = HoneypotConfig(
        container_count=container_count,
        logging_level=str(raw["logging_level"]),
        active_services=[str(service) for service in services],
        reset_services=[str(name) for name in raw.get("reset_services", [])],
        reset_interval=int(raw.get("reset_interval", 900)),
        exposed_ports=[int(port) for port in raw.get("exposed_ports", [])],
        simulated_services=list(raw.get("simulated_services", [])),
    )
    config.validate()
    return config


def write_config_log(config: HoneypotConfig, log_path: str | Path) -> None:
    """Append the current configuration to the orchestrator's JSONL log.

    The ELK pipeline reads this file to keep the ``Honeypot_Config`` entity
    up to date.
    """
    from datetime import datetime, timezone

    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    record = config.to_entity()
    record["timestamp"] = datetime.now(timezone.utc).isoformat()
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def parse_args() -> argparse.Namespace:
    """Parse the command line arguments of the config loader."""
    parser = argparse.ArgumentParser(description="Honeypot orchestrator config loader")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).with_name("config.yaml")),
        help="path of the honeypot configuration file",
    )
    parser.add_argument("--print", action="store_true", help="print the entity as JSON")
    parser.add_argument(
        "--log",
        default=os.environ.get("ORCHESTRATOR_LOG", "/logs/orchestrator/config.jsonl"),
        help="path of the orchestrator JSONL log",
    )
    return parser.parse_args()


def main() -> int:
    """Load the configuration and optionally print or log it."""
    args = parse_args()
    try:
        config = load_config(args.config)
    except ConfigError as error:
        print(f"config error: {error}")
        return 1

    write_config_log(config, args.log)

    if args.print:
        print(json.dumps(config.to_entity(), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
