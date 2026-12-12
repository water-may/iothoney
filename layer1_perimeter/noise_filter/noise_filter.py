"""Classify known Shodan and Censys scanner source addresses.

The module is independent of Flask, Nginx, Docker, and third-party packages.
Call :class:`NoiseFilter` from an ingress adapter or use its CLI to classify a
single address. The bundled CIDR snapshot is pinned in ``scanner_cidrs.json``;
operators can supply a newer JSON file with ``--ranges``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Mapping

DEFAULT_RANGES_PATH = Path(__file__).with_name("scanner_cidrs.json")


@dataclass(frozen=True)
class FilterDecision:
    """Represent a scanner classification and the configured disposition."""

    source_ip: str
    scanners: tuple[str, ...]
    action: str
    tags: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this decision."""
        result = asdict(self)
        result["scanners"] = list(self.scanners)
        result["tags"] = list(self.tags)
        return result


class NoiseFilter:
    """Match source IPs against scanner CIDRs and tag or drop matches."""

    def __init__(
        self,
        mode: str = "tag",
        ranges: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        """Build the filter from a mode and optional per-scanner CIDR lists.

        ``mode`` is either ``tag`` (classify but allow) or ``drop`` (mark as
        dropped). When ``ranges`` is omitted, the pinned bundled snapshot is
        loaded. Injecting ranges makes the matcher easy to unit test and allows
        operators to use an updated feed without changing the code.
        """
        if mode not in {"tag", "drop"}:
            raise ValueError("mode must be 'tag' or 'drop'")
        self.mode = mode
        source_ranges = ranges if ranges is not None else load_scanner_ranges()
        self._networks: dict[str, tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]] = {}
        for scanner, cidrs in source_ranges.items():
            normalized_name = scanner.strip().lower()
            if not normalized_name:
                raise ValueError("scanner names must not be empty")
            try:
                self._networks[normalized_name] = tuple(
                    ipaddress.ip_network(cidr, strict=False) for cidr in cidrs
                )
            except ValueError as error:
                raise ValueError(f"invalid CIDR for {normalized_name}: {error}") from error

    def evaluate(self, source_ip: str) -> FilterDecision:
        """Classify ``source_ip`` and apply the configured tag/drop mode.

        Invalid IP strings raise ``ValueError`` rather than being silently
        treated as ordinary traffic.
        """
        address = ipaddress.ip_address(source_ip)
        matches = tuple(
            scanner
            for scanner, networks in self._networks.items()
            if any(address.version == network.version and address in network for network in networks)
        )
        if not matches:
            return FilterDecision(address.compressed, (), "allow", ())

        tags = ("scanner_noise", *(f"scanner_{scanner}" for scanner in matches))
        return FilterDecision(address.compressed, matches, self.mode, tags)


def load_scanner_ranges(path: str | Path = DEFAULT_RANGES_PATH) -> dict[str, list[str]]:
    """Load and validate a JSON scanner-CIDR snapshot from ``path``."""
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"could not load scanner ranges from {source}: {error}") from error

    cidrs = data.get("cidrs") if isinstance(data, dict) else None
    if not isinstance(cidrs, dict) or not cidrs:
        raise ValueError(f"scanner range file has no non-empty 'cidrs' mapping: {source}")

    validated: dict[str, list[str]] = {}
    for scanner, entries in cidrs.items():
        if not isinstance(scanner, str) or not isinstance(entries, list):
            raise ValueError(f"invalid scanner range entry in {source}")
        # Validate here as well, so a bad snapshot fails during startup.
        validated[scanner] = [str(ipaddress.ip_network(entry, strict=False)) for entry in entries]
    return validated


def parse_args() -> argparse.Namespace:
    """Parse the one-address classifier CLI options."""
    parser = argparse.ArgumentParser(description="Classify known scanner source IPs")
    parser.add_argument("source_ip", help="source IPv4 or IPv6 address")
    parser.add_argument(
        "--mode",
        choices=("tag", "drop"),
        default=os.environ.get("NOISE_FILTER_MODE", "tag"),
        help="tag scanner traffic or mark it for dropping (default: tag)",
    )
    parser.add_argument(
        "--ranges",
        default=str(DEFAULT_RANGES_PATH),
        help="JSON file containing the scanner CIDR lists",
    )
    return parser.parse_args()


def main() -> int:
    """Run the CLI and print one JSON decision to standard output."""
    args = parse_args()
    try:
        ranges = load_scanner_ranges(args.ranges)
        decision = NoiseFilter(mode=args.mode, ranges=ranges).evaluate(args.source_ip)
    except ValueError as error:
        print(json.dumps({"error": str(error)}))
        return 2
    print(json.dumps(decision.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
