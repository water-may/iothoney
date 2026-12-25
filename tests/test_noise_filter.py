"""Unit tests for the Layer 1 scanner noise filter."""

import json
import sys
from pathlib import Path

import pytest

# Pytest's console entry point may place only tests/ on sys.path in this repo.
# Add the repository root so the package import is stable in Conda and CI.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from layer1_perimeter.noise_filter import NoiseFilter, load_scanner_ranges


@pytest.fixture
def tiny_filter_ranges():
    """Return private test CIDRs that cannot match real public traffic."""
    return {
        "shodan": ["203.0.113.0/24"],
        "censys": ["2001:db8:1234::/48"],
    }


def test_tag_mode_marks_known_shodan_source(tiny_filter_ranges):
    """Known scanner IPs are tagged but remain allowed in tag mode."""
    result = NoiseFilter(mode="tag", ranges=tiny_filter_ranges).evaluate("203.0.113.42")

    assert result.action == "tag"
    assert result.scanners == ("shodan",)
    assert result.tags == ("scanner_noise", "scanner_shodan")


def test_drop_mode_marks_known_censys_source(tiny_filter_ranges):
    """Drop mode classifies IPv6 scanner sources for the ingress adapter."""
    result = NoiseFilter(mode="drop", ranges=tiny_filter_ranges).evaluate("2001:db8:1234::9")

    assert result.action == "drop"
    assert result.scanners == ("censys",)
    assert "scanner_censys" in result.tags


def test_unmatched_ip_is_allowed_without_tags(tiny_filter_ranges):
    """Ordinary source IPs do not receive scanner tags or drop decisions."""
    result = NoiseFilter(mode="drop", ranges=tiny_filter_ranges).evaluate("198.51.100.7")

    assert result.action == "allow"
    assert result.scanners == ()
    assert result.tags == ()


def test_bundled_snapshot_contains_known_scanner_ranges():
    """The pinned default snapshot classifies known Shodan and Censys samples."""
    scanner_filter = NoiseFilter()

    assert scanner_filter.evaluate("71.6.135.131").scanners == ("shodan",)
    assert scanner_filter.evaluate("162.142.125.25").scanners == ("censys",)


def test_invalid_mode_and_source_ip_are_rejected(tiny_filter_ranges):
    """Invalid policy or IP input raises rather than silently allowing traffic."""
    with pytest.raises(ValueError, match="mode must"):
        NoiseFilter(mode="ignore", ranges=tiny_filter_ranges)

    with pytest.raises(ValueError):
        NoiseFilter(ranges=tiny_filter_ranges).evaluate("not-an-ip")


def test_invalid_cidr_snapshot_is_rejected(tmp_path):
    """Malformed CIDRs fail during load so a broken feed cannot go unnoticed."""
    path = tmp_path / "ranges.json"
    path.write_text(json.dumps({"cidrs": {"shodan": ["not-a-cidr"]}}), encoding="utf-8")

    with pytest.raises(ValueError, match="does not appear to be an IPv4 or IPv6 network"):
        load_scanner_ranges(path)
