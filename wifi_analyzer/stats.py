"""Aggregate stats produced alongside the per-frame DataFrame."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field


@dataclass
class ExtraStats:
    """Protocol-level stats collected during a single PCAP pass."""

    mdns_services: Counter = field(default_factory=Counter)
    mdns_devices: Counter = field(default_factory=Counter)
    protocols: Counter = field(default_factory=Counter)
    encryption: Counter = field(default_factory=Counter)
    dhcp_hostnames: Counter = field(default_factory=Counter)
