"""Extract human-readable names from network protocols (mDNS, DHCP)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

from scapy.all import DHCP


MDNS_SVC_RE = re.compile(r"_([a-zA-Z0-9_-]+)\._(?:tcp|udp)\.local\.")

# Restricted set: services that reliably carry a real device name in front.
# Used by the analyzer that feeds the privacy chart.
MDNS_DEV_RE = re.compile(
    r"^(.+?)\._(?:companion-link|airplay|raop|rdlink|spotify-connect|googlecast|smb)"
    r"\._(?:tcp|udp)\.local\.$"
)


def iter_dns_names(dns_pkt) -> Iterator[str]:
    """Yield every record name (qname / rrname) in a DNS/mDNS layer."""
    for section, count_attr in (
        ("qd", "qdcount"),
        ("an", "ancount"),
        ("ns", "nscount"),
        ("ar", "arcount"),
    ):
        rrs = getattr(dns_pkt, section, None)
        if rrs is None:
            continue
        n = getattr(dns_pkt, count_attr, 0) or 0
        for i in range(n):
            try:
                rr = rrs[i]
                raw = b""
                if hasattr(rr, "qname") and rr.qname:
                    raw = rr.qname
                elif hasattr(rr, "rrname") and rr.rrname:
                    raw = rr.rrname
                if not raw:
                    continue
                if isinstance(raw, bytes):
                    yield raw.decode("utf-8", errors="replace")
                else:
                    yield str(raw)
            except Exception:
                continue


def mdns_service_tags(raw_names: Iterable[str]) -> Iterator[str]:
    """Yield service tags ('airplay', 'companion-link', ...) found in mDNS records."""
    for name in raw_names:
        m = MDNS_SVC_RE.search(name)
        if m:
            yield m.group(1)


def parse_mdns_device_name(raw_name: str, *, min_len: int = 3) -> str | None:
    """Parse a raw mDNS record into a device name, or None if it doesn't match."""
    m = MDNS_DEV_RE.match(raw_name)
    if not m:
        return None
    dev = m.group(1).strip()
    if "@" in dev:
        dev = dev.split("@", 1)[1].strip()
    if len(dev) > min_len and not dev.startswith("_"):
        return dev
    return None


def dhcp_hostname(pkt) -> str | None:
    """DHCP option 12 (hostname) from a DHCP packet, or None."""
    try:
        for opt in pkt[DHCP].options:
            if isinstance(opt, tuple) and opt[0] == "hostname":
                name = opt[1]
                if isinstance(name, bytes):
                    name = name.decode("utf-8", errors="replace")
                if name and len(name) > 1:
                    return name
    except Exception:
        pass
    return None
