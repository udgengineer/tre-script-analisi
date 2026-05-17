"""Read a pcap once and pull out everything we need: per-frame 802.11 info
and aggregate protocol stats."""

from __future__ import annotations

from collections import Counter

import pandas as pd
from scapy.all import (
    DHCP,
    DNS,
    UDP,
    Dot11,
    PcapReader,
    RadioTap,
)

from wifi_analyzer import names
from wifi_analyzer.frames import (
    classify_frame,
    extract_channel,
    extract_encryption,
    extract_ssid,
)
from wifi_analyzer.stats import ExtraStats

_UDP_PROTO_MAP = {
    5353: "mDNS",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    5355: "LLMNR",
    1900: "SSDP/UPnP",
    67: "DHCP",
    68: "DHCP",
    546: "DHCPv6",
    547: "DHCPv6",
    57621: "Spotify P2P",
    17500: "Dropbox LAN",
    3702: "WS-Discovery",
    54915: "Teamviewer",
}


def _classify_udp(sport: int, dport: int) -> str:
    """Map a UDP port pair to a protocol label."""
    return _UDP_PROTO_MAP.get(sport) or _UDP_PROTO_MAP.get(dport) or "Altres UDP"


class PcapAnalyzer:
    """Single-pass 802.11 + protocol extractor.

    Feed each scapy packet to ``feed()`` and then call ``result()`` to
    get the per-frame DataFrame and the aggregate ExtraStats.
    """

    def __init__(self) -> None:
        self.records: list[dict] = []
        self.errors: int = 0
        self._encryption_per_bssid: dict[str, str] = {}
        self._mdns_raw: Counter = Counter()
        self.extra = ExtraStats()

    def feed(self, pkt) -> None:
        if not pkt.haslayer(Dot11):
            return
        try:
            self._handle_dot11(pkt)
        except Exception:
            self.errors += 1

    def result(self) -> tuple[pd.DataFrame, ExtraStats]:
        df = pd.DataFrame(self.records)
        if not df.empty:
            df["time"] = pd.to_datetime(df["timestamp"], unit="s", utc=True)

        for raw, cnt in self._mdns_raw.items():
            dev = names.parse_mdns_device_name(raw)
            if dev is not None:
                self.extra.mdns_devices[dev] += cnt

        self.extra.encryption = Counter(self._encryption_per_bssid.values())
        return df, self.extra

    def _handle_dot11(self, pkt) -> None:
        ts = float(pkt.time)
        rssi = self._read_rssi(pkt)
        dot11 = pkt[Dot11]
        kind = classify_frame(pkt)

        ssid = ""
        channel: int | None = None
        if kind in ("beacon", "probe-req", "probe-resp"):
            ssid = extract_ssid(pkt)
            channel = extract_channel(pkt)

        if kind == "beacon":
            self._record_encryption(pkt, dot11.addr3)

        if dot11.type == 2:
            self._handle_data_frame(pkt)

        self.records.append(
            {
                "timestamp": ts,
                "rssi": rssi,
                "type": kind,
                "frame_type": dot11.type,
                "frame_subtype": dot11.subtype,
                "src": dot11.addr2,
                "dst": dot11.addr1,
                "bssid": getattr(dot11, "addr3", None),
                "ssid": ssid,
                "channel": channel,
            }
        )

    @staticmethod
    def _read_rssi(pkt) -> int | None:
        try:
            return int(pkt[RadioTap].dBm_AntSignal)
        except Exception:
            return None

    def _record_encryption(self, pkt, bssid: str | None) -> None:
        if bssid and bssid not in self._encryption_per_bssid:
            self._encryption_per_bssid[bssid] = extract_encryption(pkt)

    def _handle_data_frame(self, pkt) -> None:
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            proto = _classify_udp(udp.sport, udp.dport)
            self.extra.protocols[proto] += 1
            if proto == "mDNS" and pkt.haslayer(DNS):
                self._collect_mdns(pkt[DNS])
        if pkt.haslayer(DHCP):
            host = names.dhcp_hostname(pkt)
            if host:
                self.extra.dhcp_hostnames[host] += 1

    def _collect_mdns(self, dns_pkt) -> None:
        raw_names = list(names.iter_dns_names(dns_pkt))
        for raw in raw_names:
            self._mdns_raw[raw] += 1
        for svc in names.mdns_service_tags(raw_names):
            self.extra.mdns_services[svc] += 1


def parse_pcap(pcap_path: str) -> tuple[pd.DataFrame, ExtraStats]:
    """Read a PCAP and extract 802.11 info + protocol data in a single pass."""
    analyzer = PcapAnalyzer()
    count = 0

    print(f"[pcap] Llegint {pcap_path}...")
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            count += 1
            if count % 50_000 == 0:
                print(f"[pcap] {count:,} trames processades...")
            analyzer.feed(pkt)

    df, extra = analyzer.result()

    print(
        f"[pcap] {count:,} trames llegides, {len(df):,} rellevants, "
        f"{analyzer.errors} errors"
    )

    if not df.empty:
        print(f"[pcap] Rang temporal: {df['time'].iloc[0]} → {df['time'].iloc[-1]}")

    n_aps_with_enc = sum(extra.encryption.values())
    print(
        f"[pcap] {sum(extra.protocols.values()):,} paquets UDP classificats, "
        f"{n_aps_with_enc} APs amb xifrat detectat"
    )
    print(
        f"[pcap] noms exposats: "
        f"mDNS={len(extra.mdns_devices)}, DHCP={len(extra.dhcp_hostnames)}"
    )
    return df, extra
