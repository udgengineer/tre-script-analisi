#!/usr/bin/env python3
"""
analyze.py - Processa una captura .pcap + ruta .gpx i genera visualitzacions
TRE / Projecte de Xarxes - UdG 2025/26

Ús:
    python3 analyze.py captura.pcap ruta.gpx [--output-dir resultats/]

Sortides (dins output-dir):
    - Mapes HTML interactius (Folium / Leaflet).
    - Gràfiques PNG estàtiques (Matplotlib / Seaborn).
    - resum.md amb les estadístiques principals.

Dependències:
    pip install -r requirements.txt
"""

from __future__ import annotations

import argparse
import sys
import warnings
from datetime import datetime
from pathlib import Path

warnings.filterwarnings("ignore", category=UserWarning)

from wifi_analyzer.charts import (
    plot_aps_per_channel,
    plot_dhcp_hostnames,
    plot_encryption,
    plot_frame_types,
    plot_hidden_ssids,
    plot_mac_randomization,
    plot_mdns_devices,
    plot_mdns_services,
    plot_protocol_distribution,
    plot_rssi_histogram,
    plot_rssi_temporal,
    plot_ssid_probes,
    plot_vendor_aps,
    plot_vendor_clients,
)
from wifi_analyzer.gpx import parse_gpx
from wifi_analyzer.maps import map_aps, map_rssi_heatmap
from wifi_analyzer.merge import merge_gps
from wifi_analyzer.oui import VendorLookup
from wifi_analyzer.pcap import parse_pcap
from wifi_analyzer.report import generate_summary

# Each entry is (function, kind). The kind tells _dispatch which args to
# pass: "df" -> (df, outdir), "df_vendor" -> (df, vendor, outdir),
# "extra" -> (extra, outdir).
CHARTS = [
    (plot_rssi_temporal, "df"),
    (plot_aps_per_channel, "df"),
    (plot_vendor_aps, "df_vendor"),
    (plot_vendor_clients, "df_vendor"),
    (plot_frame_types, "df"),
    (plot_ssid_probes, "df"),
    (plot_rssi_histogram, "df"),
    (plot_mac_randomization, "df"),
    (plot_hidden_ssids, "df"),
    (plot_mdns_services, "extra"),
    (plot_mdns_devices, "extra"),
    (plot_protocol_distribution, "extra"),
    (plot_encryption, "extra"),
    (plot_dhcp_hostnames, "extra"),
]

MAPS = [
    (map_rssi_heatmap, "df"),
    (map_aps, "df_vendor"),
]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Analitza una captura Wi-Fi (.pcap) amb dades GPS (.gpx).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("pcap", help="Fitxer de captura .pcap/.cap")
    p.add_argument("gpx", help="Fitxer de ruta GPS .gpx")
    p.add_argument(
        "--output-dir",
        "-o",
        default=None,
        help="Directori de sortida (per defecte: resultats-YYYYMMDD-HHMMSS/)",
    )
    p.add_argument("--no-maps", action="store_true", help="Salta els mapes HTML")
    p.add_argument("--no-charts", action="store_true", help="Salta les gràfiques PNG")
    return p.parse_args()


def _dispatch(fn, kind: str, df, vendor, extra, outdir) -> None:
    """Call the function with the args its kind expects."""
    if kind == "df":
        fn(df, outdir)
    elif kind == "df_vendor":
        fn(df, vendor, outdir)
    elif kind == "extra":
        fn(extra, outdir)
    else:
        raise ValueError(f"Unknown visualisation kind: {kind!r}")


def main() -> None:
    args = parse_args()

    if args.output_dir:
        outdir = Path(args.output_dir)
    else:
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        outdir = Path(args.pcap).parent / f"resultats-{ts}"
    outdir.mkdir(parents=True, exist_ok=True)

    print(f"\n{'=' * 60}")
    print("  Anàlisi Wi-Fi - TRE / Projecte de Xarxes (UdG)")
    print(f"{'=' * 60}")
    print(f"  PCAP:    {args.pcap}")
    print(f"  GPX:     {args.gpx}")
    print(f"  Sortida: {outdir}")
    print(f"{'=' * 60}\n")

    vendor = VendorLookup()
    vendor.load()

    gps_df = parse_gpx(args.gpx)
    pcap_df, extra = parse_pcap(args.pcap)
    if pcap_df.empty:
        print("\n[ERROR] No s'han extret trames del pcap. Comprova el fitxer.")
        sys.exit(1)

    print()
    pcap_df = merge_gps(pcap_df, gps_df)

    print(f"\n{'─' * 40}")
    print("Generant visualitzacions...")
    print(f"{'─' * 40}\n")

    if not args.no_maps:
        for map_fn, kind in MAPS:
            _dispatch(map_fn, kind, pcap_df, vendor, extra, outdir)

    if not args.no_charts:
        for chart_fn, kind in CHARTS:
            _dispatch(chart_fn, kind, pcap_df, vendor, extra, outdir)

    print()
    generate_summary(pcap_df, gps_df, outdir, extra)

    n_files = sum(1 for _ in outdir.iterdir())
    print(f"\n{'=' * 60}")
    print("   Anàlisi completa!")
    print(f"  Resultats a: {outdir.resolve()}")
    print(f"  Fitxers generats: {n_files}")
    print(f"{'=' * 60}\n")


if __name__ == "__main__":
    main()
