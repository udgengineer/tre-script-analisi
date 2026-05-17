"""Markdown summary report generation."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pandas as pd

from wifi_analyzer.oui import VendorLookup
from wifi_analyzer.stats import ExtraStats


def generate_summary(
    df: pd.DataFrame,
    gps_df: pd.DataFrame,
    outdir: Path,
    extra: ExtraStats,
) -> None:
    """Generate a Markdown summary with key statistics."""
    lines: list[str] = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines.append("# Resum de l'anàlisi Wi-Fi")
    lines.append("")
    lines.append(f"**Data de generació:** {ts}")
    lines.append("")

    lines.append("## Estadístiques generals")
    lines.append("")
    lines.append("| Mètrica | Valor |")
    lines.append("|---|---|")
    lines.append(f"| Total trames | {len(df):,} |")

    if not df.empty:
        duration = (df["time"].max() - df["time"].min()).total_seconds()
        lines.append(
            f"| Durada captura | {int(duration // 60)} min "
            f"{int(duration % 60)} s |"
        )
        lines.append(f"| Trames / segon (mitjana) | {len(df) / max(duration, 1):.1f} |")

    if not gps_df.empty:
        gps_duration = (gps_df["time"].max() - gps_df["time"].min()).total_seconds()
        lines.append(f"| Punts GPS | {len(gps_df):,} |")
        lines.append(
            f"| Durada ruta GPS | {int(gps_duration // 60)} min "
            f"{int(gps_duration % 60)} s |"
        )

    beacons = df[df["type"] == "beacon"]
    unique_aps = beacons["bssid"].nunique() if not beacons.empty else 0
    if not beacons.empty:
        unique_bssids = beacons.drop_duplicates(subset=["bssid"])
        unique_ssids = unique_bssids.loc[unique_bssids["ssid"] != "", "ssid"].nunique()
        hidden_aps = int((unique_bssids["ssid"] == "").sum())
        hidden_pct = (hidden_aps / unique_aps * 100) if unique_aps else 0.0
    else:
        unique_ssids = 0
        hidden_aps = 0
        hidden_pct = 0.0
    lines.append(f"| APs únics (BSSID) | {unique_aps:,} |")
    lines.append(f"| SSIDs únics | {unique_ssids:,} |")
    if unique_aps:
        lines.append(f"| APs amb SSID oculta | {hidden_aps} ({hidden_pct:.1f}%) |")

    probes = df[df["type"] == "probe-req"]
    unique_clients = probes["src"].nunique() if not probes.empty else 0
    lines.append(f"| Dispositius únics (Probe Req) | {unique_clients:,} |")

    rssi_valid = df.dropna(subset=["rssi"])
    if not rssi_valid.empty:
        lines.append(f"| RSSI mitjà | {rssi_valid['rssi'].mean():.1f} dBm |")
        lines.append(f"| RSSI mínim | {rssi_valid['rssi'].min():.0f} dBm |")
        lines.append(f"| RSSI màxim | {rssi_valid['rssi'].max():.0f} dBm |")

    if not probes.empty:
        rand, real = VendorLookup.randomization_stats(probes["src"].unique())
        total_macs = rand + real
        random_pct = (rand / total_macs * 100) if total_macs else 0.0
        lines.append(f"| MACs aleatòries | {random_pct:.1f}% |")

    lines.append("")

    lines.append("## Distribució per tipus de trama")
    lines.append("")
    lines.append("| Tipus | Comptatge | % |")
    lines.append("|---|---|---|")
    for kind, count in df["type"].value_counts().items():
        pct = count / len(df) * 100
        lines.append(f"| {kind} | {count:,} | {pct:.1f}% |")
    lines.append("")

    if not probes.empty:
        probes_with_ssid = probes[probes["ssid"] != ""]
        if not probes_with_ssid.empty:
            lines.append("## Top 10 SSIDs més buscats (Probe Requests)")
            lines.append("")
            lines.append("| SSID | Probe Requests | Dispositius únics |")
            lines.append("|---|---|---|")
            for ssid, grp_size in (
                probes_with_ssid.groupby("ssid")
                .size()
                .sort_values(ascending=False)
                .head(10)
                .items()
            ):
                n_devices = probes_with_ssid[probes_with_ssid["ssid"] == ssid][
                    "src"
                ].nunique()
                lines.append(f"| {ssid} | {grp_size:,} | {n_devices} |")
            lines.append("")

    enc = extra.encryption
    if enc:
        lines.append("## Xifrat dels punts d'accés")
        lines.append("")
        lines.append("| Tipus | APs | % |")
        lines.append("|---|---|---|")
        total_enc = sum(enc.values())
        for k in ["Open", "WEP", "WPA", "WPA2", "WPA3"]:
            if k in enc:
                pct = enc[k] / total_enc * 100
                lines.append(f"| {k} | {enc[k]:,} | {pct:.1f}% |")
        lines.append("")

    if extra.protocols:
        lines.append("## Protocols detectats (trames de dades)")
        lines.append("")
        lines.append("| Protocol | Paquets |")
        lines.append("|---|---|")
        for proto, cnt in extra.protocols.most_common(12):
            lines.append(f"| {proto} | {cnt:,} |")
        lines.append("")

    if extra.dhcp_hostnames:
        lines.append(f"## Noms DHCP ({len(extra.dhcp_hostnames)} únics)")
        lines.append("")
        lines.append("| Hostname | Peticions |")
        lines.append("|---|---|")
        for name, cnt in extra.dhcp_hostnames.most_common(15):
            lines.append(f"| {name} | {cnt:,} |")
        lines.append("")

    if extra.mdns_devices:
        lines.append(f"## Noms de dispositiu mDNS ({len(extra.mdns_devices)} únics)")
        lines.append("")
        lines.append("| Nom del dispositiu | Registres mDNS |")
        lines.append("|---|---|")
        for name, cnt in extra.mdns_devices.most_common(15):
            lines.append(f"| {name} | {cnt:,} |")
        lines.append("")

    lines.append("## Fitxers generats")
    lines.append("")
    for f in sorted(outdir.iterdir()):
        if f.name == "resum.md":
            continue
        size = f.stat().st_size
        if size > 1024 * 1024:
            size_str = f"{size / (1024 * 1024):.1f} MB"
        elif size > 1024:
            size_str = f"{size / 1024:.1f} KB"
        else:
            size_str = f"{size} B"
        lines.append(f"- `{f.name}` ({size_str})")
    lines.append("")

    path = outdir / "resum.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"[resum] {path}")
