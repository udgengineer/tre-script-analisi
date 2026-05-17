"""Static chart generation using Matplotlib and Seaborn."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

from wifi_analyzer.oui import VendorLookup
from wifi_analyzer.stats import ExtraStats

_DPI = 150

sns.set_theme(
    style="whitegrid",
    context="notebook",
    font_scale=1.05,
    rc={
        "figure.facecolor": "white",
        "axes.facecolor": "white",
        "axes.edgecolor": "#cccccc",
        "grid.color": "#eeeeee",
        "font.size": 11,
        "axes.titlesize": 14,
        "axes.titleweight": "bold",
    },
)


def _save(fig: plt.Figure, path: Path) -> None:
    """Save figure and close."""
    fig.savefig(path, dpi=_DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"[graf] {path}")


def _plot_horizontal_bar(
    labels: list[str],
    values: list,
    *,
    palette: str,
    xlabel: str,
    title: str,
    outdir: Path,
    filename: str,
    figsize_w: float = 10,
    row_h: float = 0.45,
    min_h: float = 4,
    xscale: str | None = None,
) -> None:
    """Reusable horizontal bar chart."""
    fig, ax = plt.subplots(figsize=(figsize_w, max(min_h, len(labels) * row_h)))
    colors = sns.color_palette(palette, len(labels))
    ax.barh(labels[::-1], values[::-1], color=colors[::-1], edgecolor="white")
    if xscale:
        ax.set_xscale(xscale)
    else:
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel(xlabel)
    ax.set_title(title)
    _save(fig, outdir / filename)


def _plot_pie(
    sizes: list[int],
    labels: list[str],
    colors: list[str],
    title: str,
    outdir: Path,
    filename: str,
) -> None:
    """Reusable pie chart."""
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.pie(
        sizes,
        labels=labels,
        autopct="%1.1f%%",
        colors=colors,
        textprops={"fontsize": 11},
        startangle=90,
        wedgeprops={"edgecolor": "white", "linewidth": 1.5},
    )
    ax.set_title(title)
    _save(fig, outdir / filename)


def _plot_top_counter(
    counter: Counter,
    *,
    n: int,
    palette: str,
    xlabel: str,
    title: str,
    filename: str,
    outdir: Path,
    label_map: dict[str, str] | None = None,
    **bar_kwargs,
) -> None:
    """Top-N items of a Counter as a horizontal bar chart."""
    if not counter:
        return
    top = counter.most_common(n)
    labels = [(label_map or {}).get(k, k) for k, _ in top]
    values = [v for _, v in top]
    _plot_horizontal_bar(
        labels,
        values,
        palette=palette,
        xlabel=xlabel,
        title=title,
        outdir=outdir,
        filename=filename,
        **bar_kwargs,
    )


def plot_rssi_temporal(df: pd.DataFrame, outdir: Path) -> None:
    """Mean RSSI over time with ±1 std band and quality reference lines."""
    valid = df.dropna(subset=["rssi"]).sort_values("time").copy()
    if valid.empty:
        return

    valid["time_bin"] = (valid["timestamp"] // 5 * 5).astype(int)
    grouped = (
        valid.groupby("time_bin")["rssi"].agg(["mean", "std"]).reset_index()
    )
    grouped["datetime"] = pd.to_datetime(
        grouped["time_bin"], unit="s", utc=True
    )

    fig, ax = plt.subplots(figsize=(14, 5))

    ax.fill_between(
        grouped["datetime"],
        grouped["mean"] - grouped["std"].fillna(0),
        grouped["mean"] + grouped["std"].fillna(0),
        alpha=0.25,
        color="#4C72B0",
        label="± 1 std",
    )
    ax.plot(
        grouped["datetime"],
        grouped["mean"],
        color="#4C72B0",
        linewidth=1.8,
        label="RSSI mitjà",
    )

    for level, label, color in [
        (-30, "Excel·lent", "#2ca02c"),
        (-50, "Bona", "#ff7f0e"),
        (-70, "Feble", "#d62728"),
    ]:
        ax.axhline(level, color=color, linestyle="--", alpha=0.5, linewidth=0.8)
        ax.text(
            grouped["datetime"].iloc[0],
            level + 1,
            label,
            fontsize=8,
            color=color,
            alpha=0.8,
        )

    ax.set_xlabel("Temps")
    ax.set_ylabel("RSSI (dBm)")
    ax.set_title("Evolució del senyal Wi-Fi al llarg del recorregut")
    ax.legend(loc="lower right")
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
    fig.autofmt_xdate()
    _save(fig, outdir / "grafica_rssi_temporal.png")


def plot_aps_per_channel(df: pd.DataFrame, outdir: Path) -> None:
    """Unique APs per Wi-Fi channel - measures channel crowding.

    Different angle from a frame-count view: a single noisy AP can blow
    up the frame count but it's still just one slot on the channel.
    """
    beacons = df[(df["type"] == "beacon") & df["bssid"].notna() & df["channel"].notna()]
    if beacons.empty:
        return

    aps_per_ch = (
        beacons.groupby(beacons["channel"].astype(int))["bssid"]
        .nunique()
        .sort_index()
    )

    fig, ax = plt.subplots(figsize=(12, 5))
    colors = ["#4C72B0" if ch <= 14 else "#9B59B6" for ch in aps_per_ch.index]
    ax.bar(
        aps_per_ch.index.astype(str),
        aps_per_ch.values,
        color=colors,
        edgecolor="white",
        linewidth=0.5,
    )
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel("Canal")
    ax.set_ylabel("APs únics (BSSID)")
    ax.set_title("Saturació de l'espectre: APs únics per canal")

    legend_elements = [
        Patch(facecolor="#4C72B0", label="2,4 GHz"),
        Patch(facecolor="#9B59B6", label="5 GHz"),
    ]
    ax.legend(handles=legend_elements, loc="upper right")
    _save(fig, outdir / "grafica_aps_per_canal.png")


def _plot_top_vendors(
    df: pd.DataFrame,
    vendor: VendorLookup,
    *,
    frame_type: str,
    mac_col: str,
    palette: str,
    xlabel: str,
    title: str,
    filename: str,
    outdir: Path,
) -> None:
    """Top-N vendors from unique MACs of a given frame type."""
    sub = df[df["type"] == frame_type].dropna(subset=[mac_col])
    if sub.empty:
        return
    unique = sub.drop_duplicates(subset=[mac_col]).copy()
    unique["vendor"] = unique[mac_col].apply(vendor.lookup)
    top = unique["vendor"].value_counts().head(12)
    _plot_horizontal_bar(
        top.index.tolist(),
        top.values.tolist(),
        palette=palette,
        xlabel=xlabel,
        title=title,
        outdir=outdir,
        filename=filename,
    )


def plot_vendor_aps(df: pd.DataFrame, vendor: VendorLookup, outdir: Path) -> None:
    """Top AP vendors by unique BSSID count."""
    _plot_top_vendors(
        df,
        vendor,
        frame_type="beacon",
        mac_col="bssid",
        palette="viridis",
        xlabel="Nombre d'APs únics",
        title="Top fabricants - Punts d'accés",
        filename="grafica_fabricants_aps.png",
        outdir=outdir,
    )


def plot_vendor_clients(df: pd.DataFrame, vendor: VendorLookup, outdir: Path) -> None:
    """Top client device vendors from Probe Requests."""
    _plot_top_vendors(
        df,
        vendor,
        frame_type="probe-req",
        mac_col="src",
        palette="magma",
        xlabel="Nombre de dispositius únics",
        title="Top fabricants - Dispositius client",
        filename="grafica_fabricants_clients.png",
        outdir=outdir,
    )


def plot_mac_randomization(df: pd.DataFrame, outdir: Path) -> None:
    """Pie chart of randomized vs real MACs among unique devices."""
    probes = df[df["type"] == "probe-req"].dropna(subset=["src"])
    if probes.empty:
        return
    rand, real = VendorLookup.randomization_stats(probes["src"].unique())
    _plot_pie(
        [rand, real],
        [f"Aleatòria\n({rand})", f"Real\n({real})"],
        ["#e74c3c", "#3498db"],
        "MACs aleatòries vs reals (dispositius únics)",
        outdir,
        "grafica_mac_random.png",
    )


def plot_hidden_ssids(df: pd.DataFrame, outdir: Path) -> None:
    """Pie chart of hidden vs visible SSIDs from beacons."""
    beacons = df[df["type"] == "beacon"].dropna(subset=["bssid"])
    if beacons.empty:
        return
    unique_aps = beacons.drop_duplicates(subset=["bssid"])
    hidden = int((unique_aps["ssid"] == "").sum())
    visible = len(unique_aps) - hidden
    if hidden + visible == 0:
        return
    _plot_pie(
        [visible, hidden],
        [f"SSID visible\n({visible})", f"SSID oculta\n({hidden})"],
        ["#3498db", "#e74c3c"],
        "Punts d'accés amb SSID oculta vs visible",
        outdir,
        "grafica_ssids_ocultes.png",
    )


def plot_frame_types(df: pd.DataFrame, outdir: Path) -> None:
    """Bar chart of frame type distribution."""
    if df.empty:
        return

    labels_map = {
        "beacon": "Beacons",
        "probe-req": "Probe Request",
        "probe-resp": "Probe Response",
        "data": "Data",
        "ctrl": "Control",
        "mgmt-other": "Mgmt (altres)",
        "other": "Altres",
    }
    type_counts = df["type"].value_counts()
    labels = [labels_map.get(t, t) for t in type_counts.index]
    values = type_counts.values

    fig, ax = plt.subplots(figsize=(10, 5))
    colors = sns.color_palette("Set2", len(labels))
    ax.bar(labels, values, color=colors, edgecolor="white")
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_ylabel("Nombre de trames")
    ax.set_title("Distribució per tipus de trama")
    plt.setp(ax.xaxis.get_majorticklabels(), rotation=20, ha="right")
    _save(fig, outdir / "grafica_tipus_trames.png")


def plot_ssid_probes(df: pd.DataFrame, outdir: Path) -> None:
    """Top SSIDs searched via Probe Requests."""
    probes = df[(df["type"] == "probe-req") & (df["ssid"] != "")]
    if probes.empty:
        return
    top = probes["ssid"].value_counts().head(15)
    _plot_horizontal_bar(
        top.index.tolist(),
        top.values.tolist(),
        palette="rocket_r",
        xlabel="Nombre de Probe Requests",
        title="SSIDs més buscats pels dispositius (Probe Requests)",
        outdir=outdir,
        filename="grafica_ssids_probes.png",
    )


def plot_rssi_histogram(df: pd.DataFrame, outdir: Path) -> None:
    """Histogram of RSSI values with signal quality zones."""
    valid = df.dropna(subset=["rssi"])
    if valid.empty:
        return

    fig, ax = plt.subplots(figsize=(10, 5))

    zones = [
        (-100, -80, "#ffcccc", "Molt feble"),
        (-80, -67, "#ffe0b2", "Feble"),
        (-67, -50, "#fff9c4", "Acceptable"),
        (-50, -20, "#c8e6c9", "Bona/Excel·lent"),
    ]
    for lo, hi, color, label in zones:
        ax.axvspan(lo, hi, alpha=0.25, color=color, label=label)

    bins = np.arange(-100, -10, 2)
    ax.hist(
        valid["rssi"],
        bins=bins,
        color="#4C72B0",
        edgecolor="white",
        alpha=0.85,
        zorder=3,
    )

    ax.set_xlabel("RSSI (dBm)")
    ax.set_ylabel("Nombre de trames")
    ax.set_title("Distribució de potència del senyal (RSSI)")
    ax.legend(loc="upper left", fontsize=9)
    _save(fig, outdir / "grafica_rssi_histograma.png")


_MDNS_FRIENDLY = {
    "companion-link": "Apple Companion",
    "airplay": "AirPlay",
    "raop": "AirPlay Audio (RAOP)",
    "spotify-connect": "Spotify Connect",
    "googlecast": "Google Cast",
    "rdlink": "Apple Remote Desktop",
    "smb": "SMB (fitxers compartits)",
    "rfb": "VNC (escriptori remot)",
    "ipp": "Impressora (IPP)",
    "ipps": "Impressora (IPPS)",
    "uscans": "Escàner USB",
    "uscan": "Escàner USB",
}


def plot_mdns_services(extra: ExtraStats, outdir: Path) -> None:
    """Top mDNS service types discovered on the network."""
    _plot_top_counter(
        extra.mdns_services,
        n=15,
        palette="husl",
        xlabel="Nombre de registres mDNS",
        title="Serveis descoberts a la xarxa (mDNS)",
        filename="grafica_serveis_mdns.png",
        outdir=outdir,
        label_map=_MDNS_FRIENDLY,
    )


def plot_mdns_devices(extra: ExtraStats, outdir: Path) -> None:
    """Device names leaked via mDNS - privacy analysis."""
    _plot_top_counter(
        extra.mdns_devices,
        n=20,
        palette="flare",
        xlabel="Nombre de paquets mDNS",
        title="Noms de dispositiu exposats via mDNS (privacitat)",
        filename="grafica_noms_mdns.png",
        outdir=outdir,
        figsize_w=12,
        row_h=0.4,
        min_h=5,
    )


def plot_protocol_distribution(extra: ExtraStats, outdir: Path) -> None:
    """Distribution of network protocols detected in data frames."""
    _plot_top_counter(
        extra.protocols,
        n=12,
        palette="tab10",
        xlabel="Nombre de paquets (escala log)",
        title="Protocols de xarxa detectats (trames de dades)",
        filename="grafica_protocols.png",
        outdir=outdir,
        xscale="log",
    )


def plot_encryption(extra: ExtraStats, outdir: Path) -> None:
    """Bar chart of encryption types across unique APs."""
    enc = extra.encryption
    if not enc:
        return

    order = ["Open", "WEP", "WPA", "WPA2", "WPA3"]
    color_map = {
        "Open": "#e74c3c",
        "WEP": "#e67e22",
        "WPA": "#f1c40f",
        "WPA2": "#3498db",
        "WPA3": "#2ecc71",
    }
    labels = [k for k in order if k in enc]
    values = [enc[k] for k in labels]
    colors = [color_map.get(k, "#95a5a6") for k in labels]

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.bar(labels, values, color=colors, edgecolor="white", linewidth=0.8)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_ylabel("Nombre d'APs únics")
    ax.set_title("Tipus de xifrat dels punts d'accés")
    _save(fig, outdir / "grafica_xifrat.png")


def plot_dhcp_hostnames(extra: ExtraStats, outdir: Path) -> None:
    """Device hostnames leaked via DHCP requests."""
    _plot_top_counter(
        extra.dhcp_hostnames,
        n=20,
        palette="rocket",
        xlabel="Peticions DHCP",
        title="Noms de dispositiu exposats via DHCP (privacitat)",
        filename="grafica_noms_dhcp.png",
        outdir=outdir,
        figsize_w=12,
        row_h=0.4,
        min_h=5,
    )
