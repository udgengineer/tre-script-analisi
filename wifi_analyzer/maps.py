"""Interactive map generation using Folium."""

from __future__ import annotations

from pathlib import Path

import folium
import folium.plugins as folium_plugins
import numpy as np
import pandas as pd
from branca.colormap import LinearColormap

from wifi_analyzer.oui import VendorLookup

_TILE_LAYERS = (
    {
        "tiles": "https://mt1.google.com/vt/lyrs=s&x={x}&y={y}&z={z}",
        "attr": "Google",
        "name": "Google Satellite",
        "max_native_zoom": 22,
        "max_zoom": 22,
    },
    {
        "tiles": "https://mt1.google.com/vt/lyrs=y&x={x}&y={y}&z={z}",
        "attr": "Google",
        "name": "Google Hybrid",
        "max_native_zoom": 22,
        "max_zoom": 22,
    },
    {
        "tiles": (
            "https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/"
            "MapServer/tile/{z}/{y}/{x}"
        ),
        "attr": "Esri",
        "name": "Esri Satellite",
        "max_native_zoom": 19,
        "max_zoom": 22,
    },
)


def _add_tile_layers(m: folium.Map) -> None:
    for cfg in _TILE_LAYERS:
        folium.TileLayer(overlay=False, **cfg).add_to(m)


def _map_center(df: pd.DataFrame) -> tuple[float, float]:
    """Mean point of the valid GPS rows, or a campus fallback if there's none."""
    valid = df.dropna(subset=["lat", "lon"])
    if valid.empty:
        return (41.9628, 2.8286)
    return (float(valid["lat"].mean()), float(valid["lon"].mean()))


def _new_base_map(df: pd.DataFrame) -> folium.Map:
    """Folium map centred on the GPS data with the standard tile layers."""
    m = folium.Map(location=_map_center(df), zoom_start=18, tiles="OpenStreetMap")
    _add_tile_layers(m)
    return m


def _save_map(m: folium.Map, outdir: Path, filename: str, suffix: str = "") -> None:
    """Add the layer control, write the file, and log it."""
    folium.LayerControl().add_to(m)
    path = outdir / filename
    m.save(str(path))
    print(f"[mapa] {path}{suffix}")


def map_rssi_heatmap(df: pd.DataFrame, outdir: Path) -> None:
    """Heatmap colored by RSSI intensity - shows Wi-Fi coverage."""
    valid = df.dropna(subset=["lat", "lon", "rssi"])
    if valid.empty:
        print("[mapa] No hi ha dades amb GPS+RSSI per al mapa de calor")
        return

    m = _new_base_map(valid)

    # RSSI -> heatmap intensity. -90 dBm maps to ~0.1, -30 dBm to 1.0.
    intensities = np.clip((valid["rssi"].values + 90) / 60, 0.1, 1.0)
    heat_data = np.column_stack(
        [
            valid["lat"].values,
            valid["lon"].values,
            intensities,
        ]
    ).tolist()

    folium_plugins.HeatMap(
        heat_data,
        name="Cobertura RSSI",
        radius=18,
        blur=22,
        max_zoom=20,
        gradient={0.2: "blue", 0.4: "cyan", 0.6: "lime", 0.8: "yellow", 1.0: "red"},
    ).add_to(m)

    route = (
        valid.assign(_tb=(valid["timestamp"] // 2 * 2).astype(int))
        .groupby("_tb")
        .agg(lat=("lat", "mean"), lon=("lon", "mean"))
        .sort_index()
    )
    if len(route) > 1:
        folium.PolyLine(
            route[["lat", "lon"]].values.tolist(),
            color="white",
            weight=2,
            opacity=0.6,
            dash_array="5",
            name="Ruta GPS",
        ).add_to(m)

    _save_map(m, outdir, "mapa_cobertura_rssi.html")


def map_aps(df: pd.DataFrame, vendor: VendorLookup, outdir: Path) -> None:
    """Map with estimated AP positions (RSSI-weighted centroid)."""
    beacons = df[
        (df["type"] == "beacon") & df["lat"].notna() & df["rssi"].notna()
    ].copy()
    if beacons.empty:
        print("[mapa] No hi ha beacons amb GPS per al mapa d'APs")
        return

    ap_positions: list[dict] = []
    for bssid, grp in beacons.groupby("bssid"):
        if bssid is None:
            continue
        # Estimate AP position as the centroid of capture points weighted by
        # RSSI: closer points (stronger signal) pull the estimate harder.
        # The +100 shifts dBm to a positive range; squaring makes strong
        # samples dominate weak ones.
        weights = np.clip(grp["rssi"].values + 100, 1, None) ** 2
        lat = float(np.average(grp["lat"].values, weights=weights))
        lon = float(np.average(grp["lon"].values, weights=weights))
        ssid = grp["ssid"].mode().iloc[0] if not grp["ssid"].mode().empty else ""
        ssid = ssid or "<oculta>"
        channel = grp["channel"].mode().iloc[0] if grp["channel"].notna().any() else "?"
        avg_rssi = float(grp["rssi"].mean())
        ap_positions.append(
            {
                "bssid": bssid,
                "ssid": ssid,
                "lat": lat,
                "lon": lon,
                "channel": channel,
                "avg_rssi": avg_rssi,
                "count": len(grp),
                "vendor": vendor.lookup(bssid),
            }
        )

    m = _new_base_map(df)

    cmap = LinearColormap(
        ["red", "orange", "yellow", "green"],
        vmin=-90,
        vmax=-30,
    )
    cmap.caption = "RSSI mitjà (dBm)"
    cmap.add_to(m)

    for ap in ap_positions:
        color = cmap(ap["avg_rssi"])
        popup_html = (
            f"<b>{ap['ssid']}</b><br>"
            f"BSSID: <code>{ap['bssid']}</code><br>"
            f"Canal: {ap['channel']}<br>"
            f"RSSI mitjà: {ap['avg_rssi']:.0f} dBm<br>"
            f"Beacons: {ap['count']:,}<br>"
            f"Fabricant: {ap['vendor']}"
        )
        folium.CircleMarker(
            location=[ap["lat"], ap["lon"]],
            radius=max(4, min(14, 2 + int(np.log2(max(ap["count"], 1))))),
            color=color,
            fill=True,
            fill_color=color,
            fill_opacity=0.8,
            popup=folium.Popup(popup_html, max_width=280),
            tooltip=f"{ap['ssid']} ({ap['avg_rssi']:.0f} dBm)",
        ).add_to(m)

    _save_map(
        m,
        outdir,
        "mapa_aps.html",
        suffix=f" - {len(ap_positions)} APs localitzats",
    )


