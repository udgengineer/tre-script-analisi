"""Merge PCAP packet data with GPS track data via timestamp interpolation."""

from __future__ import annotations

import numpy as np
import pandas as pd


def merge_gps(pcap_df: pd.DataFrame, gps_df: pd.DataFrame) -> pd.DataFrame:
    """Assign GPS coordinates to each packet by interpolating on timestamp."""
    if pcap_df.empty or gps_df.empty:
        print("[merge] No es pot fer merge - falten dades")
        pcap_df["lat"] = np.nan
        pcap_df["lon"] = np.nan
        pcap_df["ele"] = np.nan
        return pcap_df

    gps_ts = gps_df["time"].apply(lambda t: t.timestamp()).values
    gps_lat = gps_df["lat"].values
    gps_lon = gps_df["lon"].values
    gps_ele = gps_df["ele"].values

    pcap_ts = pcap_df["timestamp"].values

    pcap_df["lat"] = np.interp(pcap_ts, gps_ts, gps_lat)
    pcap_df["lon"] = np.interp(pcap_ts, gps_ts, gps_lon)
    pcap_df["ele"] = np.interp(pcap_ts, gps_ts, gps_ele)

    gps_start, gps_end = gps_ts[0], gps_ts[-1]
    outside = (pcap_ts < gps_start) | (pcap_ts > gps_end)
    n_outside = int(outside.sum())
    if n_outside > 0:
        print(
            f"[merge] {n_outside:,} paquets fora del rang temporal GPS - "
            "sense coordenades"
        )
        pcap_df.loc[outside, ["lat", "lon", "ele"]] = np.nan

    n_with_gps = int(pcap_df["lat"].notna().sum())
    print(f"[merge] {n_with_gps:,} paquets amb coordenades GPS assignades")
    return pcap_df
