"""GPX track file parser."""

from __future__ import annotations

from datetime import timezone

import gpxpy
import pandas as pd


def parse_gpx(gpx_path: str) -> pd.DataFrame:
    """Read a GPX file and return a DataFrame with columns: time, lat, lon, ele."""
    with open(gpx_path, encoding="utf-8") as fh:
        gpx = gpxpy.parse(fh)

    points: list[dict] = []
    for track in gpx.tracks:
        for segment in track.segments:
            for pt in segment.points:
                t = pt.time
                if t is not None and t.tzinfo is None:
                    t = t.replace(tzinfo=timezone.utc)
                elif t is not None:
                    t = t.astimezone(timezone.utc)
                points.append(
                    {
                        "time": t,
                        "lat": pt.latitude,
                        "lon": pt.longitude,
                        "ele": pt.elevation or 0.0,
                    }
                )

    df = pd.DataFrame(points)
    if df.empty:
        print("[gpx] ATENCIÓ: el fitxer GPX no conté punts!")
        return df
    df = df.sort_values("time").reset_index(drop=True)
    print(f"[gpx] {len(df)} punts GPS carregats")
    print(f"[gpx] Rang temporal: {df['time'].iloc[0]} → {df['time'].iloc[-1]}")
    return df
