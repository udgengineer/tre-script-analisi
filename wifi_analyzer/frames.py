"""802.11 frame field extractors.

Small helpers that read one scapy packet and return one piece of
metadata (SSID, channel, frame label, encryption type). No state, no
I/O - just decoding.
"""

from __future__ import annotations

from scapy.all import (
    Dot11,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeReq,
    Dot11ProbeResp,
    RadioTap,
)


def extract_ssid(pkt) -> str:
    """SSID from Dot11Elt (IE 0). Returns "" if absent or hidden."""
    try:
        elt = pkt.getlayer(Dot11Elt)
        while elt is not None:
            if elt.ID == 0:
                raw = bytes(elt.info)
                if not raw:
                    return ""
                try:
                    return raw.decode("utf-8")
                except UnicodeDecodeError:
                    return raw.decode("latin-1", errors="replace")
            elt = elt.payload.getlayer(Dot11Elt)
    except Exception:
        pass
    return ""


def extract_channel(pkt) -> int | None:
    """Channel from DS Parameter Set (IE 3) or fall back to RadioTap frequency."""
    try:
        elt = pkt.getlayer(Dot11Elt)
        while elt is not None:
            if elt.ID == 3 and elt.info:
                return int(elt.info[0])
            elt = elt.payload.getlayer(Dot11Elt)
    except Exception:
        pass
    # Fallback: 5 GHz frames often don't carry the DS Parameter IE,
    # so use the frequency that radiotap tagged the frame with.
    try:
        freq = pkt[RadioTap].ChannelFrequency
        if freq:
            if 2412 <= freq <= 2484:
                return (freq - 2407) // 5
            if 5170 <= freq <= 5825:
                return (freq - 5000) // 5
    except Exception:
        pass
    return None


def classify_frame(pkt) -> str:
    """Short label for an 802.11 frame."""
    if pkt.haslayer(Dot11Beacon):
        return "beacon"
    if pkt.haslayer(Dot11ProbeReq):
        return "probe-req"
    if pkt.haslayer(Dot11ProbeResp):
        return "probe-resp"
    ft = pkt[Dot11].type
    if ft == 0:
        return "mgmt-other"
    if ft == 1:
        return "ctrl"
    if ft == 2:
        return "data"
    return "other"


def extract_encryption(pkt) -> str:
    """Detect encryption type (Open/WEP/WPA/WPA2/WPA3) from a beacon's IEs."""
    has_wpa = False
    try:
        elt = pkt.getlayer(Dot11Elt)
        while elt is not None:
            # IE 48 is the RSN element. If we see SAE in the AKM suite list
            # (00-0f-ac type 8 or 12) it's WPA3, otherwise plain WPA2.
            if elt.ID == 48:
                raw = bytes(elt.info)
                if len(raw) >= 8:
                    akm_data = raw.hex()
                    if "000fac08" in akm_data or "000fac12" in akm_data:
                        return "WPA3"
                return "WPA2"
            # IE 221 is vendor-specific. The Microsoft WPA1 tag uses OUI
            # 00-50-f2 with type byte 1 (other type bytes are WMM, etc.).
            if elt.ID == 221 and elt.info and len(elt.info) >= 4:
                oui = bytes(elt.info[:3])
                if oui == b"\x00\x50\xf2" and elt.info[3] == 1:
                    has_wpa = True
            elt = elt.payload.getlayer(Dot11Elt)
    except Exception:
        pass
    if has_wpa:
        return "WPA"
    # No RSN or WPA IE but privacy bit set means legacy WEP.
    try:
        cap = pkt[Dot11Beacon].cap
        if cap.privacy:
            return "WEP"
    except Exception:
        pass
    return "Open"
