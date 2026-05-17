"""Vendor lookup via MAC OUI prefix using mac-vendor-lookup."""

from __future__ import annotations

from collections.abc import Iterable

from mac_vendor_lookup import MacLookup


class VendorLookup:
    """Resolves MAC addresses to vendor names via IEEE OUI database."""

    def __init__(self) -> None:
        self._engine: MacLookup | None = None

    def load(self) -> None:
        """Download / update the OUI database and prepare the engine."""
        try:
            self._engine = MacLookup()
            self._engine.update_vendors()
            print("[oui] mac-vendor-lookup carregat correctament")
        except Exception as exc:
            print(f"[oui] Error inicialitzant mac-vendor-lookup: {exc}")
            self._engine = None

    @staticmethod
    def is_randomized(mac: str) -> bool:
        """Return True if the MAC has the locally-administered bit set.

        Phones set this bit (0x02 in the first byte) when they emit
        privacy MACs in probe requests.
        """
        if not mac:
            return False
        try:
            return bool(int(mac.split(":")[0], 16) & 0x02)
        except (ValueError, IndexError):
            return False

    @staticmethod
    def randomization_stats(macs: Iterable[str]) -> tuple[int, int]:
        """Return (n_random, n_real) over an iterable of MAC strings."""
        rand = 0
        total = 0
        for m in macs:
            total += 1
            if VendorLookup.is_randomized(m):
                rand += 1
        return rand, total - rand

    def lookup(self, mac: str) -> str:
        """Return vendor name, 'Random/Privacy', or 'Desconegut'."""
        if not mac:
            return "Desconegut"
        if self.is_randomized(mac):
            return "Random/Privacy"
        if self._engine is not None:
            try:
                result = self._engine.lookup(mac)
                if result:
                    return result
            except Exception:
                pass
        return "Desconegut"
