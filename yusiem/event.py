"""Her kaynaktan gelen kayıt bu ortak biçime çevrilir."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class Event:
    ts: datetime
    event: str = ""          # normalleştirilmiş tür, ör. ssh_auth_fail
    source: str = ""         # linux | windows | sysmon
    host: str = ""
    user: str = ""
    src_ip: str = ""
    process: str = ""        # tam yol veya dosya adı
    cmdline: str = ""
    raw: str = ""            # ham satır (kanıt için)
    extra: dict[str, Any] = field(default_factory=dict)

    def get(self, name: str) -> str:
        """Alan adını (standart ya da extra içinden) metin olarak döndürür."""
        if hasattr(self, name) and name != "extra":
            return str(getattr(self, name) or "")
        return str(self.extra.get(name, ""))
