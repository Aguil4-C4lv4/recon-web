"""Búsqueda pasiva de subdominios en registros públicos de Certificate Transparency (crt.sh).

No envía nada al objetivo: solo consulta una base pública de certificados emitidos.
"""

from __future__ import annotations

import json
import time

import requests

from reconweb import USER_AGENT
from reconweb.scope import normalize_host

CRTSH_URL = "https://crt.sh/"


class CTLookupError(RuntimeError):
    pass


def parse_crtsh(payload: str | list, domain: str) -> list[str]:
    """Extrae nombres únicos del JSON de crt.sh que pertenezcan a `domain`."""
    data = json.loads(payload) if isinstance(payload, str) else payload
    domain = normalize_host(domain)
    names: set[str] = set()
    for entry in data or []:
        for field in ("name_value", "common_name"):
            for name in str(entry.get(field, "")).splitlines():
                name = name.strip().lower().rstrip(".")
                if name.startswith("*."):
                    name = name[2:]
                if " " in name or "@" in name or "*" in name:
                    continue
                if name == domain or name.endswith("." + domain):
                    names.add(name)
    return sorted(names)


def fetch_subdomains(domain: str, timeout: float = 30.0, retries: int = 2,
                     session: requests.Session | None = None) -> list[str]:
    """Consulta crt.sh y devuelve la lista de subdominios vistos en certificados."""
    http = session or requests.Session()
    params = {"q": f"%.{normalize_host(domain)}", "output": "json"}
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            resp = http.get(CRTSH_URL, params=params, timeout=timeout,
                            headers={"User-Agent": USER_AGENT})
            if resp.status_code == 200:
                return parse_crtsh(resp.text or "[]", domain)
            last_error = CTLookupError(f"crt.sh respondió {resp.status_code}")
        except (requests.RequestException, ValueError) as exc:
            last_error = exc
        if attempt < retries:
            time.sleep(3 * (attempt + 1))  # crt.sh suele saturarse: esperamos y reintentamos
    detail = last_error if isinstance(last_error, CTLookupError) else type(last_error).__name__
    raise CTLookupError(f"No se pudo consultar crt.sh ({detail})")
