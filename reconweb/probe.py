"""Sondeo HTTP/HTTPS liviano: una petición GET normal por esquema, con límite de velocidad.

No hace fuzzing, no prueba rutas, no envía payloads. Solo pide la página principal,
como lo haría un navegador, y lee como máximo los primeros KB para sacar el título.
"""

from __future__ import annotations

import html
import re
import threading
import time
from dataclasses import dataclass, field

import requests

from reconweb import USER_AGENT

MAX_BODY_BYTES = 64 * 1024
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class RateLimiter:
    """Garantiza un intervalo mínimo entre peticiones (thread-safe)."""

    def __init__(self, min_interval: float) -> None:
        self.min_interval = max(0.0, min_interval)
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            delay = self._last + self.min_interval - now
            if delay > 0:
                time.sleep(delay)
            self._last = time.monotonic()


@dataclass
class ProbeResult:
    host: str
    url: str | None = None
    status: int | None = None
    title: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    redirect: str | None = None
    body_sample: str = ""
    elapsed_ms: int | None = None
    error: str | None = None

    @property
    def alive(self) -> bool:
        return self.status is not None

    @property
    def is_https(self) -> bool:
        return bool(self.url and self.url.startswith("https://"))


def extract_title(body: str) -> str:
    match = _TITLE_RE.search(body)
    if not match:
        return ""
    title = html.unescape(re.sub(r"\s+", " ", match.group(1))).strip()
    return title[:120]


def _targets(host: str) -> list[str]:
    if "://" in host:  # el usuario pasó una URL concreta (por ejemplo, un lab local)
        return [host]
    return [f"https://{host}/", f"http://{host}/"]


def probe_host(host: str, limiter: RateLimiter, timeout: float = 10.0,
               session: requests.Session | None = None, verify_tls: bool = True) -> ProbeResult:
    """Prueba HTTPS y, si no responde, HTTP. Devuelve el primer resultado que conteste."""
    http = session or requests.Session()
    result = ProbeResult(host=host)
    errors = []
    for url in _targets(host):
        limiter.wait()
        start = time.monotonic()
        try:
            with http.get(url, timeout=timeout, allow_redirects=False, stream=True,
                          verify=verify_tls, headers={"User-Agent": USER_AGENT}) as resp:
                raw = resp.raw.read(MAX_BODY_BYTES, decode_content=True) or b""
                body = raw.decode(resp.encoding or "utf-8", errors="replace")
                result.url = url
                result.status = resp.status_code
                result.headers = {k.lower(): v for k, v in resp.headers.items()}
                result.set_cookies = _set_cookie_headers(resp)
                result.redirect = resp.headers.get("Location")
                result.title = extract_title(body)
                result.body_sample = body[:MAX_BODY_BYTES]
                result.elapsed_ms = int((time.monotonic() - start) * 1000)
                result.error = None
                return result
        except requests.exceptions.SSLError as exc:
            errors.append(f"{url}: error TLS ({type(exc).__name__})")
        except requests.RequestException as exc:
            errors.append(f"{url}: {type(exc).__name__}")
    result.error = "; ".join(errors) or "sin respuesta"
    return result


def _set_cookie_headers(resp: requests.Response) -> list[str]:
    raw_headers = getattr(resp.raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        return list(raw_headers.getlist("Set-Cookie"))
    value = resp.headers.get("Set-Cookie")
    return [value] if value else []
