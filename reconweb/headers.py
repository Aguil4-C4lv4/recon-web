"""Revisión de cabeceras de seguridad y atributos de cookies."""

from __future__ import annotations

from dataclasses import dataclass

from reconweb.probe import ProbeResult


@dataclass(frozen=True)
class HeaderCheck:
    name: str
    severity: str  # Baja / Media / Info
    why: str
    fix: str
    https_only: bool = False


SECURITY_HEADERS: list[HeaderCheck] = [
    HeaderCheck("Content-Security-Policy", "Media",
                "Sin CSP, un XSS tiene vía libre para cargar y ejecutar scripts de cualquier origen.",
                "Definir una política restrictiva, por ejemplo default-src 'self'; frame-ancestors 'self'."),
    HeaderCheck("Strict-Transport-Security", "Media",
                "Sin HSTS, un atacante en la red puede degradar la conexión a HTTP (SSL stripping).",
                "Strict-Transport-Security: max-age=31536000; includeSubDomains", https_only=True),
    HeaderCheck("X-Frame-Options", "Baja",
                "La página puede embeberse en un iframe ajeno (riesgo de clickjacking).",
                "X-Frame-Options: DENY o SAMEORIGIN (o frame-ancestors en la CSP)."),
    HeaderCheck("X-Content-Type-Options", "Baja",
                "El navegador puede 'adivinar' el tipo MIME y ejecutar contenido como script.",
                "X-Content-Type-Options: nosniff"),
    HeaderCheck("Referrer-Policy", "Baja",
                "Las URLs completas (con parámetros) pueden filtrarse a sitios de terceros.",
                "Referrer-Policy: strict-origin-when-cross-origin"),
    HeaderCheck("Permissions-Policy", "Info",
                "No se restringen APIs del navegador (cámara, micrófono, geolocalización).",
                "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
]


def missing_headers(result: ProbeResult) -> list[HeaderCheck]:
    """Cabeceras de seguridad ausentes en la respuesta."""
    if not result.alive:
        return []
    present = set(result.headers)
    csp = result.headers.get("content-security-policy", "").lower()
    missing = []
    for check in SECURITY_HEADERS:
        if check.https_only and not result.is_https:
            continue
        if check.name.lower() in present:
            continue
        if check.name == "X-Frame-Options" and "frame-ancestors" in csp:
            continue  # frame-ancestors cubre lo mismo
        missing.append(check)
    return missing


def weak_cookies(result: ProbeResult) -> list[str]:
    """Cookies sin Secure (en HTTPS), sin HttpOnly o sin SameSite. Solo se reporta el nombre."""
    findings = []
    for raw in result.set_cookies:
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0] if parts else "?"
        attrs = {p.split("=", 1)[0].lower() for p in parts[1:]}
        problems = []
        if result.is_https and "secure" not in attrs:
            problems.append("sin Secure")
        if "httponly" not in attrs:
            problems.append("sin HttpOnly")
        if "samesite" not in attrs:
            problems.append("sin SameSite")
        if problems:
            findings.append(f"Cookie `{name}`: {', '.join(problems)}")
    return findings
