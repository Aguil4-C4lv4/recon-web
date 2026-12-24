"""Detección de tecnologías a partir de lo que el servidor ya expone en una respuesta normal."""

from __future__ import annotations

import re

from reconweb.probe import ProbeResult

# (cabecera, regex, nombre) - la cabecera presente ya es un indicio
HEADER_HINTS: list[tuple[str, str, str]] = [
    ("cf-ray", r".", "Cloudflare"),
    ("x-amz-cf-id", r".", "Amazon CloudFront"),
    ("x-amz-request-id", r".", "Amazon S3"),
    ("x-vercel-id", r".", "Vercel"),
    ("x-nf-request-id", r".", "Netlify"),
    ("x-github-request-id", r".", "GitHub Pages"),
    ("x-azure-ref", r".", "Azure Front Door"),
    ("x-served-by", r"cache-", "Fastly"),
    ("x-drupal-cache", r".", "Drupal"),
    ("x-drupal-dynamic-cache", r".", "Drupal"),
    ("x-generator", r"drupal", "Drupal"),
    ("x-aspnet-version", r".", "ASP.NET"),
    ("x-aspnetmvc-version", r".", "ASP.NET MVC"),
    ("x-shopify-stage", r".", "Shopify"),
    ("x-wix-request-id", r".", "Wix"),
    ("x-litespeed-cache", r".", "LiteSpeed Cache"),
    ("x-varnish", r".", "Varnish"),
]

COOKIE_HINTS: list[tuple[str, str]] = [
    ("phpsessid", "PHP"),
    ("jsessionid", "Java (servlet)"),
    ("asp.net_sessionid", "ASP.NET"),
    ("laravel_session", "Laravel"),
    ("ci_session", "CodeIgniter"),
    ("django", "Django"),
    ("csrftoken", "Django"),
    ("wordpress_", "WordPress"),
    ("wp-settings", "WordPress"),
    ("_shopify", "Shopify"),
    ("connect.sid", "Express (Node.js)"),
]

BODY_HINTS: list[tuple[str, str]] = [
    (r"/wp-content/|/wp-includes/", "WordPress"),
    (r"/sites/default/files/|drupal-settings-json", "Drupal"),
    (r"/media/jui/|joomla", "Joomla"),
    (r"__next_data__|/_next/static/", "Next.js"),
    (r"__nuxt|/_nuxt/", "Nuxt"),
    (r"ng-version=", "Angular"),
    (r"data-reactroot|react-dom", "React"),
    (r"jquery[.-]?(\d[\d.]*)?(\.min)?\.js", "jQuery"),
    (r"bootstrap(\.min)?\.(css|js)", "Bootstrap"),
]

_GENERATOR_RE = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_VERSION_RE = re.compile(r"\d+\.\d+")


def detect(result: ProbeResult) -> dict[str, list[str]]:
    """Devuelve {'tecnologias': [...], 'divulgacion': [...]} sin pedir nada extra al servidor."""
    techs: list[str] = []
    disclosure: list[str] = []
    headers = result.headers

    for name in ("server", "x-powered-by", "x-generator", "via"):
        value = headers.get(name)
        if value:
            techs.append(f"{value} ({name})")
            if _VERSION_RE.search(value):
                disclosure.append(f"La cabecera {name} expone versión: '{value}'")

    for header, pattern, label in HEADER_HINTS:
        value = headers.get(header)
        if value is not None and re.search(pattern, value, re.I):
            techs.append(label)
    for version_header in ("x-aspnet-version", "x-aspnetmvc-version"):
        if version_header in headers:
            disclosure.append(f"La cabecera {version_header} expone versión: '{headers[version_header]}'")

    cookies = " ".join(result.set_cookies).lower()
    for marker, label in COOKIE_HINTS:
        if marker in cookies:
            techs.append(label)

    body = result.body_sample.lower()
    gen = _GENERATOR_RE.search(result.body_sample)
    if gen:
        techs.append(f"{gen.group(1)} (meta generator)")
        if _VERSION_RE.search(gen.group(1)):
            disclosure.append(f"La etiqueta meta generator expone versión: '{gen.group(1)}'")
    for pattern, label in BODY_HINTS:
        if re.search(pattern, body):
            techs.append(label)

    return {"tecnologias": _unique(techs), "divulgacion": _unique(disclosure)}


def _unique(items: list[str]) -> list[str]:
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen
