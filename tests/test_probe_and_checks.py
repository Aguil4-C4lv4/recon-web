import time

from reconweb.headers import missing_headers, weak_cookies
from reconweb.probe import ProbeResult, RateLimiter, extract_title, probe_host
from reconweb.tech import detect


def test_extract_title():
    assert extract_title("<html><TITLE>\n Hola &amp; chau </TITLE>") == "Hola & chau"
    assert extract_title("<html>sin titulo</html>") == ""


def test_rate_limiter_spaces_requests():
    limiter = RateLimiter(0.2)
    start = time.monotonic()
    for _ in range(3):
        limiter.wait()
    assert time.monotonic() - start >= 0.4


def test_probe_local_lab(lab_server):
    result = probe_host(lab_server, RateLimiter(0), timeout=5)
    assert result.alive and result.status == 200
    assert result.title == "Laboratorio & pruebas"

    techs = detect(result)
    assert "WordPress" in techs["tecnologias"]
    assert any("nginx/1.18.0" in t for t in techs["tecnologias"])
    assert any("PHP/8.1.2" in d for d in techs["divulgacion"])

    missing = {c.name for c in missing_headers(result)}
    assert "Content-Security-Policy" in missing
    assert "X-Content-Type-Options" not in missing
    assert "Strict-Transport-Security" not in missing  # HTTP plano: HSTS no aplica

    cookies = weak_cookies(result)
    assert cookies == ["Cookie `PHPSESSID`: sin HttpOnly, sin SameSite"]
    assert "abc123" not in cookies[0]  # nunca se reporta el valor de la cookie


def test_probe_unreachable():
    result = probe_host("http://127.0.0.1:9/", RateLimiter(0), timeout=1)
    assert not result.alive and result.error


def test_frame_ancestors_covers_xfo():
    r = ProbeResult(host="x", url="https://x/", status=200,
                    headers={"content-security-policy": "default-src 'self'; frame-ancestors 'none'"})
    missing = {c.name for c in missing_headers(r)}
    assert "X-Frame-Options" not in missing
    assert "Strict-Transport-Security" in missing
