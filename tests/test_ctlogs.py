from reconweb.ctlogs import parse_crtsh

SAMPLE = [
    {"name_value": "example.com\nwww.example.com", "common_name": "example.com"},
    {"name_value": "*.api.example.com", "common_name": "*.api.example.com"},
    {"name_value": "WWW.EXAMPLE.COM", "common_name": "otro-dominio.net"},
    {"name_value": "contacto@example.com", "common_name": "mail.example.com."},
]


def test_parse_crtsh_dedupes_and_filters():
    assert parse_crtsh(SAMPLE, "example.com") == [
        "api.example.com", "example.com", "mail.example.com", "www.example.com"]


def test_parse_crtsh_empty():
    assert parse_crtsh("[]", "example.com") == []
