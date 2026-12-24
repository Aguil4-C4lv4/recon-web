import pytest

from reconweb.scope import Scope, normalize_host


def test_normalize_host():
    assert normalize_host("HTTPS://Www.Example.com:8443/path") == "www.example.com"
    assert normalize_host("api.example.com.") == "api.example.com"
    assert normalize_host("127.0.0.1:8000") == "127.0.0.1"


def test_exact_and_wildcard():
    scope = Scope.from_string("example.com, *.example.com, !admin.example.com")
    assert scope.allows("example.com")
    assert scope.allows("www.example.com")
    assert scope.allows("https://a.b.example.com/")
    assert not scope.allows("admin.example.com")
    assert not scope.allows("example.com.evil.net")
    assert not scope.allows("notexample.com")


def test_wildcard_does_not_include_apex():
    scope = Scope.from_string("*.example.com")
    assert not scope.allows("example.com")


def test_empty_scope_is_rejected():
    with pytest.raises(ValueError):
        Scope.from_string(" , # nada")


def test_bad_wildcard_rejected():
    with pytest.raises(ValueError):
        Scope.from_string("ex*mple.com")


def test_scope_file(tmp_path):
    f = tmp_path / "scope.txt"
    f.write_text("# programa X\n*.example.com\n!dev.example.com\n", encoding="utf-8")
    scope = Scope.from_file(f)
    assert scope.allows("www.example.com")
    assert not scope.allows("dev.example.com")
