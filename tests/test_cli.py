import io
import json

from reconweb import cli


def test_requires_scope_flag(capsys):
    try:
        cli.main(["--hosts", "127.0.0.1"])
    except SystemExit as exc:
        assert exc.code == 2


def test_refuses_without_acceptance_non_interactive(lab_server, tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    out = tmp_path / "r.md"
    code = cli.main(["--hosts", lab_server, "--scope", "127.0.0.1", "-o", str(out)])
    assert code == 3
    assert not out.exists()


def test_domain_outside_scope_is_rejected(tmp_path):
    code = cli.main(["-d", "example.com", "--scope", "otro.com", "--acepto-alcance", "--no-ct",
                     "-o", str(tmp_path / "r.md")])
    assert code == 2


def test_full_run_against_local_lab(lab_server, tmp_path):
    md, js = tmp_path / "r.md", tmp_path / "r.json"
    code = cli.main(["--hosts", f"{lab_server},fuera.example.net", "--scope", "127.0.0.1",
                     "--acepto-alcance", "--delay", "0.2", "-o", str(md), "--json", str(js)])
    assert code == 0
    text = md.read_text(encoding="utf-8")
    assert "Laboratorio & pruebas" in text
    assert "Content-Security-Policy" in text
    assert "fuera.example.net" in text  # listado como descartado, nunca sondeado
    data = json.loads(js.read_text(encoding="utf-8"))
    assert data["fuera_de_alcance"] == ["fuera.example.net"]
    assert len(data["hosts"]) == 1 and data["hosts"][0]["status"] == 200
