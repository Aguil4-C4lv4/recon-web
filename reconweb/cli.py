"""Interfaz de línea de comandos de recon-web."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import requests

from reconweb import __version__
from reconweb.ctlogs import CTLookupError, fetch_subdomains
from reconweb.probe import RateLimiter, probe_host
from reconweb.report import HostReport, ReconReport, to_json, to_markdown
from reconweb.scope import Scope, normalize_host

AVISO = """\
AVISO LEGAL: usá recon-web solo sobre sistemas propios o sobre objetivos que estén
dentro del alcance escrito de un programa de bug bounty o de una autorización formal.
Probar sistemas ajenos sin permiso puede ser delito."""

CONFIRM_WORD = "AUTORIZADO"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="recon-web",
        description="Reconocimiento web pasivo y liviano para objetivos autorizados.",
        epilog=AVISO, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-d", "--domain", help="dominio raíz para buscar subdominios en crt.sh")
    p.add_argument("--hosts", help="hosts o URLs extra: lista separada por coma o ruta a un archivo")
    scope = p.add_mutually_exclusive_group(required=True)
    scope.add_argument("--scope", help="alcance autorizado, separado por coma (ej: 'example.com,*.example.com')")
    scope.add_argument("--scope-file", help="archivo con el alcance autorizado, una regla por línea")
    p.add_argument("--acepto-alcance", action="store_true",
                   help="confirma que tenés autorización para todo el alcance declarado")
    p.add_argument("--no-ct", action="store_true", help="no consultar crt.sh (usar solo --hosts)")
    p.add_argument("--delay", type=float, default=1.0,
                   help="segundos mínimos entre peticiones al objetivo (default 1.0, mínimo 0.2)")
    p.add_argument("--timeout", type=float, default=10.0, help="timeout por petición en segundos (default 10)")
    p.add_argument("--max-hosts", type=int, default=50, help="máximo de hosts a sondear (default 50)")
    p.add_argument("--insecure", action="store_true",
                   help="no verificar certificados TLS (solo para laboratorios propios)")
    p.add_argument("-o", "--output", default="informe-recon.md", help="archivo Markdown de salida")
    p.add_argument("--json", dest="json_out", help="además, guardar los resultados en JSON")
    p.add_argument("--version", action="version", version=f"recon-web {__version__}")
    return p


def load_hosts(value: str | None) -> list[str]:
    if not value:
        return []
    path = Path(value)
    items = path.read_text(encoding="utf-8").splitlines() if path.is_file() else value.split(",")
    return [i.strip() for i in items if i.strip() and not i.strip().startswith("#")]


def confirm_scope(scope: Scope, accepted: bool, stdin=sys.stdin) -> bool:
    print(AVISO, file=sys.stderr)
    print("\nAlcance declarado:\n" + scope.describe() + "\n", file=sys.stderr)
    if accepted:
        print("Autorización confirmada con --acepto-alcance.", file=sys.stderr)
        return True
    if not stdin.isatty():
        print("Falta --acepto-alcance (modo no interactivo). No se hace ninguna petición.", file=sys.stderr)
        return False
    print(f"Escribí {CONFIRM_WORD} para confirmar que tenés permiso sobre todo este alcance: ",
          end="", file=sys.stderr, flush=True)
    return stdin.readline().strip() == CONFIRM_WORD


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.domain and not args.hosts:
        print("Indicá --domain y/o --hosts.", file=sys.stderr)
        return 2
    try:
        scope = Scope.from_file(args.scope_file) if args.scope_file else Scope.from_string(args.scope)
    except (OSError, ValueError) as exc:
        print(f"Error en el alcance: {exc}", file=sys.stderr)
        return 2
    if args.domain and not scope.allows(args.domain) and not scope.allows("x." + normalize_host(args.domain)):
        print(f"El dominio {args.domain} no está cubierto por el alcance declarado.", file=sys.stderr)
        return 2
    if not confirm_scope(scope, args.acepto_alcance):
        return 3

    delay = max(args.delay, 0.2)
    discovered: list[str] = []
    sources: list[str] = []

    if args.domain and not args.no_ct:
        print(f"[*] Buscando subdominios de {args.domain} en crt.sh...", file=sys.stderr)
        try:
            found = fetch_subdomains(args.domain)
            discovered += found
            sources.append("crt.sh")
            print(f"[+] {len(found)} nombres en registros de certificados", file=sys.stderr)
        except CTLookupError as exc:
            print(f"[!] {exc}. Sigo con los hosts indicados.", file=sys.stderr)
    if args.domain:
        discovered.append(normalize_host(args.domain))
    extra = load_hosts(args.hosts)
    if extra:
        sources.append("--hosts")
    discovered += extra

    unique: list[str] = []
    for item in discovered:
        key = item if "://" in item else normalize_host(item)
        if key and key not in unique:
            unique.append(key)

    in_scope = [h for h in unique if scope.allows(h)]
    out_scope = [h for h in unique if not scope.allows(h)]
    if len(in_scope) > args.max_hosts:
        print(f"[!] {len(in_scope)} hosts en alcance; se sondean los primeros {args.max_hosts} "
              "(ajustá --max-hosts).", file=sys.stderr)
        in_scope = in_scope[: args.max_hosts]

    limiter = RateLimiter(delay)
    session = requests.Session()
    hosts: list[HostReport] = []
    for i, host in enumerate(in_scope, 1):
        result = probe_host(host, limiter, timeout=args.timeout, session=session,
                            verify_tls=not args.insecure)
        estado = result.status if result.alive else "sin respuesta"
        print(f"[{i}/{len(in_scope)}] {host}: {estado}", file=sys.stderr)
        hosts.append(HostReport.build(result))

    report = ReconReport(
        target=args.domain or ", ".join(extra), scope_text=scope.describe(),
        discovered=unique, out_of_scope=out_scope, hosts=hosts, sources=sources,
        settings={"delay": delay, "timeout": args.timeout, "max-hosts": args.max_hosts})
    Path(args.output).write_text(to_markdown(report), encoding="utf-8")
    print(f"[+] Informe guardado en {args.output}", file=sys.stderr)
    if args.json_out:
        Path(args.json_out).write_text(to_json(report), encoding="utf-8")
        print(f"[+] JSON guardado en {args.json_out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
