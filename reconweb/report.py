"""Generación del informe en Markdown (y JSON opcional) listo para pegar en un write-up."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from reconweb import __version__
from reconweb.headers import HeaderCheck, missing_headers, weak_cookies
from reconweb.probe import ProbeResult
from reconweb.tech import detect


@dataclass
class HostReport:
    probe: ProbeResult
    tecnologias: list[str] = field(default_factory=list)
    divulgacion: list[str] = field(default_factory=list)
    faltantes: list[HeaderCheck] = field(default_factory=list)
    cookies: list[str] = field(default_factory=list)

    @classmethod
    def build(cls, probe: ProbeResult) -> "HostReport":
        found = detect(probe) if probe.alive else {"tecnologias": [], "divulgacion": []}
        return cls(probe=probe, tecnologias=found["tecnologias"], divulgacion=found["divulgacion"],
                   faltantes=missing_headers(probe), cookies=weak_cookies(probe))


@dataclass
class ReconReport:
    target: str
    scope_text: str
    discovered: list[str]
    out_of_scope: list[str]
    hosts: list[HostReport]
    sources: list[str]
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    settings: dict = field(default_factory=dict)

    @property
    def alive(self) -> list[HostReport]:
        return [h for h in self.hosts if h.probe.alive]

    @property
    def dead(self) -> list[HostReport]:
        return [h for h in self.hosts if not h.probe.alive]


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ") if text not in (None, "") else "-"


def to_markdown(report: ReconReport) -> str:
    alive = report.alive
    fecha = report.started_at.strftime("%Y-%m-%d %H:%M UTC")
    total_missing = sum(len(h.faltantes) for h in alive)
    lines: list[str] = []
    add = lines.append

    add(f"# Reconocimiento web: {report.target}")
    add("")
    add(f"- **Fecha:** {fecha}")
    add(f"- **Herramienta:** recon-web {__version__}")
    add(f"- **Fuentes:** {', '.join(report.sources) or '-'}")
    add(f"- **Parámetros:** {', '.join(f'{k}={v}' for k, v in report.settings.items()) or '-'}")
    add("")
    add("> Reconocimiento pasivo y liviano sobre un objetivo autorizado. "
        "Solo se hicieron peticiones GET normales a la página principal de cada host.")
    add("")
    add("## Alcance declarado")
    add("")
    add("```")
    add(report.scope_text)
    add("```")
    add("")
    add("## Resumen")
    add("")
    add("| Métrica | Valor |")
    add("|---|---|")
    add(f"| Hosts descubiertos | {len(report.discovered)} |")
    add(f"| Fuera de alcance (descartados) | {len(report.out_of_scope)} |")
    add(f"| Hosts sondeados | {len(report.hosts)} |")
    add(f"| Hosts que responden | {len(alive)} |")
    add(f"| Cabeceras de seguridad faltantes (total) | {total_missing} |")
    add("")

    add("## Hosts que responden")
    add("")
    if alive:
        add("| Host | URL | Estado | Título | Tecnologías |")
        add("|---|---|---|---|---|")
        for h in alive:
            p = h.probe
            status = f"{p.status} → {p.redirect}" if p.redirect else p.status
            add(f"| {_cell(p.host)} | {_cell(p.url)} | {_cell(status)} | {_cell(p.title)} "
                f"| {_cell(', '.join(h.tecnologias))} |")
    else:
        add("_Ningún host respondió._")
    add("")

    add("## Hallazgos por host")
    add("")
    for h in alive:
        p = h.probe
        add(f"### {p.host}")
        add("")
        add(f"- **URL:** {p.url} (HTTP {p.status}, {p.elapsed_ms} ms)")
        if p.redirect:
            add(f"- **Redirige a:** {p.redirect}")
        add(f"- **Tecnologías:** {', '.join(h.tecnologias) or 'no se identificaron'}")
        add("")
        if h.faltantes:
            add("| Cabecera faltante | Severidad | Riesgo | Recomendación |")
            add("|---|---|---|---|")
            for c in h.faltantes:
                add(f"| `{c.name}` | {c.severity} | {_cell(c.why)} | {_cell(c.fix)} |")
        else:
            add("Todas las cabeceras de seguridad revisadas están presentes.")
        add("")
        extras = h.divulgacion + h.cookies
        if extras:
            add("**Otras observaciones:**")
            add("")
            for item in extras:
                add(f"- {item}")
            add("")

    if report.dead:
        add("## Hosts sin respuesta")
        add("")
        add("| Host | Detalle |")
        add("|---|---|")
        for h in report.dead:
            add(f"| {_cell(h.probe.host)} | {_cell(h.probe.error)} |")
        add("")

    if report.out_of_scope:
        add("## Descartados por estar fuera de alcance")
        add("")
        add("No se les envió ninguna petición.")
        add("")
        for host in report.out_of_scope:
            add(f"- {host}")
        add("")

    add("## Capturas")
    add("")
    add("<!-- Pegá acá tus capturas, por ejemplo: ![Cabeceras](capturas/cabeceras.png) -->")
    add("")
    add("## Notas y próximos pasos")
    add("")
    add("- [ ] Validar manualmente cada hallazgo antes de reportarlo.")
    add("- [ ] Revisar si el programa considera las cabeceras faltantes como hallazgo válido "
        "(muchos programas de bug bounty las excluyen).")
    add("")
    return "\n".join(lines)


def to_json(report: ReconReport) -> str:
    def host_dict(h: HostReport) -> dict:
        p = h.probe
        return {
            "host": p.host, "url": p.url, "status": p.status, "title": p.title,
            "redirect": p.redirect, "elapsed_ms": p.elapsed_ms, "error": p.error,
            "tecnologias": h.tecnologias, "divulgacion": h.divulgacion,
            "cabeceras_faltantes": [c.name for c in h.faltantes], "cookies": h.cookies,
        }

    return json.dumps({
        "target": report.target,
        "fecha": report.started_at.isoformat(),
        "version": __version__,
        "fuentes": report.sources,
        "descubiertos": report.discovered,
        "fuera_de_alcance": report.out_of_scope,
        "hosts": [host_dict(h) for h in report.hosts],
    }, ensure_ascii=False, indent=2)
