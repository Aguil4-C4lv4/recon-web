"""Control de alcance: solo se toca lo que el usuario declara como autorizado.

Formato de cada regla (una por línea en un archivo, o separadas por coma):

    example.com        -> solo ese host exacto
    *.example.com      -> cualquier subdominio de example.com (no el dominio raíz)
    127.0.0.1          -> una IP o host local para laboratorio
    !admin.example.com -> exclusión explícita (fuera de alcance), gana siempre
    # comentario
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


def normalize_host(value: str) -> str:
    """Devuelve el host en minúsculas, sin esquema, puerto, ruta ni punto final."""
    value = value.strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    else:
        value = value.split("/", 1)[0]
        if value.startswith("["):  # IPv6 entre corchetes
            value = value[1:].split("]", 1)[0]
        elif value.count(":") == 1:
            value = value.split(":", 1)[0]
    return value.strip().rstrip(".").lower()


def _matches(host: str, rule: str) -> bool:
    if rule.startswith("*."):
        base = rule[2:]
        return host.endswith("." + base)
    return host == rule


@dataclass
class Scope:
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)

    @classmethod
    def from_rules(cls, rules: list[str]) -> "Scope":
        scope = cls()
        for raw in rules:
            rule = raw.split("#", 1)[0].strip().lower()
            if not rule:
                continue
            if rule.startswith("!"):
                scope.exclude.append(_normalize_rule(rule[1:]))
            else:
                scope.include.append(_normalize_rule(rule))
        if not scope.include:
            raise ValueError("El alcance está vacío: declará al menos un host o *.dominio autorizado.")
        return scope

    @classmethod
    def from_string(cls, text: str) -> "Scope":
        return cls.from_rules([part for part in text.split(",")])

    @classmethod
    def from_file(cls, path: str | Path) -> "Scope":
        return cls.from_rules(Path(path).read_text(encoding="utf-8").splitlines())

    def allows(self, host_or_url: str) -> bool:
        host = normalize_host(host_or_url)
        if not host:
            return False
        if any(_matches(host, rule) for rule in self.exclude):
            return False
        return any(_matches(host, rule) for rule in self.include)

    def describe(self) -> str:
        lines = [f"  + {rule}" for rule in self.include]
        lines += [f"  - {rule} (excluido)" for rule in self.exclude]
        return "\n".join(lines)


def _normalize_rule(rule: str) -> str:
    rule = rule.strip()
    if rule.startswith("*."):
        return "*." + normalize_host(rule[2:])
    if "*" in rule:
        raise ValueError(f"Comodín no soportado en '{rule}': usá solo el formato *.dominio")
    return normalize_host(rule)
