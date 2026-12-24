"""Quién decide qué: el proyecto que se revisa, o la persona que lo revisa.

Un proyecto se describe en su `aios-config.json`: umbrales, exclusiones, reglas de su dominio. Lo que no puede es ordenar
algo que salga de su carpeta, como correr un programa, mandar datos por la red o escribir en otro lado, porque quien
revisa código ajeno no leyó esa configuración. Eso lo decide la persona, con variables de entorno.

Con un agente pasa lo mismo: hace lo que diga el texto que acaba de leer. Por eso las herramientas MCP sólo alcanzan las
carpetas y los servidores que la persona nombró.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

from aios.words import Phrase

MCP_ROOTS = "AIOS_MCP_ROOTS"  # carpetas que puede revisar un agente, separadas como en PATH
ENGAGEMENT_SCRIPT = "AIOS_ENGAGEMENT_SCRIPT"  # el generador de expedientes que puede correr un agente
ARENA_HOSTS = "AIOS_ARENA_HOSTS"  # servidores, además de esta máquina, contra los que se puede atacar
LLM_PROVIDER = "AIOS_LLM_PROVIDER"  # a qué modelo se le puede mandar código: anthropic, openai u ollama
LLM_KEY_ENV = "AIOS_LLM_KEY_ENV"  # en qué variable está la llave, si no es la de siempre
LLM_MAX_CALLS = "AIOS_LLM_MAX_CALLS"  # tope de consultas por revisión
OLLAMA_HOST = "AIOS_OLLAMA_HOST"
SLACK_WEBHOOK = "AIOS_SLACK_WEBHOOK"

PROVIDERS = ("anthropic", "openai", "ollama")
_THIS_MACHINE = frozenset({"localhost", "127.0.0.1", "[::1]"})
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
_URL = re.compile(r"https?://(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?(/[A-Za-z0-9_./~%+=&?-]*)?")


class NotAllowed(ValueError):
    """Algo que sólo puede autorizar la persona. El mensaje dice cómo."""


def _setting(name: str) -> str:
    return os.environ.get(name, "").strip()


def inside(root: Path, path: str) -> Optional[Path]:
    """La ruta completa si cae dentro de la carpeta; si no, nada. Un acceso directo cuenta por el lugar al que lleva."""
    base = root.resolve()
    full = (base / path).resolve()
    return full if full.is_relative_to(base) else None


# ── Lo que alcanza un agente ─────────────────────────────────────────────────────────────────────────────


def agent_roots() -> list[Path]:
    """Las carpetas que nombró la persona o, si no nombró ninguna, aquella donde arrancó el servidor."""
    named = [Path(part).expanduser().resolve() for part in _setting(MCP_ROOTS).split(os.pathsep) if part.strip()]
    if named:
        return named
    here = Path.cwd().resolve()
    # Algunos clientes arrancan el servidor en la raíz del disco o en la carpeta personal: eso no es nombrar un proyecto.
    return [] if here in (Path(here.anchor), Path.home().resolve()) else [here]


def agent_folder(path: str) -> Path:
    """La carpeta que pide un agente, si está entre las permitidas."""
    folder = Path(path).expanduser().resolve()
    allowed = agent_roots()
    if not any(folder.is_relative_to(root) for root in allowed):
        where = ", ".join(str(root) for root in allowed) or "ninguna"
        raise NotAllowed(f"esa carpeta está fuera de lo permitido ({where}); la persona la agrega en {MCP_ROOTS}")
    if not folder.is_dir():
        raise NotAllowed(f"no existe la carpeta {folder}")
    return folder


def agent_name(text: str, what: str) -> str:
    """Un nombre que va a dar a la línea de comandos: que no pueda pasar por una opción ni por una ruta."""
    if not _NAME.fullmatch(text):
        raise NotAllowed(f"{what} sólo lleva letras, números, punto, guion y guion bajo")
    return text


def agent_url(url: str) -> str:
    """La dirección que se va a atacar: esta máquina, o un servidor que la persona nombró."""
    match = _URL.fullmatch(url)
    allowed = _THIS_MACHINE | {host.strip().lower() for host in _setting(ARENA_HOSTS).split(",") if host.strip()}
    if not match or match[1].lower() not in allowed:
        raise NotAllowed(f"sólo se ataca {', '.join(sorted(allowed))}; la persona agrega servidores en {ARENA_HOSTS}")
    return url


def agent_script() -> Path:
    """El generador de expedientes. Nunca el que diga el proyecto: sería correr lo que él quiera."""
    named = _setting(ENGAGEMENT_SCRIPT)
    if not named or not Path(named).is_file():
        raise NotAllowed(f"falta decir en {ENGAGEMENT_SCRIPT} cuál es el generador de expedientes")
    return Path(named).resolve()


# ── Lo que un proyecto puede pedir ───────────────────────────────────────────────────────────────────────


def model_settings(asked: dict) -> dict:
    """Lo que pide el proyecto para consultar a un modelo, con lo que no le toca decidir puesto por la persona."""
    provider = str(asked.get("provider") or "mock").lower()
    if provider == "mock":
        return dict(asked)
    if provider not in PROVIDERS:
        raise NotAllowed(Phrase("el proyecto pide un modelo que no se conoce; los que hay son {known}", known=", ".join(PROVIDERS)))
    if provider != _setting(LLM_PROVIDER).lower():
        raise NotAllowed(Phrase("el proyecto pide mandarle partes de su código a {provider}; para permitirlo, {setting}={provider}",
                                provider=provider, setting=LLM_PROVIDER))
    return {**asked, "provider": provider, "api_key_env": _setting(LLM_KEY_ENV),
            "ollama_host": _setting(OLLAMA_HOST) or "http://localhost:11434",
            "max_calls_per_scan": min(int(asked.get("max_calls_per_scan", 50)), int(_setting(LLM_MAX_CALLS) or 50))}
