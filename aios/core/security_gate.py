"""Security Gate · integra el analisis de patrones de Mythos/Nemesis
como parte de `aios release`.

Diseño:
- Embed lite · AIOS trae un scanner de regex simple (subset del
  StaticCodeSmellsRunner de Mythos) · no requiere instalar Mythos.
- Optional handoff · si el usuario tiene `mythos` CLI en PATH, AIOS
  puede delegar para un scan profundo (flag `use_mythos_cli: true`).
- Graceful · sin config, el gate corre con defaults conservadores y
  warn-only (no bloquea release por CRITICAL hasta que el usuario
  opt-in a strict mode).

Configuracion via aios-config.json (seccion `security_gate`):
{
  "enabled": true,
  "strict": false,
  "max_critical": 0,
  "max_high": 5,
  "forbidden_literals": ["<YOUR_FORBIDDEN_LITERAL_1>", "<YOUR_FORBIDDEN_LITERAL_2>"],
  "use_mythos_cli": false,
  "exclude_dirs": [".git", "node_modules", ".venv"],
  "exclude_exts": [".pyc", ".min.js"]
}
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import signal
import subprocess
import threading
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Optional

from aios.core.boundaries import NotAllowed, agent_name, model_settings
from aios.flow import Report as FlowReport
from aios.flow import scan_folder as _flow_scan
from aios.flow.habits import KINDS as _HABITS
from aios.flow.habits import guards_routes, habits
from aios.flow.rules import RULES as _FLOW_RULES
from aios.flow.rules import Rule
from aios.words import SPANISH, Language, Phrase
from aios.flow.scan import ANY
from aios.flow.values import PLACE, parse


# v3.7.5 · per-regex timeout para evitar catastrophic
# backtracking sobre archivos largos (k8s YAML manifests · large config files).
# Override via env var: AIOS_REGEX_TIMEOUT_SECONDS (default 2s).
_REGEX_TIMEOUT_SECONDS = int(os.environ.get("AIOS_REGEX_TIMEOUT_SECONDS", "2"))


def _safe_finditer(pattern: re.Pattern, content: str, file_path: str = "", slow: Optional[list[str]] = None) -> list:
    """v3.7.5 · regex con timeout per-call.

    Si SIGALRM interrumpe (catastrophic backtracking) · retorna [] y anota el archivo en `slow`, para decir que esa
    regla no se terminó de revisar ahí · NO crash + NO hang.

    Unix-only (SIGALRM); Windows fallback es direct finditer sin protección
    (acceptable trade-off: AIOS prod corre Linux/Mac · Windows solo dev local).

    Override timeout: env var AIOS_REGEX_TIMEOUT_SECONDS (default 2s).
    """
    if not hasattr(signal, "SIGALRM") or threading.current_thread() is not threading.main_thread():
        # Windows no tiene SIGALRM, y Python sólo deja usar señales en el hilo principal (un servidor MCP
        # atiende en otros): ahí se busca sin límite de tiempo en vez de fallar.
        return list(pattern.finditer(content))

    class _RegexTimeout(Exception):
        pass

    def _handler(signum, frame):
        raise _RegexTimeout()

    old_handler = signal.signal(signal.SIGALRM, _handler)
    signal.alarm(_REGEX_TIMEOUT_SECONDS)
    try:
        return list(pattern.finditer(content))
    except _RegexTimeout:
        if slow is not None:
            slow.append(file_path)
        return []
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)


DEFAULT_CONFIG = {
    "enabled": True,
    "strict": False,
    "max_critical": 0,
    "max_high": 5,
    "forbidden_literals": [],  # usuario agrega sus propios literales forbidden
    "use_mythos_cli": False,
    "mythos_target_id": "aios-release-gate",
    "mythos_timeout_seconds": 60,
    # Sólo nombres que nadie usa para su propio código. Los ambiguos (build, bin, packages, target…) se deciden por lo que
    # hay al lado, en _MADE_BY, y los entornos de Python y los repositorios anidados, por lo que traen dentro.
    "exclude_dirs": [".git", ".venv", "venv", "node_modules", "__pycache__",
                     ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis",
                     "vendor", "third_party", "third-party",
                     ".gradle", ".idea", ".tox", ".nox", ".eggs",
                     # Visual Studio IDE metadata (sesiones de chat del IDE
                     # matcheaban como credenciales plaintext)
                     ".vs", ".vscode",
                     # Proxies SOAP autogenerados (Reference.vb/.cs de
                     # 1-3 MB cada uno · ruido sin accionable)
                     "Service References"],
    "exclude_exts": [".pyc", ".pyo", ".so", ".exe", ".dll", ".bin",
                     ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".zip", ".min.js",
                     # Docs · markdown y rst no son codigo · evitar FPs
                     # sobre fixtures citados en docs de audit.
                     ".md", ".rst", ".txt"],
    # Files donde el usuario declara el config del propio gate · no deben
    # escanearse por auto-match de los literales declarados (ej. el
    # archivo de suppressions cita hostnames/literales en el campo
    # reason y file · se matchean a si mismos).
    # v1.7.2 · soporta glob patterns (fnmatch): ej. "tools/**", "*.generated.*"
    "exclude_files": ["aios-config.json", "aios-suppressions.json"],
    # v1.7.2 · default true · filtra findings que caen en lineas de
    # comentario para reducir falsos positivos en comentarios de
    # trazabilidad tipo "// Eliminado: <literal>" que el refactor deja
    # como evidencia del fix aplicado. Setear false para auditoria
    # estricta cuando se quiera detectar TODO incluyendo comentarios.
    "exclude_comment_lines": True,
    "max_file_size_bytes": 2 * 1024 * 1024,
    # v5.0.0 · en Python se sigue el dato y se prueba el ataque. En false, sólo se reconocen formas, como antes.
    "python_flow": True,
}


# v1.7.2 · patrones de comentario por extension de archivo
# usado por _is_comment_line() para descartar findings en comentarios
# de trazabilidad (reduce FPs de scanner POST-refactor).
_COMMENT_PREFIXES: dict[str, tuple[str, ...]] = {
    # Python · Shell · YAML
    ".py": ("#",), ".sh": ("#",), ".yaml": ("#",), ".yml": ("#",),
    ".toml": ("#",), ".ini": (";", "#"), ".cfg": (";", "#"),
    # C-family · //, /*, * (continuation)
    ".cs": ("//", "/*", "*"), ".java": ("//", "/*", "*"),
    ".js": ("//", "/*", "*"), ".jsx": ("//", "/*", "*"),
    ".ts": ("//", "/*", "*"), ".tsx": ("//", "/*", "*"),
    ".mjs": ("//", "/*", "*"), ".cjs": ("//", "/*", "*"),
    ".c": ("//", "/*", "*"), ".h": ("//", "/*", "*"),
    ".cpp": ("//", "/*", "*"), ".hpp": ("//", "/*", "*"),
    # PHP · mezcla # y // y /*
    ".php": ("//", "#", "/*", "*"),
    ".phtml": ("//", "#", "/*", "*"),
    # Ruby
    ".rb": ("#",),
    # XML · HTML · comentario multiline
    ".xml": ("<!--",), ".html": ("<!--",), ".htm": ("<!--",),
    ".config": ("<!--",),  # ASP.NET web.config / app.config
    # SQL
    ".sql": ("--",),
}


def _is_comment_line(line: str, ext: str) -> bool:
    """v1.7.2 · return True si la linea es comentario (por extension).

    COBOL es caso especial: column 7 con '*' = comentario, o prefijo '*>'.
    Multi-line comments (/* */, <!-- -->): solo detecta la linea de apertura
    y continuacion con '*' · no hace parsing real · suficiente para FPs
    de trazabilidad que son single-line en 99% de los casos.
    """
    stripped = line.lstrip()
    if not stripped:
        return False
    # COBOL · column 7 con '*' o prefijo '*>' (free-format)
    if ext in (".cbl", ".cob", ".cpy"):
        if stripped.startswith("*>"):
            return True
        if len(line) >= 7 and line[6] == "*":
            return True
        return False
    prefixes = _COMMENT_PREFIXES.get(ext, ())
    return any(stripped.startswith(p) for p in prefixes)


def _strip_inline_comments(content: str, ext: str) -> str:
    """v1.7.3 · reemplaza contenido de comentarios con espacios preservando
    offsets + newlines. Evita que regex multi-linea capturen patterns que
    viven DENTRO de un comentario (ej. subprocess.run(... # NO shell=True)).

    Cubre dos casos:
    1. Linea full-comment (ej. '# TODO ...') · reemplaza la linea entera
       con espacios (detectado por _is_comment_line).
    2. Inline comment al final de linea de codigo (ej. 'x = 1  # nota')
       · reemplaza desde el marker hasta el newline con espacios.

    Preserva la estructura exacta del content original para que los
    line_no y match spans sigan siendo correctos.

    Limitacion conocida: no parsea strings · '#' dentro de '"foo # bar"'
    puede falsear como comentario si hay espacio antes. Aceptado como
    trade-off · para auditoria estricta set exclude_comment_lines: false.
    """
    # v1.7.3 · markers inline por extension
    # (no incluimos XML/HTML · <!-- --> multiline requiere parseo real)
    inline_markers = {
        # Python · Shell · YAML · TOML
        ".py": ("#",), ".sh": ("#",), ".yaml": ("#",), ".yml": ("#",),
        ".toml": ("#",), ".rb": ("#",),
        # C-family · inline '//'
        ".cs": ("//",), ".java": ("//",),
        ".js": ("//",), ".jsx": ("//",),
        ".ts": ("//",), ".tsx": ("//",),
        ".mjs": ("//",), ".cjs": ("//",),
        ".c": ("//",), ".h": ("//",),
        ".cpp": ("//",), ".hpp": ("//",),
        # PHP mezcla
        ".php": ("//", "#"), ".phtml": ("//", "#"),
        # SQL
        ".sql": ("--",),
    }
    markers = inline_markers.get(ext, ())
    lines = content.splitlines(keepends=True)
    out: list[str] = []
    for line in lines:
        if _is_comment_line(line, ext):
            # Linea full-comment · blank entire line (preserve newline)
            if line.endswith("\n"):
                out.append(" " * (len(line) - 1) + "\n")
            else:
                out.append(" " * len(line))
            continue
        # Inline comment stripping
        if markers:
            modified = line
            for marker in markers:
                # Busca '\s+<marker>' para no hit dentro de strings puras
                # (approximacion razonable · evita '#' pegado a literal).
                import re as _re
                pat = _re.compile(
                    r"(?<=\s)" + _re.escape(marker) + r"[^\n]*"
                )
                matches = list(pat.finditer(modified))
                if matches:
                    # Blank each inline comment span (keep positions)
                    for m in reversed(matches):
                        blanked = " " * (m.end() - m.start())
                        modified = modified[:m.start()] + blanked + modified[m.end():]
            out.append(modified)
        else:
            out.append(line)
    return "".join(out)


@dataclass
class Finding:
    cwe: str
    severity: str  # CRITICAL · HIGH · MEDIUM · LOW
    rule_id: str
    file: str
    line: int
    snippet: str
    # v1.8.0 · RFC-003 Nivel 1 · ontology classification
    ontology_action: str = "auto_fix"  # auto_fix|pause_for_review|skip|warn
    ontology_match: Optional[str] = None
    ontology_classification: str = "unclear"
    ontology_message: str = ""
    # v1.9.0 · RFC-003 Nivel 2 · LLM classifier output (solo si invocado)
    llm_classification: Optional[str] = None  # bug|business_rule|migration_candidate|unclear
    llm_confidence: float = 0.0  # 0.0-1.0
    llm_reasoning: str = ""
    llm_evidence: list = field(default_factory=list)
    llm_provider: Optional[str] = None
    llm_cached: bool = False
    # v5.0.0 · lo que aporta el motor de flujo: por dónde entra el dato, qué se mandó y qué recibió el destino
    origin: str = ""
    origin_kind: str = ""  # web · model · local
    trail: list[tuple[str, int]] = field(default_factory=list)
    attack: str = ""
    result: str = ""
    works: bool = True  # False: el ataque descompone la instrucción, pero no la completa
    others: list[tuple[str, str]] = field(default_factory=list)  # lo que además tienen que traer otras entradas
    assumes: list[str] = field(default_factory=list)  # lo que se da por hecho de funciones que no se conocen
    also: list[tuple[str, int]] = field(default_factory=list)  # los demás lugares, cuando se agrupan


@dataclass
class Review:
    """Lo que se encontró y también lo que no se pudo revisar."""

    findings: list[Finding] = field(default_factory=list)
    files: int = 0
    too_big: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)  # Python que no se pudo leer: ahí sólo hubo reglas por forma
    unfinished: list[str] = field(default_factory=list)  # funciones demasiado largas para seguirlas completas
    unreached: list[str] = field(default_factory=list)  # destinos a los que llega algo de fuera, y no se supo cómo
    broken: list[tuple[str, str]] = field(default_factory=list)  # (archivo, error): falló el motor de flujo
    slow: list[str] = field(default_factory=list)  # archivos donde alguna regla por forma tardó demasiado y se cortó
    skipped: list[str] = field(default_factory=list)  # carpetas generadas, de terceros o excluidas por el proyecto
    resisted: int = 0  # destinos a los que llega un dato de fuera y ningún ataque funcionó
    notes: list[str] = field(default_factory=list)  # lo que pidió el proyecto y sólo puede autorizar la persona

    @property
    def gaps(self) -> list[str]:
        """Lo que falta por revisar, en frases cortas. Vacío si se revisó todo."""
        parts = (
            (self.too_big, "{n} archivo demasiado grande", "{n} archivos demasiado grandes"),
            (self.unread, "{n} archivo de Python que no se pudo leer", "{n} archivos de Python que no se pudieron leer"),
            (self.unfinished, "{n} función sin terminar de revisar", "{n} funciones sin terminar de revisar"),
            (self.unreached, "{n} destino que no se pudo probar", "{n} destinos que no se pudieron probar"),
            (self.broken, "{n} archivo en el que falló el motor", "{n} archivos en los que falló el motor"),
            (self.slow, "{n} archivo donde una regla tardó demasiado", "{n} archivos donde una regla tardó demasiado"),
        )
        return [Phrase(one if len(items) == 1 else many, n=len(items)) for items, one, many in parts if items]


# Extension groups · detectores se filtran por ext para evitar meta-FPs
# (p.ej. scanner C# haciendo match sobre su propia regex definida en Python).
_PY = frozenset({".py"})
_CS = frozenset({".cs"})
_JAVA = frozenset({".java"})
_COBOL = frozenset({".cob", ".cbl", ".cpy"})
_PHP = frozenset({".php", ".phtml", ".php3", ".php4", ".php5"})
_JSTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
_NETCFG = frozenset({".config"})  # web.config / app.config de ASP.NET
# Grupos de extensiones para detectores .NET/VB.NET
_VB = frozenset({".vb"})
_PROJ = frozenset({".csproj", ".vbproj"})
_APPSETTINGS = frozenset({".json"})  # filtrado adicional por regex
_ANY: frozenset[str] | None = None  # aplica a cualquier extension

# v3.5.0 · patterns de logging presentes dentro de un bloque catch
# Usado por _catch_block_has_logging() para degradar
# STATIC-GENERIC-EXCEPTION-CATCH-CSHARP de MEDIUM a LOW cuando el
# catch sí registra la exception (el riesgo real es tragarla en silencio).
_CATCH_LOG_PATTERNS: re.Pattern = re.compile(
    r"\b(?:_?[lL]ogger|[lL]og|ILog|_log|ILogger|Serilog|Console|Trace|"
    r"[lL]og4[Nn]et|NLog)\."
    r"(?:Log|LogError|LogWarning|LogInformation|LogCritical|LogDebug|"
    r"LogTrace|Error|Warn|Warning|Info|Information|Fatal|Debug|Trace|"
    r"WriteLine)\s*\(",
)


def _call_body_has_kwarg(content: str, call_open_paren_idx: int,
                          kwarg_name: str, max_span: int = 3000) -> bool:
    """v3.6.4 · True si el call (...) que empieza en `call_open_paren_idx`
    contiene un kwarg `<kwarg_name>=` en su body (respetando paréntesis
    balanceados · no afecta parens anidados como `from_asset("x")`).

    Usado para eliminar FPs en detectores CDK que buscan el anti-patrón
    "llamada a Constructor SIN cierto kwarg". Con regex puro las parens
    anidadas rompen el match · este helper hace un balanceo real.
    """
    if call_open_paren_idx < 0 or call_open_paren_idx >= len(content):
        return False
    if content[call_open_paren_idx] != "(":
        return False
    depth = 0
    body_start = call_open_paren_idx + 1
    body_end = -1
    end = min(len(content), call_open_paren_idx + max_span)
    for i in range(call_open_paren_idx, end):
        ch = content[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                body_end = i
                break
    if body_end < 0:
        return False
    body = content[body_start:body_end]
    return bool(re.search(r"\b" + re.escape(kwarg_name) + r"\s*=", body))


def _class_has_apicontroller_attr(content: str, class_match_start: int,
                                   max_lookback_lines: int = 8) -> bool:
    """v3.6.3 · True si hay `[ApiController]` en las N líneas previas
    a la declaración de class (incluyendo attribute stacks separados
    por blank lines). Evita FPs del detector
    `ASPNET-CONTROLLER-MISSING-APICONTROLLER` cuando el atributo sí
    está presente pero 2-4 líneas arriba de la clase.
    """
    prefix = content[:class_match_start]
    lines = prefix.splitlines()
    window = lines[-max_lookback_lines:] if len(lines) > max_lookback_lines \
        else lines
    for line in window:
        if re.search(r"\[\s*ApiController\s*\]", line):
            return True
    return False


_AUTHORIZE_ATTR_PATTERN: re.Pattern = re.compile(
    r"\[\s*(?:Authorize|RequireAuthorization|AuthorizeRoles|"
    r"ApiKeyRequired|CustomAuth|AuthorizePolicy)"
    r"(?:\s*\(|\s*\])"
)


def _class_has_authorize_attr(content: str, member_match_start: int,
                              max_lookback_lines: int = 12) -> bool:
    """v3.7.4 True si la `class` que envuelve al
    match tiene `[Authorize]` (o equivalente) en las N líneas previas
    a su declaración.

    Reduce FPs del detector `AUTH-MISSING-NET-CONTROLLER` cuando el
    controller protege todos sus endpoints declarando auth a nivel
    clase y los métodos individuales sólo añaden Roles específicos.
    """
    prefix = content[:member_match_start]
    cls_matches = list(re.finditer(
        r"^[\s\t]*(?:public|internal|protected|private|sealed|abstract|"
        r"partial|static|\s)+class\s+\w+",
        prefix,
        flags=re.MULTILINE,
    ))
    if not cls_matches:
        return False
    last_class_decl = cls_matches[-1]
    upto_class = prefix[:last_class_decl.start()]
    lines = upto_class.splitlines()
    window = lines[-max_lookback_lines:] if len(lines) > max_lookback_lines \
        else lines
    for line in window:
        if _AUTHORIZE_ATTR_PATTERN.search(line):
            return True
    return False


def _method_has_authorize_attr_inline(matched_span: str) -> bool:
    """v3.7.4 True si el span del match del detector
    `AUTH-MISSING-NET-CONTROLLER` contiene `[Authorize]` (u otro decorator
    equivalente) entre el `[HttpPost/Put/Delete/Patch]` y la declaración
    del método.

    Cubre el patrón canónico ASP.NET Core:

        [HttpPost]
        [Authorize(Roles = "admin,operator")]
        public IActionResult Crear(...)

    El regex original consume el stack de attributes greedy en
    `[^\\]]*\\]` y luego el negative lookahead sólo inspecciona la
    siguiente línea · si `[Authorize]` quedó dentro del span consumido,
    pasa la lookahead pero el método SÍ está protegido. Este helper
    examina el span efectivamente matched para detectarlo.
    """
    return bool(_AUTHORIZE_ATTR_PATTERN.search(matched_span))


def _catch_has_when_filter(content: str, catch_match_end: int,
                            max_span: int = 200) -> bool:
    """v3.7.4 · True si el `catch (...)` tiene
    una cláusula `when (...)` antes del bloque `{`.

    Indica que el catch filtra explícitamente el subset de excepciones
    que va a manejar (ej. `catch (Exception ex) when (ex is not
    OperationCanceledException)` · `catch (HttpRequestException ex)
    when (IsTransient(ex))`). No es catch-all sloppy; el detector
    `STATIC-GENERIC-EXCEPTION-CATCH-CSHARP` debe degradar la severidad
    en ese caso (similar a la degradación por logging existente).
    """
    tail = content[catch_match_end:catch_match_end + max_span]
    brace = tail.find("{")
    span = tail[:brace] if brace >= 0 else tail
    return bool(re.search(r"\bwhen\s*\(", span))


def _catch_block_has_logging(content: str, catch_match_end: int,
                              max_span: int = 2000) -> bool:
    """v3.5.0 · True si el bloque { ... } que sigue al catch contiene una
    llamada a logger (Serilog / log4net / ILogger / NLog / Console).

    Reduce FPs de `catch (Exception)` que sí loggea · el riesgo real del
    CWE-755 es el handler silencioso que oculta fallas en producción.
    """
    tail = content[catch_match_end:catch_match_end + max_span]
    brace_start = tail.find("{")
    if brace_start < 0:
        return False
    depth = 0
    body_start = -1
    body_end = -1
    for i in range(brace_start, len(tail)):
        ch = tail[i]
        if ch == "{":
            if depth == 0:
                body_start = i + 1
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                body_end = i
                break
    if body_start < 0 or body_end < 0:
        return False
    block = tail[body_start:body_end]
    return bool(_CATCH_LOG_PATTERNS.search(block))


# (cwe, pattern, rule_id, severity, description, file_exts)
# file_exts=None → detector corre sobre todo archivo · usar solo para
# patterns genuinamente language-agnostic (ej. hardcoded IPs en configs).
_DETECTORS: list[tuple[str, re.Pattern, str, str, str, frozenset[str] | None]] = [
    (
        "CWE-89",
        re.compile(
            r"""\.execute\(\s*f['"][^'"]{0,400}?"""
            r"""(?i:\bSELECT\b|\bINSERT\s+INTO\b|\bUPDATE\s+\w+\s+SET\b|"""
            r"""\bDELETE\s+FROM\b|\bFROM\s+\w|\bWHERE\s+\w|\bJOIN\s+\w|"""
            r"""\bMERGE\s+INTO\b)"""
        ),
        "STATIC-SQL-FSTRING",
        "CRITICAL",
        "SQL injection · f-string con SQL keyword en cursor.execute",
        _PY,
    ),
    (
        "CWE-89",
        re.compile(r"""\.execute\(\s*(?:"[^"\n]*"|'[^'\n]*')\s*\+"""),
        "STATIC-SQL-CONCAT",
        "CRITICAL",
        "SQL injection · string concat en cursor.execute",
        _PY,
    ),
    (
        "CWE-78",
        re.compile(r"""subprocess\.[a-z]+\([^)]*shell\s*=\s*True"""),
        "STATIC-CMD-SHELL-TRUE",
        "CRITICAL",
        "Command injection · subprocess con shell=True",
        _PY,
    ),
    (
        "CWE-79",
        re.compile(
            r"""return\s+f['"]<[a-zA-Z]+[^>]*>[^<]*\{"""
            r"""(?!html\.escape|markupsafe|bleach)"""
        ),
        "STATIC-XSS-FSTRING-HTML",
        "HIGH",
        "Reflected XSS · f-string HTML sin escape",
        _PY,
    ),
    (
        "CWE-319",
        re.compile(r"""['"]http://(?:172\.|10\.|192\.168)"""),
        "STATIC-CLEARTEXT-LEGACY-IP",
        "HIGH",
        "Clear-text · HTTP (no HTTPS) a IP legacy interna",
        _ANY,
    ),
    (
        "CWE-287",
        re.compile(r"""if\s+\w+\s+is\s+None\s*:\s*\n\s*return\s+True"""),
        "STATIC-AUTH-BYPASS-NONE",
        "HIGH",
        "Auth bypass · header ausente retorna True",
        _PY,
    ),
    (
        "CWE-22",
        re.compile(
            r"""os\.path\.join\(\s*\w+\s*,\s*(\w+)\s*\)|"""
            r"""open\(\s*f['"][^'"\n]*\{\w+\}[^'"\n]*['"]"""
        ),
        "STATIC-PATH-TRAVERSAL",
        "HIGH",
        "Path traversal · user input en open() sin validacion",
        _PY,
    ),
    (
        "CWE-502",
        re.compile(r"""pickle\.(loads?|load)\("""),
        "STATIC-PICKLE-DESERIALIZATION",
        "CRITICAL",
        "Insecure deserialization · pickle.load(s)",
        _PY,
    ),
    (
        "CWE-611",
        re.compile(r"""resolve_entities\s*=\s*True|load_dtd\s*=\s*True"""),
        "STATIC-XXE-LXML",
        "HIGH",
        "XXE · lxml XMLParser con resolve_entities/load_dtd=True",
        _PY,
    ),
    # ── C# / .NET (paridad con Mythos/Nemesis static runners) ────────
    (
        "CWE-89",
        re.compile(
            r"""new\s+SqlCommand\s*\(\s*["']SELECT\b[^"']*["']\s*\+|"""
            r"""\.CommandText\s*=\s*["'][^"']*["']\s*\+"""
        ),
        "STATIC-SQL-CSHARP-CONCAT",
        "CRITICAL",
        "SQL injection C# · concat en SqlCommand / CommandText",
        _CS,
    ),
    (
        "CWE-78",
        re.compile(r"""UseShellExecute\s*=\s*true""", re.IGNORECASE),
        "STATIC-CMD-CSHARP-SHELL-EXECUTE",
        "CRITICAL",
        "Command injection C# · UseShellExecute=true",
        _CS,
    ),
    (
        "CWE-79",
        re.compile(r"""Response\.Write\s*\(\s*Request\.(?:Params|Query|Form)"""),
        "STATIC-XSS-CSHARP-RESPONSE-WRITE",
        "HIGH",
        "Reflected XSS C# · Response.Write sobre Request.*",
        _CS,
    ),
    (
        "CWE-502",
        re.compile(r"""BinaryFormatter|NetDataContractSerializer"""),
        "STATIC-DESERIALIZATION-CSHARP",
        "CRITICAL",
        "Insecure deserialization C# · BinaryFormatter",
        _CS,
    ),
    (
        "CWE-611",
        re.compile(r"""XmlResolver\s*=\s*new\s+XmlUrlResolver"""),
        "STATIC-XXE-CSHARP-XMLRESOLVER",
        "HIGH",
        "XXE C# · XmlDocument con XmlUrlResolver",
        _CS,
    ),
    (
        "CWE-22",
        re.compile(
            r"""File\.(?:ReadAllText|ReadAllBytes|Open|OpenRead)\s*\(\s*\w+\s*\)|"""
            r"""Path\.Combine\s*\([^)]*Request\."""
        ),
        "STATIC-PATH-TRAVERSAL-CSHARP",
        "HIGH",
        "Path traversal C# · File.Read* o Path.Combine sobre Request.*",
        _CS,
    ),
    # ── Java detectors ───────────────────────────────────────────────
    (
        "CWE-89",
        re.compile(
            r"""\.(?:executeQuery|executeUpdate)\s*\(\s*["'][^"']*["']\s*\+"""
        ),
        "STATIC-SQL-JAVA-CONCAT",
        "CRITICAL",
        "SQL injection Java · Statement.executeQuery con concat",
        _JAVA,
    ),
    (
        "CWE-78",
        re.compile(r"""Runtime\.getRuntime\(\)\.exec\s*\("""),
        "STATIC-CMD-JAVA-RUNTIME-EXEC",
        "CRITICAL",
        "Command injection Java · Runtime.getRuntime().exec()",
        _JAVA,
    ),
    (
        "CWE-79",
        re.compile(
            r"""\.getWriter\(\)\.(?:print|write|println)\s*\([^)]*request\.getParameter"""
        ),
        "STATIC-XSS-JAVA-WRITER",
        "HIGH",
        "Reflected XSS Java · getWriter().print(request.getParameter)",
        _JAVA,
    ),
    (
        "CWE-502",
        re.compile(r"""ObjectInputStream\s*\([^)]*\)\.readObject"""),
        "STATIC-DESERIALIZATION-JAVA-OIS",
        "CRITICAL",
        "Insecure deserialization Java · ObjectInputStream.readObject",
        _JAVA,
    ),
    (
        "CWE-611",
        re.compile(
            r"""DocumentBuilderFactory\.newInstance\(\)"""
            r"""(?![\s\S]{0,300}setFeature[\s\S]{0,80}disallow)"""
        ),
        "STATIC-XXE-JAVA-DBF",
        "HIGH",
        "XXE Java · DocumentBuilderFactory sin setFeature secure",
        _JAVA,
    ),
    # ── COBOL ────────────────────────────────────────────────────────
    (
        "CWE-89",
        re.compile(
            r"""EXEC\s+SQL[^.]*['"][^'"]*['"]\s*\|\|\s*\w+""",
            re.IGNORECASE | re.DOTALL,
        ),
        "STATIC-SQL-COBOL-CONCAT",
        "CRITICAL",
        "SQL injection COBOL · EXEC SQL con concat de host variable",
        _COBOL,
    ),
    # ── PHP ──────────────────────────────────────────────────────────
    (
        "CWE-89",
        re.compile(
            r"""(?:mysql_query|mysqli_query|->query)\s*\([^)]*["'][^"']*["']\s*\.\s*\$"""
        ),
        "STATIC-SQL-PHP-CONCAT",
        "CRITICAL",
        "SQL injection PHP · mysql_query/mysqli_query/->query con concat",
        _PHP,
    ),
    (
        "CWE-78",
        re.compile(
            r"""(?:\bexec|\bshell_exec|\bsystem|\bpassthru|\bpopen|\bproc_open)\s*\(\s*\$"""
        ),
        "STATIC-CMD-PHP-EXEC",
        "CRITICAL",
        "Command injection PHP · exec/shell_exec/system con var",
        _PHP,
    ),
    (
        "CWE-79",
        re.compile(
            r"""(?:echo|print)\s+\$_(?:GET|POST|REQUEST|COOKIE)\s*\["""
        ),
        "STATIC-XSS-PHP-ECHO-SUPERGLOBAL",
        "HIGH",
        "Reflected XSS PHP · echo/print sobre $_GET/_POST/_REQUEST",
        _PHP,
    ),
    (
        "CWE-502",
        re.compile(r"""\bunserialize\s*\("""),
        "STATIC-DESERIALIZATION-PHP-UNSERIALIZE",
        "CRITICAL",
        "Insecure deserialization PHP · unserialize()",
        _PHP,
    ),
    (
        "CWE-22",
        re.compile(
            r"""(?:file_get_contents|fopen|readfile|include|require|include_once|require_once)\s*\(\s*\$_(?:GET|POST|REQUEST)"""
        ),
        "STATIC-PATH-TRAVERSAL-PHP",
        "HIGH",
        "Path traversal PHP · file_get_contents/include sobre $_GET/_POST",
        _PHP,
    ),
    (
        "CWE-611",
        re.compile(r"""LIBXML_NOENT|LIBXML_DTDLOAD"""),
        "STATIC-XXE-PHP-LIBXML-NOENT",
        "HIGH",
        "XXE PHP · simplexml/DOMDocument con LIBXML_NOENT/LIBXML_DTDLOAD",
        _PHP,
    ),
    # ── JavaScript / TypeScript · React frontends + Node ─────────────
    (
        "CWE-79",
        re.compile(r"""dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*\w"""),
        "STATIC-XSS-REACT-DANGEROUSLYHTML",
        "HIGH",
        "React XSS · dangerouslySetInnerHTML con valor dinamico",
        _JSTS,
    ),
    (
        "CWE-79",
        re.compile(r"""\.innerHTML\s*=\s*(?!["'][^"']*["']\s*;)\w"""),
        "STATIC-XSS-DOM-INNERHTML",
        "HIGH",
        "DOM XSS · element.innerHTML = variable",
        _JSTS,
    ),
    (
        "CWE-601",
        re.compile(
            r"""window\.location(?:\.href)?\s*=\s*(?!["']https?://[^"']*["'])\w"""
        ),
        "STATIC-OPEN-REDIRECT-JS",
        "HIGH",
        "Open redirect JS · window.location = variable sin validacion",
        _JSTS,
    ),
    (
        "CWE-78",
        re.compile(
            r"""child_process\.(?:exec|execSync|spawn|spawnSync)\s*\([^)]*\+\s*\w+"""
        ),
        "STATIC-CMD-NODE-CHILDPROCESS",
        "CRITICAL",
        "Command injection Node · child_process con concat",
        _JSTS,
    ),
    (
        "CWE-22",
        re.compile(
            r"""fs\.(?:readFile|readFileSync|createReadStream|unlink)\s*\(\s*req\."""
        ),
        "STATIC-PATH-TRAVERSAL-NODE-FS",
        "HIGH",
        "Path traversal Node · fs.read*/unlink sobre req.*",
        _JSTS,
    ),
    (
        "CWE-89",
        re.compile(
            r"""\.query\s*\(\s*["'][^"']*["']\s*\+|"""
            r"""\.execute\s*\(\s*["'][^"']*["']\s*\+\s*req\."""
        ),
        "STATIC-SQL-NODE-CONCAT",
        "CRITICAL",
        "SQL injection Node · db.query/execute con concat",
        _JSTS,
    ),
    # ── CWE-489 · Active Debug Code ──────────────────────────────────
    # Flask debug=True (Werkzeug RCE) · customErrors mode="Off" (info disclosure).
    (
        "CWE-489",
        re.compile(
            r"""\.run\(\s*[^)]*\bdebug\s*=\s*True|"""
            r"""app\.config\[\s*['"]DEBUG['"]\s*\]\s*=\s*True|"""
            r"""app\.debug\s*=\s*True"""
        ),
        "DEBUG-CODE-FLASK-ACTIVE",
        "CRITICAL",
        "Active debug · Flask debug=True (Werkzeug RCE via PIN bypass)",
        _PY,
    ),
    (
        "CWE-489",
        re.compile(r"""(?m)^[ \t]*DEBUG\s*=\s*True\b"""),
        "DEBUG-CODE-DJANGO-SETTING",
        "HIGH",
        "Active debug · Django settings DEBUG=True (info disclosure)",
        _PY,
    ),
    (
        "CWE-489",
        re.compile(
            r"""<customErrors\s+[^>]*\bmode\s*=\s*["']Off["']""",
            re.IGNORECASE,
        ),
        "DEBUG-CODE-NET-CUSTOMERRORS-OFF",
        "HIGH",
        "Active debug · ASP.NET customErrors mode=Off (YSOD info disclosure)",
        _NETCFG,
    ),
    (
        "CWE-489",
        re.compile(
            r"""<compilation\s+[^>]*\bdebug\s*=\s*["']true["']""",
            re.IGNORECASE,
        ),
        "DEBUG-CODE-NET-COMPILATION-DEBUG",
        "MEDIUM",
        "Active debug · ASP.NET compilation debug=true (perf + audit concern)",
        _NETCFG,
    ),
    # ── CWE-532 · Sensitive Data in Logs ─────────────────────────────
    # Heuristica · matchea cuando un logger/print recibe una variable
    # cuyo nombre contiene credential/token/secret/password/api_key.
    # Se evita literal strings (como `print("password ok")`) via
    # negative lookahead a quote · se captura f-string interpolation
    # y concat con operador.
    (
        "CWE-532",
        re.compile(
            r"""(?:\bprint|logger\.\w+|logging\.\w+|\blog\.\w+|"""
            r"""sys\.stdout\.write)\s*\(\s*"""
            r"""(?:f["'][^"']*\{\s*\w*|(?!["'])\w*)"""
            r"""(?:password|passwd|pwd|secret|token|api_?key|"""
            r"""credential|private_?key|session_?id|bearer|"""
            r"""access_?token|refresh_?token)"""
        ),
        "SENSITIVE-DATA-LOG-PY",
        "HIGH",
        "Info leak · print/logger con variable/f-string de credencial",
        _PY,
    ),
    (
        "CWE-532",
        re.compile(
            r"""(?:Console\.WriteLine|_?[Ll]ogger\.\w+|Log\.\w+|"""
            r"""Debug\.Write(?:Line)?|Trace\.Write(?:Line)?)\s*\(\s*"""
            r"""(?:\$"[^"]*\{\s*\w*|(?!["'])\w*|\w+\s*\+\s*\w*)"""
            r"""(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Ss]ecret|[Tt]oken|"""
            r"""[Aa]pi[Kk]ey|[Cc]redential|[Pp]rivate[Kk]ey|"""
            r"""[Ss]ession[Ii]d|[Bb]earer|[Aa]ccess[Tt]oken)"""
        ),
        "SENSITIVE-DATA-LOG-CSHARP",
        "HIGH",
        "Info leak C# · logger/Console/Debug con variable de credencial",
        _CS,
    ),
    (
        "CWE-532",
        re.compile(
            r"""(?:System\.out\.print(?:ln)?|System\.err\.print(?:ln)?|"""
            r"""logger\.\w+|LOGGER\.\w+|\blog\.\w+)\s*\(\s*"""
            r"""(?:"[^"]*"\s*\+\s*\w*|(?!["'])\w*)"""
            r"""(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Ss]ecret|[Tt]oken|"""
            r"""[Aa]pi[Kk]ey|[Cc]redential|[Pp]rivate[Kk]ey|"""
            r"""[Ss]ession[Ii]d|[Bb]earer|[Aa]ccess[Tt]oken)"""
        ),
        "SENSITIVE-DATA-LOG-JAVA",
        "HIGH",
        "Info leak Java · System.out/logger con variable de credencial",
        _JAVA,
    ),
    (
        "CWE-532",
        re.compile(
            r"""(?:\becho\b|\bprint\b|error_log|var_dump|print_r|syslog|"""
            r"""file_put_contents)\s*\(?\s*[^)]*"""
            r"""\$\w*"""
            r"""(?:password|passwd|pwd|secret|token|api_?key|"""
            r"""credential|private_?key|session_?id|bearer|"""
            r"""access_?token|refresh_?token)""",
            re.IGNORECASE,
        ),
        "SENSITIVE-DATA-LOG-PHP",
        "HIGH",
        "Info leak PHP · echo/error_log/syslog con $var de credencial",
        _PHP,
    ),
    (
        "CWE-532",
        re.compile(
            r"""console\.(?:log|info|debug|warn|error|trace)\s*\(\s*"""
            r"""(?:`[^`]*\$\{\s*\w*|(?!["'`])\w*)"""
            r"""(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Ss]ecret|[Tt]oken|"""
            r"""[Aa]pi[Kk]ey|[Cc]redential|[Pp]rivate[Kk]ey|"""
            r"""[Ss]ession[Ii]d|[Bb]earer|[Aa]ccess[Tt]oken|"""
            r"""[Rr]efresh[Tt]oken)"""
        ),
        "SENSITIVE-DATA-LOG-JSTS",
        "HIGH",
        "Info leak JS/TS · console.X con variable/template de credencial",
        _JSTS,
    ),
    # ── CWE-306 · Missing Auth for Critical Function ─────────────────
    # Estrategia · detectar rutas mutating (POST/PUT/DELETE/PATCH)
    # donde la siguiente linea NO sea un decorator de auth. Usa
    # re.DOTALL implicito via `\n(?!...)` · cubre Flask/FastAPI +
    # ASP.NET controllers + Express routes.
    (
        "CWE-306",
        re.compile(
            r"""@(?:app|router|bp|api)\."""
            r"""(?:route|post|put|delete|patch)\s*\([^)]*\)\s*\n"""
            r"""(?!\s*@(?:login_required|jwt_required|requires_auth|"""
            r"""auth_required|requires_scope|admin_required|"""
            r"""token_required|require_api_key|protected|"""
            r"""authenticated|require_role))"""
            r"""\s*(?:async\s+)?def\s+\w+\s*\("""
            # FastAPI idiom · Depends(get_principal|current_user|...)
            # en los parametros cuenta como auth · no dispara.
            r"""(?![\s\S]{0,800}?Depends\s*\(\s*\w*"""
            r"""(?:principal|current_user|user|auth|security|"""
            r"""verify_token|get_api_key|require_|session))""",
            re.MULTILINE,
        ),
        "AUTH-MISSING-FLASK-ROUTE",
        "HIGH",
        "Missing auth · Flask/FastAPI route mutating sin decorator/Depends auth",
        _PY,
    ),
    (
        "CWE-306",
        re.compile(
            r"""\[Http(?:Post|Put|Delete|Patch)\s*(?:\(|\])[^\]]*\]\s*\n"""
            r"""(?!\s*\[(?:Authorize|ApiKeyRequired|RequireAuthorization|"""
            r"""AuthorizeRoles|CustomAuth))"""
            r"""\s*(?:public|internal|protected)\s+"""
            r"""(?:async\s+)?[A-Za-z_][\w<>,\s]*\s+\w+\s*\(""",
            re.MULTILINE,
        ),
        "AUTH-MISSING-NET-CONTROLLER",
        "HIGH",
        "Missing auth · ASP.NET controller mutating sin [Authorize]",
        _CS,
    ),
    (
        "CWE-306",
        re.compile(
            r"""(?:app|router)\.(?:post|put|delete|patch)\s*\(\s*"""
            r"""['"`][^'"`]+['"`]\s*,\s*"""
            r"""(?!(?:[\w.]*(?:auth|jwt|authenticate|verify|protect|"""
            r"""requireAuth|ensureAuth|checkAuth|isAuthenticated|"""
            r"""passport\.authenticate))\s*[,(])"""
            r"""(?:async\s*)?(?:\(|function)"""
        ),
        "AUTH-MISSING-EXPRESS-ROUTE",
        "HIGH",
        "Missing auth · Express route mutating sin middleware auth",
        _JSTS,
    ),
    # ── CWE-209 · Verbose Error Disclosure ───────────────────────────
    # Foco de este detector · stack traces / exception full detail
    # propagados al response/client.
    (
        "CWE-209",
        re.compile(r"""traceback\.format_exc\s*\(\s*\)|"""
                   r"""sys\.exc_info\s*\(\s*\)"""),
        "VERBOSE-ERROR-TRACEBACK-PY",
        "HIGH",
        "Info leak · traceback.format_exc/sys.exc_info expuesto (probable response)",
        _PY,
    ),
    (
        "CWE-209",
        re.compile(
            r"""return\s*\{[^}]*["'](?:error|detail|message|exception)["']"""
            r"""[^}]*:\s*(?:str|repr)\s*\(\s*e\s*\)|"""
            r"""HTTPException\s*\([^)]*detail\s*=\s*(?:str|repr)\s*\(\s*e\s*\)"""
        ),
        "VERBOSE-ERROR-EXCEPTION-IN-RESPONSE-PY",
        "MEDIUM",
        "Info leak · str(e)/repr(e) en response body de handler",
        _PY,
    ),
    (
        "CWE-209",
        re.compile(
            r"""res\.(?:send|json|write|end)\s*\([^)]*"""
            r"""(?:err|error|e|exception|ex)\.(?:stack|toString\s*\(\s*\))"""
        ),
        "VERBOSE-ERROR-STACK-JSTS",
        "HIGH",
        "Info leak JS/TS · res.send/json con err.stack o err.toString",
        _JSTS,
    ),
    (
        "CWE-209",
        re.compile(
            r"""->(?:getTraceAsString|getTrace)\s*\(\s*\)|"""
            r"""ini_set\s*\(\s*['"]display_errors['"]\s*,\s*['"]?(?:1|On|true)"""
        ),
        "VERBOSE-ERROR-DISCLOSURE-PHP",
        "HIGH",
        "Info leak PHP · getTraceAsString/display_errors=On",
        _PHP,
    ),
    (
        "CWE-209",
        re.compile(
            r"""e\.printStackTrace\s*\(\s*(?:response\.|resp\.|writer)|"""
            r"""(?:response|resp)\.getWriter\s*\(\s*\)\.(?:print|println|write)"""
            r"""\s*\([^)]*\be\.(?:toString|getMessage)\s*\(\s*\)"""
        ),
        "VERBOSE-ERROR-STACKTRACE-JAVA",
        "HIGH",
        "Info leak Java · printStackTrace/getMessage sobre response writer",
        _JAVA,
    ),
    (
        "CWE-209",
        re.compile(
            r"""StatusCode\s*\(\s*\d+\s*,\s*ex\.(?:ToString|StackTrace|Message)|"""
            r"""Response\.Write\s*\(\s*ex\.(?:ToString|StackTrace)|"""
            r"""return\s+(?:BadRequest|Ok|Problem|Content)\s*\(\s*ex\.(?:ToString|StackTrace)"""
        ),
        "VERBOSE-ERROR-EXCEPTION-CSHARP",
        "HIGH",
        "Info leak C# · Response/StatusCode con ex.ToString/StackTrace",
        _CS,
    ),
    # ── CWE-284 · Insecure Bind External ─────────────────────────────
    # Riesgo · servicio expuesto en toda interface · combinado con
    # debug=True escala a RCE (CWE-489). Standalone es HIGH exposure.
    (
        "CWE-284",
        re.compile(
            r"""(?:\.run|\.listen|\.bind|uvicorn\.run|hypercorn\.run|"""
            r"""make_server|serve)\s*\([^)]*"""
            r"""["']0\.0\.0\.0["']"""
        ),
        "INSECURE-BIND-PYTHON",
        "HIGH",
        "Insecure bind · Flask/FastAPI/uvicorn/socket listen en 0.0.0.0",
        _PY,
    ),
    (
        "CWE-284",
        re.compile(
            r"""ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]"""
        ),
        "INSECURE-BIND-DJANGO-WILDCARD-HOST",
        "HIGH",
        "Insecure access · Django ALLOWED_HOSTS = ['*'] acepta cualquier Host",
        _PY,
    ),
    (
        "CWE-284",
        re.compile(
            r"""\.listen\s*\([^)]*["'`]0\.0\.0\.0["'`]"""
        ),
        "INSECURE-BIND-NODE-EXPRESS",
        "HIGH",
        "Insecure bind · Node server.listen(port, '0.0.0.0')",
        _JSTS,
    ),
    # ── CWE-547 · Hardcoded Security-Relevant Constants ──────────────
    # Foco heuristico · hostnames internos + URLs de environment
    # prefixed · revelan topologia de red y atan el codigo al
    # ambiente. STATIC-CLEARTEXT-LEGACY-IP ya cubre IPs privadas
    # en URLs http:// · este detector complementa.
    (
        "CWE-547",
        re.compile(
            # negative lookahead · NO detectar los dominios internos de
            # ejemplo (*.example.internal): son la solución correcta
            # (DNS privado), no una fuga.
            r"""(?!["'][a-zA-Z0-9_.-]+\.example\.internal["'])"""
            r"""["'][a-zA-Z0-9_-]+"""
            r"""(?:\.[a-zA-Z0-9_-]+)*"""
            r"""\.(?:corp|internal|local|intranet|lan)"""
            r"""(?:\.[a-zA-Z]{2,})?"""
            r"""(?::\d+)?["']"""
        ),
        "HARDCODED-INTERNAL-HOSTNAME",
        "MEDIUM",
        "Hardcoded · hostname interno/corporativo en string literal",
        _ANY,
    ),
    (
        "CWE-547",
        re.compile(
            r"""["']https?://"""
            r"""(?:staging|qa|uat|dev|stg|prod|preprod|test)"""
            r"""[-.][a-zA-Z0-9.-]+"""
            r"""(?::\d+)?"""
            r"""[/"']"""
        ),
        "HARDCODED-ENV-URL-PREFIX",
        "LOW",
        "Hardcoded · URL con prefijo de environment (staging/qa/prod/dev)",
        _ANY,
    ),
    # ── CWE-256/522 · Credentials Plaintext Storage ──────────────────
    # Complementa CWE-798 (que cubre credenciales hardcoded en
    # literales de source code) · este foco es STORAGE persistente
    # sin cifrado.
    (
        "CWE-522",
        re.compile(
            # v1.7.3 · negative lookahead ampliado: arn:aws:secretsmanager,
            # arn:aws:kms, {{ssm:...}}, ${env.*}, @Microsoft.KeyVault son
            # referencias legitimas (la solucion post-refactor) · no
            # credenciales plaintext.
            r"""<add\s+[^>]*\bkey\s*=\s*["'][^"']*"""
            r"""(?:[Pp]assword|[Pp]wd|[Ss]ecret|[Tt]oken|[Aa]pi[Kk]ey|"""
            r"""[Cc]redential|[Pp]rivate[Kk]ey)[^"']*["']\s+"""
            r"""value\s*=\s*["'](?!\{|\$|</?placeholder|</?your|"""
            r"""arn:aws:|@Microsoft\.KeyVault|"""
            r"""\{\{ssm:|ssm://|aws-secret://)"""
            r"""[^"']+["']""",
            re.IGNORECASE,
        ),
        "CREDENTIAL-PLAINTEXT-WEBCONFIG",
        "HIGH",
        "Credenciales plaintext · web.config <add key=... value=...>",
        _NETCFG,
    ),
    (
        "CWE-256",
        re.compile(
            r"""open\s*\(\s*["'][^"']*"""
            r"""(?:password|passwd|secret|credential|api[-_]?key|"""
            r"""token|pwd|\.env|\.pem|private[-_]?key)"""
            r"""[^"']*["']\s*,\s*["'][wa]"""
        ),
        "CREDENTIAL-PLAINTEXT-FILE-WRITE-PY",
        "HIGH",
        "Credential file · open() de archivo credential en modo write/append",
        _PY,
    ),
    (
        "CWE-522",
        re.compile(
            r"""["'][^"']*(?:Server|Data\s+Source|Host)\s*=\s*[^;"']+;"""
            r"""[^"']*(?:Password|Pwd)\s*=\s*"""
            r"""(?!\{|\$|<|%|@|["'])[^;"']{3,}""",
            re.IGNORECASE,
        ),
        "CREDENTIAL-PLAINTEXT-CONNECTION-STRING",
        "HIGH",
        "Credenciales plaintext · connection string con Password=... literal",
        _ANY,
    ),
    # ── CWE-703 · Bare/Silent Exception Handlers ─────────────────────
    # Silent failures enmascaran bugs · impiden observabilidad.
    (
        "CWE-703",
        re.compile(
            r"""(?m)^[ \t]*except[ \t]*:[ \t]*$|"""
            r"""except\s*(?:\([^)]+\)|BaseException|Exception|\w+)?"""
            r"""\s*(?:as\s+\w+)?\s*:\s*\n\s*pass\s*(?:\n|$)"""
        ),
        "BARE-EXCEPT-HANDLER-PY",
        "MEDIUM",
        "Silent failure · except: bare o except + pass (swallow)",
        _PY,
    ),
    (
        "CWE-703",
        re.compile(
            r"""catch\s*(?:\([^)]*\))?\s*\{\s*\}"""
        ),
        "BARE-EXCEPT-HANDLER-CSHARP",
        "MEDIUM",
        "Silent failure C# · catch{} o catch(Ex){} body vacio",
        _CS,
    ),
    (
        "CWE-703",
        re.compile(
            r"""catch\s*\(\s*[\w.]+(?:\s+\w+)?\s*\)\s*\{\s*\}"""
        ),
        "BARE-EXCEPT-HANDLER-JAVA",
        "MEDIUM",
        "Silent failure Java · catch(Exception e){} body vacio",
        _JAVA,
    ),
    (
        "CWE-703",
        re.compile(
            r"""catch\s*(?:\([^)]*\))?\s*\{\s*\}"""
        ),
        "BARE-EXCEPT-HANDLER-JSTS",
        "MEDIUM",
        "Silent failure JS/TS · catch{} o catch(err){} body vacio",
        _JSTS,
    ),
    (
        "CWE-703",
        re.compile(
            r"""catch\s*\(\s*\\?\w+(?:\\\w+)*\s+\$\w+\s*\)\s*\{\s*\}"""
        ),
        "BARE-EXCEPT-HANDLER-PHP",
        "MEDIUM",
        "Silent failure PHP · catch(Exception $e){} body vacio",
        _PHP,
    ),
    # ── CWE-400 · Uncontrolled Resource Consumption ──────────────────
    # Foco · llamadas de red/subprocess sin timeout.
    (
        "CWE-400",
        re.compile(
            r"""\brequests\.(?:get|post|put|delete|patch|head|options|request)"""
            r"""\s*\((?![^)]*\btimeout\s*=)[^)]{0,600}\)"""
        ),
        "MISSING-TIMEOUT-REQUESTS-PY",
        "HIGH",
        "No timeout · requests.{get|post|...} sin timeout=",
        _PY,
    ),
    (
        "CWE-400",
        re.compile(
            r"""urllib\.request\.urlopen\s*\((?![^)]*\btimeout\s*=)"""
            r"""[^)]{0,400}\)"""
        ),
        "MISSING-TIMEOUT-URLLIB-PY",
        "HIGH",
        "No timeout · urllib.request.urlopen sin timeout=",
        _PY,
    ),
    (
        "CWE-400",
        re.compile(
            r"""subprocess\.(?:run|call|check_call|check_output|Popen)"""
            r"""\s*\((?![^)]*\btimeout\s*=)[^)]{0,600}\)"""
        ),
        "MISSING-TIMEOUT-SUBPROCESS-PY",
        "MEDIUM",
        "No timeout · subprocess.run/call/Popen sin timeout=",
        _PY,
    ),
    (
        "CWE-400",
        re.compile(
            r"""\bfetch\s*\((?![^)]*(?:signal|AbortSignal|timeout))"""
            r"""[^)]{0,400}\)"""
        ),
        "MISSING-TIMEOUT-FETCH-JSTS",
        "MEDIUM",
        "No timeout · fetch() sin AbortSignal/timeout",
        _JSTS,
    ),
    (
        "CWE-400",
        re.compile(
            r"""\baxios(?:\.(?:get|post|put|delete|patch|head))?"""
            r"""\s*\((?![^)]*\btimeout)[^)]{0,400}\)"""
        ),
        "MISSING-TIMEOUT-AXIOS-JSTS",
        "MEDIUM",
        "No timeout · axios.X() sin timeout",
        _JSTS,
    ),
    # ── CWE-770 · Missing Rate Limit ─────────────────────────────────
    # Rutas mutating (POST/PUT/DELETE/PATCH) sin decorator
    # de rate limit. LOW severity · frequently delegated a gateway.
    (
        "CWE-770",
        re.compile(
            r"""@(?:app|router|bp|api)\."""
            r"""(?:route|post|put|delete|patch)\s*\([^)]*\)\s*\n"""
            # Consume cualquier cantidad de decorators NO-limiter
            r"""(?:\s*@(?!(?:limiter\.limit|rate_limit|limit|throttle|"""
            r"""ratelimit|slowapi|throttled))\w[^\n]*\n)*"""
            r"""\s*(?:async\s+)?def\s+\w+\s*\("""
            # FastAPI Depends(RateLimiter) en params cuenta como rate limit
            r"""(?![\s\S]{0,800}?Depends\s*\(\s*\w*"""
            r"""(?:RateLimiter|Throttle|Limit|Throttled))""",
            re.MULTILINE,
        ),
        "MISSING-RATE-LIMIT-FLASK-ROUTE",
        "LOW",
        "No rate limit · Flask/FastAPI route mutating sin @limiter/Depends",
        _PY,
    ),
    (
        "CWE-770",
        re.compile(
            r"""(?:app|router)\.(?:post|put|delete|patch)\s*\(\s*"""
            r"""['"`][^'"`]+['"`]\s*,\s*"""
            # Consume cualquier middleware NO-rateLimit
            r"""(?:(?![\w.]*(?:rateLimit|limiter|throttle|slowDown|"""
            r"""expressRateLimit))\w[\w.]*(?:\s*\([^)]*\))?\s*,\s*)*"""
            r"""(?:async\s*)?(?:\(|function)"""
        ),
        "MISSING-RATE-LIMIT-EXPRESS-ROUTE",
        "LOW",
        "No rate limit · Express route mutating sin middleware rateLimit",
        _JSTS,
    ),
    # ═════════════════════════════════════════════════════════════════
    # .NET · concurrencia, manejo de errores y llamadas externas
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-664",
        re.compile(
            r"""(?s)(?:foreach|for)\s*\([^)]+\)\s*\{[^{}]{0,600}?"""
            r"""\.(?:Remove(?:At)?|Clear)\s*\("""
        ),
        "STATIC-REMOVE-IN-ITERATION-CSHARP",
        "HIGH",
        "Collection modification durante iteracion · InvalidOperationException "
        "en runtime · usar ToList() snapshot o filtro declarativo",
        _CS,
    ),
    (
        "CWE-362",
        re.compile(
            r"""(?:private|public|internal)\s+static\s+"""
            r"""(?!readonly\s+(?:Lazy<|ImmutableDictionary|ImmutableList|"""
            r"""ImmutableArray|ReadOnlyDictionary))"""
            r"""[A-Z]\w+\s+_?[Ii]nstance\b"""
        ),
        "STATIC-SINGLETON-NO-THREADSAFETY-CSHARP",
        "MEDIUM",
        "Singleton static mutable sin Lazy<T> / lock · race condition "
        "potencial bajo concurrencia",
        _CS,
    ),
    (
        "CWE-755",
        re.compile(
            r"""catch\s*\(\s*(?:System\.)?Exception(?:\s+\w+)?\s*\)"""
        ),
        "STATIC-GENERIC-EXCEPTION-CATCH-CSHARP",
        "MEDIUM",
        "Catch generico de Exception · oculta errores especificos · "
        "preferir exceptions tipadas + log estructurado",
        _CS,
    ),
    (
        "CWE-1176",
        re.compile(r"""\.ToList\(\)"""),
        "STATIC-EXCESSIVE-TOLIST-CSHARP",
        "LOW",
        "Materializacion eager de IEnumerable · memory/CPU overhead si "
        "se encadena · evaluar si se puede mantener lazy",
        _CS,
    ),
    (
        "CWE-1188",
        re.compile(
            r"""\b(?:Soap|SFTP|WebService|Session)\w*"""
            r"""(?:Client|Adapter)\.\w+\s*\("""
        ),
        "STATIC-MISSING-RETRY-EXTERNAL-CALL-CSHARP",
        "MEDIUM",
        "Llamada a servicio externo (SFTP/SOAP Client/Adapter) · "
        "verificar wrapper de retry (Polly / try-retry-backoff) · "
        "fallas transitorias no mitigadas",
        _CS,
    ),
    # ═════════════════════════════════════════════════════════════════
    # .NET · secretos y datos personales en bitácoras · SFTP sin verificar host ·
    # SMTP sin TLS · detalle de excepciones expuesto
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-532",
        re.compile(
            r"""\b(?:log|Log|logger|_log|_logger)"""
            r"""(?:4net)?\.(?:Info|Debug|Warn|Error|Fatal|Trace)\b[^;]*"""
            r"""(?:password|passwd|secret|token|securityToken|apikey|"""
            r"""api_key|credential|passPhrase|privateKey)""",
            re.IGNORECASE,
        ),
        "STATIC-SENSITIVE-LOG-CSHARP",
        "HIGH",
        "Logging de credencial/token/secret · CWE-532 · CWE-312 · "
        "redact antes de emitir al log (log4net enricher o Serilog "
        "destructuring)",
        _CS,
    ),
    (
        "CWE-532",
        re.compile(
            r"""\b(?:log|Log|logger|_log|_logger)"""
            r"""(?:4net)?\.(?:Info|Debug|Warn|Error|Fatal)\b[^;]*"""
            r"""(?:customerName|customerId|dateOfBirth|"""
            r"""curp|rfc|ssn|passport|creditCard|cardNumber)""",
        ),
        "STATIC-PII-LOG-CSHARP",
        "HIGH",
        "Logging de PII (cliente · fecha de nacimiento · CURP · RFC · SSN · "
        "pasaporte · tarjeta) · CWE-532 · LFPDPPP violation · redact o "
        "migrar a Serilog con enricher PII-aware",
        _CS,
    ),
    (
        "CWE-295",
        re.compile(
            r"""new\s+SftpClient\s*\([^)]*\)"""
        ),
        "STATIC-SFTP-NO-HOSTKEY-VERIFICATION-CSHARP",
        "HIGH",
        "SftpClient sin HostKeyReceived handler · sin verificacion · "
        "MITM susceptible · CWE-295 · agregar "
        "client.HostKeyReceived += (s,e) => {e.CanTrust = ...}",
        _CS,
    ),
    (
        "CWE-319",
        re.compile(
            # solo flag si NO hay evidencia de TLS en el mismo archivo
            # (EnableSsl · StartTls · SecureSocketOptions)
            r"""new\s+SmtpClient\s*\([^)]*\)(?![\s\S]{0,2000}?"""
            r"""(?:EnableSsl\s*=\s*true|"""
            r"""SecureSocketOptions\.(?:StartTls|SslOnConnect|Auto)|"""
            r"""\.ConnectAsync\s*\([^)]*(?:587|StartTls|Ssl)))"""
        ),
        "STATIC-SMTP-NO-TLS-CSHARP",
        "MEDIUM",
        "SmtpClient construido sin evidencia de TLS en el archivo · "
        "verificar EnableSsl=true · SecureSocketOptions.StartTls · o "
        "ConnectAsync(..., 587, StartTls) · cleartext SMTP · CWE-319",
        _CS,
    ),
    (
        "CWE-209",
        re.compile(
            r"""\{(?:ex|exception|e)\.(?:StackTrace|ToString)\}|"""
            r"""\+\s*(?:ex|exception|e)\.(?:StackTrace|ToString)\(\)"""
        ),
        "STATIC-EXCEPTION-DETAILS-EXPOSURE-CSHARP",
        "HIGH",
        "Stack trace / exception details expuestos en string "
        "interpolation (email body · response · UI) · CWE-209 · "
        "disclosure de paths internos · assembly names · SQL fragments",
        _CS,
    ),
    (
        "CWE-755",
        re.compile(r"""throw\s+ex\s*;"""),
        "STATIC-THROW-EX-DESTROYS-STACK-CSHARP",
        "MEDIUM",
        "'throw ex' destruye stack trace original · usar 'throw;' "
        "para preservar · CWE-755 error handling antipattern",
        _CS,
    ),
    # ═════════════════════════════════════════════════════════════════
    # .NET · TimeSpan mal usado · IP literal en config · comparación de nombres por subcadena
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-697",
        re.compile(
            r"""\.(?:Subtract|Add)\s*\([^)]+\)\s*\.Hours\b(?!\s*\.TotalHours)|"""
            r"""TimeSpan[^.]*\.Hours\b(?!\s*\.TotalHours)|"""
            r"""\w+\.(?:Hours|Minutes|Seconds|Days)\b\s*(?:<|>|<=|>=|==|!=)\s*\d"""
        ),
        "STATIC-TIMESPAN-HOURS-MISUSE-CSHARP",
        "HIGH",
        "TimeSpan.Hours retorna componente 0-23 · NO total · "
        "para ventana >24h usar .TotalHours · CWE-697 incorrect "
        "comparison · bug silencioso en ventanas de tiempo",
        _CS,
    ),
    (
        "CWE-547",
        re.compile(
            r"""(?:host|endpoint|server|ipAddress|address|value)\s*=\s*"""
            r"""["']?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?["']?""",
            re.IGNORECASE,
        ),
        "STATIC-IP-LITERAL-IN-CONFIG",
        "HIGH",
        "IP literal (v4) en atributo de config · viola DNS-first · "
        "usar Route53 PHZ interno · CWE-547 · CWE-1104",
        frozenset({".config", ".xml", ".appsettings"}),
    ),
    (
        "CWE-354",
        re.compile(
            r"""\.(?:FirstName|firstName|first_name)\.(?:Contains|IndexOf|"""
            r"""StartsWith)\([^)]+\)[^}]{0,80}?"""
            r"""\.(?:LastName|lastName|last_name)\.(?:Contains|IndexOf|StartsWith)\(|"""
            r"""\.(?:LastName|lastName|last_name)\.(?:Contains|IndexOf|"""
            r"""StartsWith)\([^)]+\)[^}]{0,80}?"""
            r"""\.(?:FirstName|firstName|first_name)\.(?:Contains|IndexOf|StartsWith)\("""
        ),
        "STATIC-SUBSTRING-NAME-MATCHING-CSHARP",
        "HIGH",
        "Substring matching sobre firstName + lastName (.Contains) es "
        "antipattern de identidad · 'MARIA' matchea 'MARIAL' · "
        "registro asignado a la persona equivocada · CWE-354 · usar "
        "igualdad o un identificador único",
        _CS,
    ),
    # ═════════════════════════════════════════════════════════════════
    # AWS / CDK · buenas prácticas (KMS, etiquetas, S3, IAM) y política de
    # organización de ejemplo (servicios, prefijos, wrapper de CDK).
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-311",
        re.compile(
            r"""alias/aws/(?:s3|rds|lambda|dynamodb|sqs|sns|kms|secretsmanager|"""
            r"""ebs|ssm|cloudwatch|cloudtrail|backup|xray)|"""
            r"""kms\.Alias\.from_alias_name\s*\([^)]*["']alias/aws/"""
        ),
        "AWS-CDK-KMS-AWS-MANAGED-FORBIDDEN",
        "CRITICAL",
        "KMS aws-managed key · sin política ni rotación propias · usar una "
        "llave administrada por el cliente (CMK) · CWE-311",
        frozenset({".py", ".ts", ".js", ".json", ".yaml", ".yml"}),
    ),
    (
        "CWE-778",
        re.compile(
            r"""class\s+\w+\s*\(\s*Stack\s*\)"""
        ),
        "ORG-CDK-STACK-REQUIRES-MANDATORY-TAGS",
        "MEDIUM",
        "Stack CDK detectado · verificar que aplica las etiquetas obligatorias "
        "de la organización (política de ejemplo: CostCenter · Owner · "
        "Project · Environment · Application)",
        frozenset({".py"}),
    ),
    (
        "CWE-311",
        re.compile(
            # Solo firefly si usa S3_MANAGED explícito (AWS-managed keys) ·
            # no firefly 'encryption=BucketEncryption.KMS' ni 'encryption_key=cmk'
            # v3.4.0 · regex simple · false negatives tolerable · deep review catch rest
            r"""encryption\s*=\s*(?:s3\.)?BucketEncryption\.S3_MANAGED|"""
            r"""encryption\s*=\s*(?:s3\.)?BucketEncryption\.UNENCRYPTED"""
        ),
        "AWS-S3-MISSING-KMS-ENCRYPTION",
        "HIGH",
        "S3 bucket con encryption S3_MANAGED o UNENCRYPTED · se exige "
        "KMS CMK (BucketEncryption.KMS + encryption_key=cmk) · CWE-311",
        frozenset({".py"}),
    ),
    (
        # Uso de llaves administradas por AWS (alias/aws/*) · sólo llaves administradas
        # por el cliente, salvo ACM.
        "CWE-1277",
        re.compile(
            r"""alias/aws/(?!acm\b)[a-z0-9\-]+|"""
            r"""kms\.Alias\.from_alias_name\s*\([^)]*["']alias/aws/(?!acm\b)[^"']+["']|"""
            r"""key_id\s*=\s*["']alias/aws/(?!acm\b)[^"']+["']"""
        ),
        "AWS-KMS-AWS-MANAGED-PROHIBITED",
        "HIGH",
        "Uso de AWS-managed KMS (alias/aws/*) · sólo llaves administradas por el "
        "cliente, excepto ACM · CWE-1277",
        frozenset({".py", ".ts", ".js", ".json", ".yaml", ".yml", ".tf"}),
    ),
    (
        # Política de ejemplo (Acme Corp ficticia): servicios AWS heredados o en retiro
        # no se usan en cargas nuevas (OpsWorks, SimpleDB, Lightsail).
        "CWE-710",
        re.compile(
            r"""from\s+aws_cdk\s+import\s+aws_(?:opsworks|sdb|lightsail)\b|"""
            r"""aws_cdk\.aws_(?:opsworks|sdb|lightsail)\.|"""
            r"""opsworks\.CfnStack\s*\(|"""
            r"""sdb\.CfnDomain\s*\(|"""
            r"""lightsail\.CfnInstance\s*\(|"""
            r"""boto3\.client\(\s*["'](?:opsworks|sdb|lightsail)["']|"""
            r'resource\s+"aws_(?:opsworks_\w+|simpledb_domain|lightsail_instance)"'
        ),
        "ORG-SERVICE-PROHIBITED",
        "HIGH",
        "Servicio AWS fuera de la política de la organización (ejemplo: "
        "OpsWorks · SimpleDB · Lightsail, en retiro o no aptos para "
        "producción) · usar el catálogo de servicios · CWE-710",
        frozenset({".py", ".ts", ".js", ".yaml", ".yml", ".tf"}),
    ),
    (
        "CWE-272",
        re.compile(
            r"""iam\.Role\s*\([^)]*role_name\s*=\s*["'](?!acme-role-)[^"']+["']"""
        ),
        "ORG-IAM-ROLE-WRONG-PREFIX",
        "HIGH",
        "IAM role sin el prefijo de la organización (ejemplo: acme-role-*) · "
        "CWE-272",
        frozenset({".py"}),
    ),
    (
        "CWE-710",
        re.compile(
            # [ \t]* y no \s*: con \s* el match empieza en la línea anterior (p. ej. el shebang,
            # que strip_inline_comments deja en blanco) y el filtro de comentarios lo descarta.
            r"""^[ \t]*(?:cdk|npx[ \t]+cdk)[ \t]+(?:deploy|bootstrap|synth|destroy|diff)""",
            re.MULTILINE,
        ),
        "ORG-CDK-DIRECT-COMMAND",
        "MEDIUM",
        "Script invoca 'cdk' directo · la política de ejemplo exige el wrapper "
        "de la organización (p. ej. scripts/cdk.sh --env {dev|qa|prod}) que "
        "fija cuenta, región y rol",
        frozenset({".sh", ".ps1", ".bat", ".yml", ".yaml"}),
    ),
    (
        "CWE-269",
        re.compile(
            r"""["']Resource["']\s*:\s*["']\*["']|"""
            r"""["']Action["']\s*:\s*["']\*["']|"""
            r"""iam\.PolicyStatement\s*\([^)]*resources\s*=\s*\[\s*["']\*["']\s*\]|"""
            r"""iam\.PolicyStatement\s*\([^)]*actions\s*=\s*\[\s*["']\*["']\s*\]"""
        ),
        "AWS-IAM-WILDCARD-POLICY",
        "HIGH",
        "IAM policy con Resource:* o Action:* · viola least-privilege · "
        "CWE-269",
        frozenset({".py", ".json", ".yaml", ".yml", ".ts"}),
    ),
    # ═════════════════════════════════════════════════════════════════
    # Configuración heredada .NET/VB.NET · IP en URL · cadena de conexión con
    # contraseña · appsettings sin gestor de secretos · .NET Framework sin soporte.
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-319",
        re.compile(
            # URL literal con IPv4 hardcoded (no CIDR en comentarios):
            # http://192.0.2.5:8443/... o https://198.51.100.10/Notify
            r"""["']https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"""
            r"""(?::\d{1,5})?/[^"'\s]*["']"""
        ),
        "VBNET-HARDCODED-IP-IN-URL",
        "HIGH",
        "URL literal con IP hardcoded en VB.NET · endpoint interno "
        "cableado · mover a config + DNS · CWE-319",
        _VB,
    ),
    (
        "CWE-522",
        re.compile(
            # Connection string literal con credencial en un módulo de conexión VB:
            # "Server=XXX;Database=Y;User Id=Z;Password=W"
            # Match cuando aparece Server=/Data Source= junto con Password=
            # en la misma línea · evita FPs en docs/xml literales.
            r"""["'](?:[^"'\n]*?\b(?:Server|Data\s+Source|Host)\s*=\s*"""
            r"""[^;"']+;[^"'\n]*?\bPassword\s*=\s*[^"';\s]+)[^"'\n]*["']"""
        ),
        "VBNET-HARDCODED-CONNSTR",
        "HIGH",
        "Connection string literal con Password inline en VB.NET · "
        "mover a AWS Secrets Manager · CWE-522",
        _VB,
    ),
    (
        "CWE-522",
        re.compile(
            # appsettings.json con sección ConnectionStrings que tiene
            # un valor literal con Server=/Data Source=/Host= (o password)
            # · NO dispara si el valor es un token $SECRETSMANAGER- /
            # $ENV: / {{ }} / ${ } (placeholders de injection).
            r""""ConnectionStrings"\s*:\s*\{[^}]*?"""
            r""""[^"]+"\s*:\s*"(?!\$SECRETSMANAGER|\$\{|\{\{|\$ENV:)"""
            r"""[^"]*?(?:\bServer\s*=|\bData\s+Source\s*=|\bHost\s*=|"""
            r"""\bPassword\s*=|\bPwd\s*=)[^"]*"""
            r""""[^}]*\}""",
            re.DOTALL,
        ),
        "APPSETTINGS-CONNSTR-NO-SECRETS-MANAGER",
        "HIGH",
        "appsettings.json con ConnectionStrings literal · sin token "
        "Secrets Manager ($SECRETSMANAGER-...) · riesgo commit de "
        "credencial · CWE-522",
        _APPSETTINGS,
    ),
    (
        "CWE-1104",
        re.compile(
            # .csproj / .vbproj con TargetFramework[Version] EOL
            # (anteriores a .NET 4.8 · Microsoft EOL support).
            r"""<TargetFramework(?:Version)?>\s*v?"""
            r"""(?:1\.\d|2\.\d|3\.\d|4\.0|4\.5(?:\.\d)?|4\.6(?:\.\d)?|"""
            r"""4\.7(?:\.\d)?)\s*</TargetFramework(?:Version)?>"""
        ),
        "NETFX-EOL-HIGH",
        "HIGH",
        ".NET Framework EOL (≤ v4.7) · Microsoft no soporta · "
        "migrar a .NET 8 LTS (o mínimo 4.8.1) · CWE-1104",
        _PROJ,
    ),
    # ═════════════════════════════════════════════════════════════════
    # CDK · nombres sin sufijo de ambiente · CloudFront OAI.
    # (ORG-CDK-WRAPPER-MISSING se implementa como check en stacks/aws)
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-1357",
        re.compile(
            # Naming de recurso CDK sin sufijo dinámico de ambiente.
            # Matchea props de naming (bucket_name, function_name, etc.)
            # asignados a string literal sin f-string ni concat de env.
            r"""\b(?:bucket_name|function_name|queue_name|topic_name|"""
            r"""table_name|repository_name|role_name|policy_name|"""
            r"""user_pool_name|stream_name|cluster_name|service_name|"""
            r"""log_group_name)\s*=\s*["'][A-Za-z0-9_\-]+["']"""
        ),
        "ORG-RESOURCE-SUFFIX-MISSING",
        "MEDIUM",
        "Recurso CDK con naming literal sin sufijo dinámico "
        "'-{env}' (dev/qa/prod) · "
        "usar f-string o Fn.sub con parámetro de ambiente",
        frozenset({".py", ".ts"}),
    ),
    (
        "CWE-1104",
        re.compile(
            # CloudFront Origin Access Identity (OAI) deprecated ·
            # preferir Origin Access Control (OAC).
            r"""\bCfnCloudFrontOriginAccessIdentity\b|"""
            r"""\bcloudfront\.OriginAccessIdentity\b|"""
            r"""origin_access_identity\s*=|"""
            r"""origin_access_identities\s*="""
        ),
        "AWS-CLOUDFRONT-OAI-DEPRECATED",
        "MEDIUM",
        "CloudFront Origin Access Identity (OAI) deprecated · "
        "migrar a Origin Access Control (OAC) · "
        "CWE-1104",
        frozenset({".py", ".ts", ".js"}),
    ),
    # ═════════════════════════════════════════════════════════════════
    # Criptografía casera en .NET · llave maestra en el código · salt predecible.
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-798",
        re.compile(
            # Master password/key hardcoded en .cs · usado por módulos
            # Decrypt custom que cifran connection strings. Patron:
            #   static (readonly)? string (password|masterKey|...) = "...";
            # Min 4 chars en valor (evita FP con string vacío "" o "x").
            # IGNORECASE para capturar camelCase · PascalCase · snake_case.
            r"""\bstatic\s+(?:readonly\s+)?string\s+"""
            r"""(?:password|passwd|pwd|master[_]?key|encryption[_]?key|"""
            r"""secret[_]?key|api[_]?key|aes[_]?key|passphrase|"""
            r"""decrypt[_]?key|crypto[_]?key)"""
            r"""\s*=\s*["'][^"'\s]{4,}["']\s*;""",
            re.IGNORECASE,
        ),
        "DOTNET-HARDCODED-DECRYPT-KEY",
        "CRITICAL",
        "Master password/key hardcoded en .cs · típicamente usado por "
        "módulo Decrypt custom para descifrar connection strings · "
        "invalida mitigación 'credenciales encriptadas' · migrar a "
        "AWS Secrets Manager · CWE-798 + CWE-321",
        _CS,
    ),
    (
        "CWE-760",
        re.compile(
            # Salt predecible en arrays byte[] · usado con
            # Rfc2898DeriveBytes/PasswordDeriveBytes.
            # Patterns: {1,2,3,4,5,6,7,8} · {0,0,0,0,...} · new byte[8]
            # Requiere contexto ("salt" en nombre de variable) para FP-safe.
            r"""\b(?:salt|saltBytes|saltArray)\b[^=]{0,50}=\s*"""
            r"""new\s+byte\s*\[\s*\]\s*\{\s*(?:0x[0-9A-Fa-f]+|\d+)"""
            r"""\s*(?:,\s*(?:0x[0-9A-Fa-f]+|\d+)\s*){2,31}\}"""
        ),
        "DOTNET-PREDICTABLE-SALT",
        "HIGH",
        "Salt predecible (byte[] literal con secuencia lineal o "
        "zeros) usado para derivación de clave · debe ser aleatorio "
        "per-secret y almacenado con el ciphertext · CWE-760",
        _CS,
    ),
    # Nota: el chequeo de [ApiController] no cabe en un regex lineal (el atributo
    # suele estar 1-3 líneas arriba de la clase): se resuelve en post-proceso
    # con `_class_has_apicontroller_attr` (ver ASPNET-CONTROLLER-MISSING-APICONTROLLER).

    # ═════════════════════════════════════════════════════════════════
    # CDK y AWS Service Catalog · bootstrap · AdministratorAccess · tokens de
    # CloudFormation en f-strings y concatenaciones · ProductStack.
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-1357",
        re.compile(
            # `cdk bootstrap` sin --template propio · la política de ejemplo exige la
            # plantilla de bootstrap de la organización (rol de ejecución acotado).
            # Usa [ \t]* (no \s*) para que el match NO cruce newlines ·
            # evita que los findings caigan en línea shebang tras
            # strip_inline_comments.
            r"""(?m)^[ \t]*(?:npx[ \t]+)?cdk[ \t]+bootstrap\b"""
            r"""(?![^\n]*?(?:--template|-t[ \t]+))"""
            r"""[^\n]*"""
        ),
        "ORG-CDK-BOOTSTRAP-DEFAULT-FORBIDDEN",
        "HIGH",
        "cdk bootstrap sin --template custom · la política de ejemplo "
        "exige la plantilla de bootstrap de la organización con un rol "
        "de ejecución acotado (no AdministratorAccess)",
        frozenset({".sh", ".yaml", ".yml", ".md", ".bash"}),
    ),
    (
        "CWE-269",
        re.compile(
            # AdministratorAccess en bootstrap / políticas de CDK · viola mínimo privilegio.
            r"""(?:arn:aws:iam::aws:policy/|"policy_arn"\s*:\s*"|"""
            r""""ManagedPolicyArns"\s*:\s*\[\s*"|"""
            r"""iam\.ManagedPolicy\.from_aws_managed_policy_name\(\s*["'])"""
            r"""AdministratorAccess"""
        ),
        "AWS-CDK-ADMIN-ACCESS-POLICY",
        "HIGH",
        "AdministratorAccess attached · viola least-privilege · usar "
        "una política acotada de la organización (p. ej. "
        "arn:aws:iam::*:policy/acme-cdk-deploy-*)",
        frozenset({".py", ".ts", ".json", ".yaml", ".yml"}),
    ),
    (
        "CWE-704",
        re.compile(
            # f-string con .value_as_string · token CloudFormation
            # opacado · viola cdk-cfnparameter-token-rules.
            # Pattern Python: f"...{X.value_as_string}..." o similar.
            r"""\bf["'][^"']*\{\s*\w+\.value_as_(?:string|number|list)"""
        ),
        "AWS-CDK-FSTRING-WITH-TOKEN",
        "HIGH",
        "f-string envuelve CfnParameter.value_as_* · Token CFN no se "
        "resuelve en build-time · usar Fn.join / Fn.sub · CWE-704",
        frozenset({".py"}),
    ),
    (
        "CWE-704",
        re.compile(
            # Concatenación / método Python sobre .value_as_string:
            #   param.value_as_string + "..."
            #   str(param.value_as_string)
            #   param.value_as_string.lower()/.upper()/.replace()
            r"""\w+\.value_as_(?:string|number|list)"""
            r"""\s*(?:\+\s*["']|\.(?:lower|upper|replace|strip|"""
            r"""format|split|join)\s*\()|"""
            r"""\bstr\s*\(\s*\w+\.value_as_(?:string|number|list)\s*\)"""
        ),
        "AWS-CDK-STR-CONCAT-TOKEN",
        "HIGH",
        "Token CfnParameter manipulado con operador Python (+, str(), "
        ".lower/.upper/.replace) · build-time resolution forzada · "
        "usar Fn.join / Fn.sub · CWE-704",
        frozenset({".py"}),
    ),
    (
        "CWE-1277",
        re.compile(
            # ProductStack (Service Catalog) sin validate_template=False
            # dentro del super().__init__ call. Match class que hereda de
            # servicecatalog.ProductStack y busca ausencia de validate.
            # Heurística stream-based: capturar class hasta super().__init__
            # completo · si no contiene validate_template=False → flag.
            r"""class\s+\w+\s*\(\s*servicecatalog\.ProductStack\s*\):"""
            r"""[\s\S]{0,500}?super\(\)\.__init__\("""
            r"""(?:(?!validate_template)[\s\S]){0,400}?\)"""
        ),
        "AWS-SC-PRODUCTSTACK-MISSING-VALIDATE-FALSE",
        "MEDIUM",
        "ProductStack sin validate_template=False en super().__init__ · "
        "previene despliegue accidental en la cuenta del catálogo · "
        "capa de productos (products/)",
        frozenset({".py"}),
    ),
    (
        "CWE-710",
        re.compile(
            # CfnParameter instanciado dentro de clase que hereda Construct
            # (Capa L3 `templates/`) · viola regla de separación ·
            # CfnParameter solo en ProductStack Capa 1.
            r"""class\s+\w+\s*\(\s*(?:aws_cdk\.)?[Cc]onstruct\s*\)\s*:"""
            r"""[\s\S]{0,1500}?\bCfnParameter\s*\("""
        ),
        "AWS-SC-CONSTRUCT-WITH-CFN-PARAMETER",
        "MEDIUM",
        "CfnParameter dentro de clase Construct (capa L3 templates/) · "
        "CfnParameter sólo en ProductStack · pasar valores como "
        "argumentos del constructor",
        frozenset({".py"}),
    ),

    # ═════════════════════════════════════════════════════════════════
    # ASP.NET y front · política de contraseñas débil · TrustServerCertificate ·
    # proveedor DPAPI no portable a Linux · Angular sin soporte · controller sin [ApiController].
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-521",
        re.compile(
            # AspNet Identity PasswordOptions débil · matchea property
            # assignments sobre `Password.Xxx` que relajan la política.
            # Casos: RequiredLength < 8 · RequireNonAlphanumeric=false ·
            # RequireUppercase=false · RequireLowercase=false ·
            # RequireDigit=false · RequiredUniqueChars < 4.
            r"""\bPassword\.(?:"""
            r"""RequiredLength\s*=\s*[0-7]\b(?!\d)|"""
            r"""Require(?:NonAlphanumeric|Uppercase|Lowercase|Digit)"""
            r"""\s*=\s*false|"""
            r"""RequiredUniqueChars\s*=\s*[0-3]\b(?!\d))"""
        ),
        "ASPNET-IDENTITY-WEAK-PASSWORD",
        "HIGH",
        "AspNet Identity PasswordOptions relajada · política débil "
        "(RequiredLength<8 · Require* desactivado) · por debajo de la "
        "línea base de contraseñas · CWE-521 · usar 8+ chars con mayúscula + "
        "dígito + no-alfanumérico",
        _CS,
    ),
    (
        "CWE-295",
        re.compile(
            # TrustServerCertificate=True en connection strings ·
            # deshabilita validación cert TLS · válido solo en dev local
            # pero nunca en QA/UAT/PROD.
            r"""\bTrustServerCertificate\s*=\s*true\b""",
            re.IGNORECASE,
        ),
        "DOTNET-TRUST-SERVER-CERTIFICATE",
        "HIGH",
        "Connection string con TrustServerCertificate=True · "
        "deshabilita validación cert TLS · MITM posible · "
        "CWE-295 · usar cert válido firmado por la CA interna o "
        "Encrypt=Strict con cert bundle",
        frozenset({".config", ".json", ".cs", ".vb", ".xml"}),
    ),
    (
        "CWE-1104",
        re.compile(
            # configProtectionProvider= con provider Windows-DPAPI.
            # Providers típicos Windows-only:
            #   DataProtectionConfigurationProvider (DPAPI current user)
            #   DPAPIProtection (alias DPAPI custom)
            #   RsaProtectedConfigurationProvider (requires machine keys)
            # Todos fallan al desplegar en Linux containers (EKS/Fargate).
            r"""\bconfigProtectionProvider\s*=\s*["']"""
            r"""(?:DataProtectionConfigurationProvider|DPAPIProtection|"""
            r"""RsaProtectedConfigurationProvider)["']""",
            re.IGNORECASE,
        ),
        "DOTNET-DPAPI-CONFIG-PROVIDER",
        "HIGH",
        "configProtectionProvider Windows-only (DPAPI/RSA) · "
        "NO portable a Linux EKS/Fargate · bloquea el despliegue en contenedores · "
        "migrar a AWS Secrets Manager + IRSA · CWE-1104",
        _NETCFG,
    ),
    (
        "CWE-1104",
        re.compile(
            # Angular core versión EOL · Angular ≤ 16 fuera de soporte
            # (LTS 2026-04 = 17+). v3.6.4 · widened de ≤15 a ≤16 · Angular
            # 16 alcanzó EOL 2024-11. Pattern acota el value del field
            # "@angular/core" para evitar FPs en devDependencies wrappers.
            r"""["']@angular/(?:core|common|compiler|platform-browser)["']"""
            r"""\s*:\s*["'][~^]?(?:"""
            r"""[0-9]|1[0-6])\.[0-9]+\.[0-9]+(?:-[\w.]+)?["']"""
        ),
        "FRONTEND-ANGULAR-EOL",
        "HIGH",
        "Angular ≤16 fuera de soporte (LTS 2026-04 = 17+) · deuda "
        "seguridad + ecosistema · CWE-1104 · migrar a Angular 17 LTS",
        _APPSETTINGS,
    ),
    (
        "CWE-710",
        re.compile(
            # Controller class declaration · heurística MVC/ApiController
            # nombra class `XxxController`. Si la clase hereda
            # ControllerBase (API) y NO tiene `[ApiController]` en las
            # 8 líneas previas · flag MEDIUM. La verificación de
            # `[ApiController]` se hace post-match vía
            # `_class_has_apicontroller_attr` para evitar false-positives
            # por lookbehind variable.
            r"""(?m)^[ \t]*public\s+(?:sealed\s+|abstract\s+|partial\s+)?"""
            r"""class\s+\w+Controller\s*:\s*ControllerBase\b"""
        ),
        "ASPNET-CONTROLLER-MISSING-APICONTROLLER",
        "MEDIUM",
        "Controller hereda ControllerBase sin atributo [ApiController] · "
        "pierde validation automático + ProblemDetails + binding source "
        "inference · CWE-710",
        _CS,
    ),

    # ═════════════════════════════════════════════════════════════════
    # .NET y CDK · cifrado SQL deshabilitado · Lambda sin retención de bitácoras ·
    # SecurityGroup abierto a 0.0.0.0/0 · RDS sin cifrado en reposo.
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-319",
        re.compile(
            # SQL Server connection string con Encrypt=False o
            # Encrypt=Optional (alias introducido SQL Server 2022 client).
            # Ambos deshabilitan TLS obligatorio · MITM posible.
            # Pattern opera sobre value del connection string · matchea
            # también variantes con espacios.
            r"""\bEncrypt\s*=\s*(?:false|optional|no)\b""",
            re.IGNORECASE,
        ),
        "DOTNET-SQL-ENCRYPT-DISABLED",
        "HIGH",
        "Connection string SQL Server con Encrypt=False/Optional/No · "
        "deshabilita TLS obligatorio · MITM + captura plaintext · "
        "CWE-319 · usar Encrypt=True (Encrypt=Mandatory SQL 2022+) + "
        "TrustServerCertificate=False",
        frozenset({".config", ".json", ".cs", ".vb", ".xml"}),
    ),
    (
        "CWE-778",
        re.compile(
            # CDK Lambda Function · primer paso: match la call site
            # `lambda_.Function(` / `lambda.Function(` / `aws_lambda.Function(`.
            # La verificación de log_retention= se hace post-match vía
            # `_call_body_has_kwarg` · respeta parens balanceados (evita FP
            # con kwargs como code=lambda_.Code.from_asset("x")).
            r"""\b(?:lambda_?|aws_lambda)\.Function\s*\("""
        ),
        "AWS-CDK-LAMBDA-NO-LOG-RETENTION",
        "MEDIUM",
        "CDK Lambda Function sin log_retention · default INFINITE · "
        "coste CloudWatch + PII sin política retención · CWE-778 · "
        "añadir log_retention=logs.RetentionDays.THREE_MONTHS (mínimo 90 d "
        "en la política de ejemplo)",
        frozenset({".py", ".ts"}),
    ),
    (
        "CWE-284",
        re.compile(
            # SecurityGroup con ingress 0.0.0.0/0 · open to internet.
            # Patterns:
            #   peer=ec2.Peer.any_ipv4()
            #   peer=ec2.Peer.ipv4("0.0.0.0/0")
            #   "CidrIp": "0.0.0.0/0" · "cidrIp": "0.0.0.0/0"
            #   .add_ingress_rule(ec2.Peer.any_ipv4(), ...)
            r"""(?:"""
            r"""ec2\.Peer\.any_ipv4\s*\(\s*\)|"""
            r"""ec2\.Peer\.ipv4\s*\(\s*["']0\.0\.0\.0/0["']\s*\)|"""
            r"""["']0\.0\.0\.0/0["']"""
            r""")"""
        ),
        "AWS-CDK-SG-OPEN-INGRESS",
        "HIGH",
        "Security Group / ingress rule con 0.0.0.0/0 · exposición "
        "internet total · CWE-284 · restringir a CIDR corporativo "
        "(bastión / VPN) o ALB con WAF delante",
        frozenset({".py", ".ts", ".json", ".yaml", ".yml"}),
    ),
    (
        "CWE-311",
        re.compile(
            # CDK RDS · primer paso: match la call site. La verificación
            # de storage_encrypted= se hace post-match vía
            # `_call_body_has_kwarg` · respeta parens balanceados (evita FP
            # con engine=rds.DatabaseInstanceEngine.postgres(version=...)).
            r"""\brds\.(?:DatabaseInstance|DatabaseCluster)\s*\("""
        ),
        "AWS-CDK-RDS-NO-STORAGE-ENCRYPTION",
        "HIGH",
        "CDK RDS DatabaseInstance/Cluster sin storage_encrypted=True · "
        "data at-rest sin cifrado · viola SOX + PCI · CWE-311 · añadir "
        "storage_encrypted=True + "
        "storage_encryption_key=kms.Alias",
        frozenset({".py", ".ts"}),
    ),

    # ═════════════════════════════════════════════════════════════════
    # CDK a nivel de aplicación · ALB sin WAF · CloudFront sin OAC · S3 sin bloqueo público.
    # Los escáneres externos (semgrep_scan · trivy_scan · checkov_scan · sbom) son módulos aparte.
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-693",
        re.compile(
            # ApplicationLoadBalancer sin WAF attached. Heurística:
            # match el constructor, post-check `web_acl_association` o
            # `WebACLAssociation` en la file completa (WAF se adjunta
            # típicamente en linea separada post-ALB creation).
            r"""\belbv2\.ApplicationLoadBalancer\s*\("""
        ),
        "AWS-CDK-ALB-WITHOUT-WAF",
        "MEDIUM",
        "ApplicationLoadBalancer sin WAF WebACLAssociation · superficie "
        "expuesta sin layer-7 protection · CWE-693 · asociar "
        "wafv2.CfnWebACLAssociation(...) con la WebACL base de la organización",
        frozenset({".py", ".ts"}),
    ),
    (
        "CWE-287",
        re.compile(
            # CloudFront Distribution con OriginAccessIdentity (OAI) ·
            # AWS deprecó OAI en favor de OriginAccessControl (OAC) en
            # 2022. (AWS-CLOUDFRONT-OAI-DEPRECATED cubre la forma L1;
            # éste refuerza en CDK app-level sin prefijo cfn_).
            r"""\bOriginAccessIdentity\s*\("""
        ),
        "AWS-CDK-CLOUDFRONT-NO-OAC",
        "MEDIUM",
        "CloudFront usa OriginAccessIdentity (OAI) deprecated · "
        "se requiere OriginAccessControl (OAC) · "
        "CWE-287 · migrar a cloudfront.S3OriginAccessControl + "
        "add_behavior con cloudfront_origin_access_control",
        frozenset({".py", ".ts"}),
    ),
    (
        "CWE-284",
        re.compile(
            # S3 Bucket sin block_public_access · default CDK es
            # BlockPublicAccess.BLOCK_ALL en algunas versiones pero NO
            # en todas · explícito requerido. Heurística: match
            # s3.Bucket( y post-check `block_public_access=` vía
            # `_call_body_has_kwarg`.
            r"""\bs3\.Bucket\s*\("""
        ),
        "AWS-CDK-S3-NO-PUBLIC-ACCESS-BLOCK",
        "HIGH",
        "S3 Bucket sin block_public_access explícito · potencial "
        "exposición pública · CWE-284 · añadir "
        "block_public_access=s3.BlockPublicAccess.BLOCK_ALL + "
        "enforce_ssl=True",
        frozenset({".py", ".ts"}),
    ),

    # ═════════════════════════════════════════════════════════════════
    # Conformidad con la política de la organización (ejemplo · Acme Corp ficticia):
    # reutilizar los productos del catálogo de servicios y los estándares de CI.
    # ═════════════════════════════════════════════════════════════════
    (
        "CWE-1188",
        re.compile(
            # buildspec.yaml con `env.variables` pero sin `TZ:` explícito. Sin zona horaria
            # fija los pipelines registran horas inconsistentes entre ejecutores.
            r"""(?s)\benv\s*:[^\n]*\n(?:[ \t][^\n]*\n){0,20}?"""
            r"""[ \t]+variables\s*:(?:(?!\bTZ\s*:)[\s\S]){0,400}?"""
            r"""(?:phases\s*:|$)"""
        ),
        "ORG-CICD-BUILDSPEC-MISSING-TZ",
        "LOW",
        "buildspec.yaml con env.variables SIN TZ · genera bitácoras con "
        "hora inconsistente · añadir TZ (p. ej. TZ: UTC) bajo "
        "env.variables · CWE-1188",
        frozenset({".yaml", ".yml"}),
    ),
    (
        "CWE-1104",
        re.compile(
            # runtime-versions.python distinta de la versión estándar de la organización
            # (3.12 en la política de ejemplo). Detecta python: 3.9 / 3.10 / 3.11 / 3.13 / 2.x
            r"""\bruntime-versions\s*:[^\n]*\n(?:[ \t]+[^\n]*\n){0,3}?"""
            r"""[ \t]+python\s*:\s*["']?(?:3\.(?:[0-9]|1[013])|2\.\d)["']?(?:\s|$)"""
        ),
        "ORG-CICD-BUILDSPEC-PYTHON-NOT-3-12",
        "LOW",
        "buildspec runtime-versions.python != 3.12 · versión estándar de "
        "la política de ejemplo · CWE-1104 · actualizar a python: 3.12",
        frozenset({".yaml", ".yml"}),
    ),
    (
        "CWE-1357",
        re.compile(
            # Stack CDK que crea un clúster EKS directo cuando la organización tiene un
            # producto del catálogo de servicios para eso. Sugerencia de refactor · NO CRITICAL.
            # Match: aws_eks.Cluster(  ·  eks.Cluster(
            r"""(?:\baws_eks|\beks)\.Cluster\s*\("""
        ),
        "ORG-CDK-EKS-RAW-BYPASS-SC-PRODUCT",
        "MEDIUM",
        "CDK crea EKS Cluster raw · existe el producto `eks-cluster` "
        "en el catálogo de servicios de la organización · reutilizarlo "
        "para cumplimiento y gobierno uniformes · CWE-1357",
        frozenset({".py", ".ts"}),
    ),
    (
        "CWE-1357",
        re.compile(
            # Idem para ECR: existe el producto `container-registry`
            r"""(?:\baws_ecr|\becr)\.Repository\s*\("""
        ),
        "ORG-CDK-ECR-RAW-BYPASS-SC-PRODUCT",
        "LOW",
        "CDK crea ECR Repository raw · existe el producto `container-registry` "
        "del catálogo de servicios · reutilizar para compliance (scan on push + "
        "lifecycle policy consistente)",
        frozenset({".py", ".ts"}),
    ),
]


def _read_config(root: Path) -> tuple[dict, str]:
    """Los valores de fábrica con lo que diga aios-config.json encima, y por qué no se pudo leer, si no se pudo."""
    merged = DEFAULT_CONFIG.copy()
    cfg_file = root / "aios-config.json"
    if not cfg_file.exists():
        return merged, ""
    try:
        data = json.loads(cfg_file.read_text(encoding="utf-8"))
    except (ValueError, OSError) as error:
        return merged, Phrase("aios-config.json no se pudo leer ({error}): se usaron los valores de fábrica", error=error)
    user = data.get("security_gate", {}) if isinstance(data, dict) else None
    if not isinstance(user, dict):
        return merged, Phrase("aios-config.json no tiene la forma esperada: se usaron los valores de fábrica")
    merged.update(user)
    return merged, ""


def _load_config(root: Path) -> dict:
    """Merge aios-config.json security_gate section con defaults."""
    return _read_config(root)[0]


def _match_exclude_files(
    path: Path, root: Path, patterns: list[str],
) -> bool:
    """v1.7.2 · soporta glob patterns en exclude_files.

    Cada pattern puede ser:
    - Nombre exacto · "aios-config.json" (legacy · compat v1.x)
    - Glob con wildcards · "tools/*", "tools/**", "*.generated.*"
    - Ruta relativa · "apps/legacy/web.config"

    Matches contra filename, relative-to-root, y full path. Retorna True
    si el archivo debe ser excluido.
    """
    if not patterns:
        return False
    name = path.name
    try:
        rel = str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        rel = str(path).replace("\\", "/")
    for pat in patterns:
        if not pat:
            continue
        pat_norm = pat.replace("\\", "/")
        # Detectar si el pattern es glob (tiene wildcards)
        has_wild = any(c in pat_norm for c in "*?[")
        if has_wild:
            # Glob match contra filename + relative path
            if fnmatch.fnmatch(name, pat_norm) or fnmatch.fnmatch(rel, pat_norm):
                return True
            # v1.7.2 · "**/" matchea recursivo · fnmatch no lo hace nativamente
            if "**" in pat_norm:
                # Normalizar "foo/**/bar" a "foo/*/bar" y "foo/**" a "foo/*"
                simple = pat_norm.replace("**/", "").replace("/**", "")
                if simple and fnmatch.fnmatch(rel, f"*{simple}*"):
                    return True
        else:
            # Match exacto (comportamiento legacy v1.x)
            if name == pat_norm or rel == pat_norm:
                return True
    return False


def _excluded(path: Path, root: Path, config: dict) -> bool:
    """Por extensión (por nombre completo, para que valgan `.min.js` y `.min.css`) o por nombre."""
    name = path.name.lower()
    return (any(name.endswith(ext) for ext in config.get("exclude_exts", []))
            or _match_exclude_files(path, root, config.get("exclude_files", [])))


# Carpetas que escribe una herramienta. Se saltan si al lado está lo que las genera, y no sólo por llamarse así: hay
# proyectos con su código en `packages/` y sus programas en `bin/`, y saltarlos sería aprobar sin haber mirado.
_DOTNET = ("*.csproj", "*.vbproj", "*.fsproj")
_MADE_BY = {
    "bin": _DOTNET, "obj": _DOTNET, "packages": ("*.sln", "packages.config"),
    "target": ("pom.xml", "Cargo.toml", "build.sbt"),
    "build": ("setup.py", "pyproject.toml", "package.json", "build.gradle", "build.gradle.kts", "CMakeLists.txt"),
    "dist": ("setup.py", "pyproject.toml", "package.json"),
}
# Las que nadie espera que se revisen: decir que se saltaron sería ruido.
_NOT_WORTH_SAYING = frozenset({".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache",
                               ".ruff_cache", ".hypothesis", ".gradle", ".idea", ".tox", ".nox", ".eggs", ".vs", ".vscode"})


def _is_foreign(folder: Path, name: str, beside: list[str]) -> bool:
    """Si esa carpeta la generó una herramienta o es otro proyecto. `beside` es lo que hay junto a ella."""
    if any(fnmatch.fnmatch(other, sign) for sign in _MADE_BY.get(name, ()) for other in beside):
        return True
    inner = folder / name
    is_python_env = (inner / "pyvenv.cfg").is_file() and any((inner / d).is_dir() for d in ("bin", "Scripts"))
    return is_python_env or (inner / ".git").exists()


def _walk_files(root: Path, config: dict, too_big: Optional[list[str]] = None,
                skipped: Optional[list[str]] = None) -> Iterator[Path]:
    """Los archivos del proyecto, siempre en el mismo orden.

    Las carpetas excluidas se comparan sólo dentro del proyecto: uno que vive en `/build` o en `~/repos` se revisa
    completo. Un enlace que apunta fuera del proyecto no se sigue.
    """
    skip = set(config.get("exclude_dirs", []))
    limit = int(config.get("max_file_size_bytes", 2 * 1024 * 1024))
    inside = root.resolve()
    for folder, folders, names in os.walk(root):
        left_out = {d for d in folders if d in skip or _is_foreign(Path(folder), d, names)}
        if skipped is not None:
            skipped += sorted((Path(folder) / d).relative_to(root).as_posix() for d in left_out - _NOT_WORTH_SAYING)
        folders[:] = sorted(set(folders) - left_out)
        for name in sorted(names):
            path = Path(folder) / name
            if _excluded(path, root, config):
                continue
            if path.is_symlink() and not path.resolve().is_relative_to(inside):
                continue
            try:
                if not path.is_file():
                    continue
                if path.stat().st_size > limit:
                    if too_big is not None:
                        too_big.append(path.relative_to(root).as_posix())
                    continue
            except OSError:
                continue
            yield path


def _chosen_files(root: Path, files: Iterable[str], config: dict) -> Iterator[Path]:
    """Los archivos pedidos por nombre, si están dentro del proyecto."""
    inside = root.resolve()
    for name in map(str.strip, files):
        path = (root / name).resolve() if name else inside
        if path.is_relative_to(inside) and path.is_file() and not _excluded(path, inside, config):
            yield root / path.relative_to(inside)


# Lo que en Python ya no se decide por la forma del texto, sino probando el ataque o leyendo el árbol del programa
# (`aios/flow/habits.py`). Estas reglas quedan de respaldo donde eso no llega: un archivo que no se puede leer o, las del
# ataque, una función que no se terminó.
_TAKEN_BY_FLOW = frozenset({
    "STATIC-SQL-FSTRING", "STATIC-SQL-CONCAT", "STATIC-CMD-SHELL-TRUE", "STATIC-XSS-FSTRING-HTML",
    "STATIC-PATH-TRAVERSAL", "STATIC-PICKLE-DESERIALIZATION", "STATIC-XXE-LXML",
})


def _severity_in_context(rule_id: str, severity: str, text: str, m: re.Match) -> Optional[str]:
    """La gravedad que corresponde según lo que rodea a la coincidencia, o None si ahí no hay falla."""
    if rule_id == "STATIC-GENERIC-EXCEPTION-CATCH-CSHARP":
        if _catch_block_has_logging(text, m.end()) or _catch_has_when_filter(text, m.end()):
            return "LOW"
    elif rule_id == "AUTH-MISSING-NET-CONTROLLER":
        if _class_has_authorize_attr(text, m.start()) or _method_has_authorize_attr_inline(m.group()):
            return None
    elif rule_id == "ASPNET-CONTROLLER-MISSING-APICONTROLLER":
        if _class_has_apicontroller_attr(text, m.start()):
            return None
    elif rule_id == "AWS-CDK-ALB-WITHOUT-WAF":
        if re.search(r"\b(?:wafv2\.CfnWebACLAssociation|WebACLAssociation)\b", text):
            return None
    elif rule_id == "ORG-RESOURCE-SUFFIX-MISSING" and not re.search(r"(?i)cdk|constructs|boto3|pulumi|aws", text):
        return None                             # `op.drop_index(…, table_name="ventas")` no crea nada en la nube
    elif rule_id in _NEEDED_KWARG and _call_body_has_kwarg(text, m.end() - 1, _NEEDED_KWARG[rule_id]):
        return None
    return severity


# Reglas «le falta este argumento»: con él, no hay falla.
_NEEDED_KWARG = {
    "AWS-CDK-LAMBDA-NO-LOG-RETENTION": "log_retention",
    "AWS-CDK-RDS-NO-STORAGE-ENCRYPTION": "storage_encrypted",
    "AWS-CDK-S3-NO-PUBLIC-ACCESS-BLOCK": "block_public_access",
}


def _findings_by_shape(content: str, rel: str, config: dict, proven: Optional[frozenset[int]],
                       slow: Optional[list[str]] = None) -> Iterator[Finding]:
    """Reglas que reconocen un patrón en el texto, y los literales prohibidos.

    `proven` es None si el motor de flujo no revisó este archivo; si lo revisó, trae las líneas que le faltaron.
    """
    ext = Path(rel).suffix.lower()
    skip_comments = bool(config.get("exclude_comment_lines", True))
    # Sin comentarios y con los mismos números de línea: un patrón citado en un comentario no es una falla.
    text = _strip_inline_comments(content, ext) if skip_comments else content
    lines = content.splitlines()

    def shown(line: int) -> str:
        return lines[line - 1] if 0 < line <= len(lines) else ""

    for cwe, pattern, rule_id, severity, _desc, exts in _DETECTORS:
        if exts is not None and ext not in exts:
            continue
        for m in _safe_finditer(pattern, text, rel, slow):
            line = text.count("\n", 0, m.start()) + 1
            if proven is not None and (rule_id in _HABITS or rule_id in _TAKEN_BY_FLOW and line not in proven):
                continue
            real = _severity_in_context(rule_id, severity, text, m)
            if real is not None and not (skip_comments and _is_comment_line(shown(line), ext)):
                yield Finding(cwe, real, rule_id, rel, line, shown(line).strip()[:160])
    for literal in filter(None, config.get("forbidden_literals", [])):
        for m in re.finditer(re.escape(literal), content):
            line = content.count("\n", 0, m.start()) + 1
            if not (skip_comments and _is_comment_line(shown(line), ext)):
                yield Finding("CWE-798", "CRITICAL", f"FORBIDDEN-LITERAL-{literal[:20]}", rel, line, literal)


def _covered(line: str) -> str:
    """El renglón sin el secreto: el informe se manda por correo y se pega en tickets."""
    # Una comilla que no cierra también se tapa: así todo texto coincide y el tiempo crece igual que el renglón.
    literal = r"""(["'])((?:\\.|(?!\1)[^\\])*)(?:\1|\\?$)"""
    return re.sub(literal, lambda m: m[0] if m[2] in ("", "SECRET_KEY") else f"{m[1]}…{m[1]}", line)


def _findings_by_habit(texts: dict[str, str]) -> Iterator[Finding]:
    """Lo que se ve en cada programa de Python sin seguir ningún dato."""
    trees = {rel: parse(text) for rel, text in texts.items()}
    guarded = any(guards_routes(tree) for tree in trees.values())
    for rel, tree in trees.items():
        lines = texts[rel].splitlines()
        for rule_id, line in habits(tree, rel, guarded):
            severity, cwe = _HABITS[rule_id]
            text = lines[line - 1].strip() if line <= len(lines) else ""
            yield Finding(cwe, severity, rule_id, rel, line, (_covered(text) if cwe == "CWE-798" else text)[:160])


def _read(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _findings_by_flow(flow: FlowReport, root: Path, texts: dict[str, str]) -> Iterator[Finding]:
    for f in flow.findings:
        # El destino puede estar en un archivo que no se pidió revisar, pero al que llega el dato.
        lines = (texts.get(f.file) or _read(root / f.file) or "").splitlines()
        snippet = lines[f.line - 1].strip()[:160] if 0 < f.line <= len(lines) else ""
        yield Finding(f"CWE-{f.cwe}", f.severity, f.rule, f.file, f.line, snippet, origin=f.origin,
                      origin_kind=f.origin_kind, trail=list(f.trail), attack=f.attack, result=f.result, works=f.works,
                      others=[(name, Phrase("el valor que espera el programa") if text == PLACE else text)
                              for name, text in f.others if text != ANY], assumes=list(f.assumes))


def review(root: Path, config: Optional[dict] = None, files: Optional[Iterable[str]] = None) -> Review:
    """Revisa el proyecto completo, o sólo `files` (rutas dentro de `root`), y dice también lo que no pudo revisar.

    En Python sigue los datos de fuera y prueba el ataque; en los demás lenguajes reconoce formas peligrosas. Si el
    proyecto trae ontología (policy o domain-ontology.yaml), cada hallazgo sale clasificado con la acción que toca; con
    `llm_classifier.enabled`, los que quedan en `pause_for_review` los relee un modelo (RFC-003, niveles 1 y 2).
    """
    cfg = config or _load_config(root)
    out = Review()
    chosen = _walk_files(root, cfg, out.too_big, out.skipped) if files is None else _chosen_files(root, files, cfg)
    texts = {path.relative_to(root).as_posix(): text for path in chosen if (text := _read(path)) is not None}
    out.files = len(texts)

    python = [root / rel for rel in texts if rel.endswith(".py")] if cfg.get("python_flow", True) else []
    flow = _flow_scan(root, python)
    out.unread = [f for f in flow.unread if f in texts]
    out.unfinished = [str(u) for u in flow.unfinished]
    out.unreached = [f"{file}:{line}" for _, file, line in flow.unreached]
    out.broken = flow.broken
    out.resisted = len(flow.resisted)
    missed = {*out.unread, *(file for file, _ in flow.broken)}
    analyzed = {path.relative_to(root).as_posix() for path in python} - missed

    found = [*_findings_by_flow(flow, root, texts), *_findings_by_habit({f: texts[f] for f in texts if f in analyzed})]
    for rel, content in texts.items():
        pending = frozenset().union(*(u.lines for u in flow.unfinished if u.file == rel))
        found += _findings_by_shape(content, rel, cfg, pending if rel in analyzed else None, out.slow)
    out.slow = sorted(set(out.slow))

    ontology = _load_ontology_for_scan(root, cfg)
    classifier = None
    try:
        classifier = _load_llm_classifier(cfg)
    except NotAllowed as refusal:
        out.notes.append(refusal.args[0])
    for finding in found:
        _enrich_finding_with_ontology(finding, ontology)
        _enrich_finding_with_llm(finding, root, classifier)
    out.findings = sorted(found, key=lambda f: (f.file, f.line, f.rule_id))
    return out


def scan_directory(root: Path, config: Optional[dict] = None) -> list[Finding]:
    """Los hallazgos del proyecto completo. Para saber además qué no se pudo revisar, `review`."""
    return review(root, config).findings


def scan_files(root: Path, files: list[str], config: Optional[dict] = None) -> list[Finding]:
    """Los hallazgos de esos archivos (rutas dentro de `root`). Lo usa el gancho de pre-commit."""
    return review(root, config, files).findings


# Avisos que se repiten en cada ruta de un archivo: se cuentan una vez por archivo.
_ONCE_PER_FILE = frozenset({"AUTH-MISSING-FLASK-ROUTE", "MISSING-RATE-LIMIT-FLASK-ROUTE",
                            "MISSING-RATE-LIMIT-EXPRESS-ROUTE"})


def group_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Un dato que llega a veinte lugares se arregla en uno: se presenta una vez, con la lista de los demás.

    Se agrupa al presentar y no al buscar, para que una excepción (`aios-suppressions.json`) cubra sólo su línea.
    """
    groups: dict[tuple, Finding] = {}
    for f in findings:
        if f.origin:
            key: tuple = (f.rule_id, f.origin, f.trail[0] if f.trail else (f.file, f.line))
        elif f.rule_id in _ONCE_PER_FILE:
            key = (f.rule_id, f.file)
        else:
            key = (f.rule_id, f.file, f.line, len(groups))
        if key in groups:
            groups[key].also.append((f.file, f.line))
        else:
            groups[key] = replace(f, also=[])
    return list(groups.values())


_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def by_severity(finding: Finding) -> tuple[int, bool]:
    """Para ordenar: primero lo más grave, y entre iguales, lo que tiene un ataque que funciona."""
    rank = _SEVERITIES.index(finding.severity) if finding.severity in _SEVERITIES else len(_SEVERITIES)
    return rank, not (finding.attack and finding.works)


def explain(rule_id: str, say: Language = SPANISH) -> Rule:
    """Qué significa una regla y cómo se corrige. Las que van por forma dicen las dos cosas en una sola frase."""
    if rule_id.startswith("FORBIDDEN-LITERAL-"):
        return Rule(say("Un literal que este proyecto prohíbe"), say("Quítalo del código; si es un secreto, cámbialo también"))
    if say.english:
        from aios.english import RULES, SHAPES
        return RULES.get(rule_id) or Rule(SHAPES.get(rule_id, ""), "")
    if rule_id in _FLOW_RULES:
        return _FLOW_RULES[rule_id]
    return Rule(next((desc for _, _, rule, _, desc, _ in _DETECTORS if rule == rule_id), ""), "")


def as_dict(finding: Finding, say: Language = SPANISH) -> dict:
    """Un hallazgo listo para JSON, con lo que hace falta para entenderlo y corregirlo."""
    rule = explain(finding.rule_id, say)
    out: dict = {"cwe": finding.cwe, "severity": finding.severity, "rule_id": finding.rule_id, "file": finding.file,
                 "line": finding.line, "title": rule.title}
    optional = {
        "fix": rule.fix, "origin": finding.origin, "origin_kind": finding.origin_kind, "attack": finding.attack,
        "with": {name: say.tell(text) for name, text in finding.others}, "assumes": [say.tell(text) for text in finding.assumes],
        "result": finding.result[:400], "trail": [f"{file}:{line}" for file, line in finding.trail],
        "also": [f"{file}:{line}" for file, line in finding.also],
    }
    out.update({name: value for name, value in optional.items() if value})
    if finding.attack:
        out["works"] = finding.works
    return out


# ---------------------------------------------------------------------------
# v1.8.0 · RFC-003 · helpers de domain ontology
# ---------------------------------------------------------------------------

def _load_ontology_for_scan(root: Path, cfg: dict) -> dict:
    """Busca ontology en orden: cfg['ontology_path'] · root/domain-ontology.yaml
    · policies/<policy>/ontology.yaml. Retorna dict vacio si no hay.
    """
    try:
        from .ontology import load_ontology
    except ImportError:
        return {}

    # 1. Explicit path en config
    ontology_path = cfg.get("ontology_path")
    if ontology_path:
        p = Path(ontology_path)
        if not p.is_absolute():
            p = root / p
        return load_ontology(p)

    # 2. Root-level convention
    convention = root / "domain-ontology.yaml"
    if convention.exists():
        return load_ontology(convention)

    # 3. Policy-scoped ontology
    policy_name = cfg.get("policy", "default")
    # Buscar en el package instalado (aios/policies/<policy>/ontology.yaml)
    try:
        import aios.policies as _ap
        policy_dir = Path(_ap.__file__).parent / policy_name
        ont_file = policy_dir / "ontology.yaml"
        if ont_file.exists():
            return load_ontology(ont_file)
    except Exception:  # noqa: BLE001
        pass

    return {"patterns": [], "default_action": "auto_fix",
            "default_classification": "unclear"}


def _enrich_finding_with_ontology(finding: Finding, ontology: dict) -> None:
    """v1.8.0 · muta el finding in-place con ontology classification."""
    if not ontology or not ontology.get("patterns"):
        # Sin ontology · deja defaults (auto_fix · unclear)
        return
    try:
        from .ontology import classify_finding
    except ImportError:
        return
    try:
        result = classify_finding(finding, ontology)
        finding.ontology_action = result.action
        finding.ontology_match = result.ontology_match
        finding.ontology_classification = result.classification
        finding.ontology_message = result.message
    except Exception:  # noqa: BLE001 · classify failures no deben romper scan
        pass


# ---------------------------------------------------------------------------
# v1.9.0 · RFC-003 Nivel 2 · LLM classifier helpers
# ---------------------------------------------------------------------------

def _load_llm_classifier(cfg: dict):
    """El clasificador que pide el proyecto, o nada si no lo pide. Falla con NotAllowed si falta el permiso."""
    llm_cfg = (cfg or {}).get("llm_classifier") or {}
    if not llm_cfg.get("enabled", False):
        return None
    settings = model_settings(llm_cfg)
    try:
        from .llm_classifier import LLMClassifier
        return LLMClassifier.from_config(settings)
    except ImportError:
        return None
    except Exception:  # noqa: BLE001 · init failures no deben romper scan
        return None


def _enrich_finding_with_llm(
    finding: Finding, root: Path, classifier,
) -> None:
    """v1.9.0 · si classifier está disponible y el finding tiene
    ontology_action=pause_for_review, invoca LLM para re-clasificar.
    Si confidence >= threshold, override la decision del Nivel 1.
    """
    if classifier is None:
        return
    # Solo invocar LLM para findings que Nivel 1 dejó ambiguos
    if finding.ontology_action != "pause_for_review":
        return
    try:
        result = classifier.classify(finding, root)
    except Exception:  # noqa: BLE001
        return
    # Guardar siempre el output del LLM (audit trail)
    finding.llm_classification = result.classification
    finding.llm_confidence = result.confidence
    finding.llm_reasoning = result.reasoning
    finding.llm_evidence = list(result.evidence)
    finding.llm_provider = result.provider
    finding.llm_cached = result.cached
    # Override Nivel 1 solo si high confidence
    if result.confidence >= classifier.confidence_threshold:
        finding.ontology_action = result.recommended_action
        finding.ontology_classification = result.classification
        finding.ontology_message = (
            f"[LLM override · conf={result.confidence:.2f}] {result.reasoning}"
        )


def _run_mythos_cli(root: Path, cfg: dict) -> Optional[list[Finding]]:
    """Opt-in · delega al CLI mythos si el usuario lo tiene instalado.

    Solo se usa cuando `use_mythos_cli: true` en config. Util para
    usuarios que ya operan el framework completo (Mythos + catalogos
    propios) y quieren reusar ese scan en `aios release`.
    """
    cli = shutil.which("mythos")
    if cli is None:
        return None
    try:
        result = subprocess.run(
            [cli, "scan", agent_name(str(cfg.get("mythos_target_id", "aios-release-gate")), "mythos_target_id"),
             "--root", str(root), "--json"],
            capture_output=True, text=True,
            timeout=cfg.get("mythos_timeout_seconds", 60),
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError, NotAllowed):
        return None
    if result.returncode not in (0, 1, 2, 3):  # mythos usa exit codes para PASS/FAIL
        return None
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return None
    findings: list[Finding] = []
    for f in data.get("findings", []):
        findings.append(Finding(
            cwe=f.get("cwe", "CWE-???"),
            severity=f.get("severity", "MEDIUM").upper(),
            rule_id=f.get("rule_id", "MYTHOS-UNKNOWN"),
            file=f.get("file", "?"),
            line=int(f.get("line", 0)),
            snippet=(f.get("snippet") or "")[:160],
        ))
    return findings


def run_security_gate(root: Path) -> dict:
    """Entry point para release_gate · retorna check dict compatible.

    Return schema:
    {
        "check": "Security static scan",
        "status": "pass|warn|fail|skip",
        "detail": "...",
        "blocking": bool,
        "findings_summary": {"CRITICAL": n, "HIGH": n, ...},
        "top_findings": [{"cwe", "file", "line", "rule_id", "attack", "result", ...}, ...],
        "files": n,
        "not_reviewed": ["1 función sin terminar de revisar", ...],
    }

    «pass» quiere decir que se revisó todo y no hay nada: si algo quedó sin revisar, es «warn».
    """
    cfg, config_error = _read_config(root)
    if not cfg.get("enabled", True):
        return {
            "check": "Security static scan",
            "status": "skip",
            "detail": "security_gate.enabled=false en aios-config.json",
            "blocking": False,
        }

    findings: Optional[list[Finding]] = None
    source = "embedded"
    gaps: list[str] = [config_error] if config_error else []
    notes: list[str] = []
    skipped: list[str] = []
    files: Optional[int] = None
    if cfg.get("use_mythos_cli"):
        findings = _run_mythos_cli(root, cfg)
        if findings is not None:
            source = "mythos-cli"
    if findings is None:
        reviewed = review(root, cfg)
        findings, files = reviewed.findings, reviewed.files
        gaps += reviewed.gaps
        notes, skipped = reviewed.notes, reviewed.skipped
        if not files:
            return {
                "check": "Security static scan",
                "status": "skip",
                "detail": " · ".join(["no hay archivos que revisar", *gaps]),
                "blocking": False,
                "files": 0,
                "not_reviewed": gaps,
            }

    # Apply suppressions (file-based waivers) antes de contar severity.
    suppressed_count = 0
    try:
        from .suppressions import apply_suppressions, load_suppressions
        suppressions = load_suppressions(root)
        if suppressions:
            findings, suppressed = apply_suppressions(findings, suppressions)
            suppressed_count = len(suppressed)
    except Exception:  # noqa: BLE001
        pass

    groups = group_findings(findings)
    by_sev: dict[str, int] = {}
    for f in groups:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    crit = by_sev.get("CRITICAL", 0)
    high = by_sev.get("HIGH", 0)
    max_crit = int(cfg.get("max_critical", 0))
    max_high = int(cfg.get("max_high", 5))

    blocking = False
    if crit > max_crit:
        status = "fail"
        blocking = True
        detail = f"{crit} CRITICAL > max_critical={max_crit} ({source})"
    elif high > max_high:
        if cfg.get("strict"):
            status = "fail"
            blocking = True
            detail = f"{high} HIGH > max_high={max_high} · strict mode ({source})"
        else:
            status = "warn"
            detail = f"{high} HIGH > max_high={max_high} · non-strict ({source})"
    elif findings:
        status = "warn" if crit + high > 0 else "pass"
        detail = f"{len(groups)} findings · {crit} CRITICAL · {high} HIGH ({source})"
    else:
        status = "pass"
        detail = f"0 findings ({source})"
    if gaps:
        status = "warn" if status == "pass" else status
        detail += " · sin revisar: " + ", ".join(gaps)
    if skipped:
        detail += f" · carpetas que no se revisan: {', '.join(skipped[:5])}{' …' if len(skipped) > 5 else ''}"
    detail += "".join(f" · {note}" for note in notes)

    top = [as_dict(f) for f in sorted(groups, key=by_severity)[:5]]

    # v1.8.0 · RFC-003 Nivel 1 · recolecta findings que requieren review humano
    # v1.9.0 · RFC-003 Nivel 2 · incluye reasoning del LLM si hubo override
    requires_review: list[dict] = []
    ontology_counts: dict[str, int] = {}
    llm_overrides = 0
    for f in findings:
        action = getattr(f, "ontology_action", "auto_fix")
        ontology_counts[action] = ontology_counts.get(action, 0) + 1
        if getattr(f, "llm_classification", None) is not None:
            llm_overrides += 1
        if action == "pause_for_review":
            entry = {
                "rule_id": f.rule_id,
                "file": f.file,
                "line": f.line,
                "severity": f.severity,
                "ontology_match": getattr(f, "ontology_match", None),
                "classification": getattr(f, "ontology_classification", "unclear"),
                "message": getattr(f, "ontology_message", ""),
            }
            # v1.9.0 · enrich con LLM output si disponible
            if getattr(f, "llm_classification", None):
                entry["llm"] = {
                    "classification": f.llm_classification,
                    "confidence": f.llm_confidence,
                    "reasoning": f.llm_reasoning,
                    "evidence": list(f.llm_evidence),
                    "provider": f.llm_provider,
                    "cached": f.llm_cached,
                }
            requires_review.append(entry)

    return {
        "check": "Security static scan",
        "status": status,
        "detail": detail + (
            f" · {suppressed_count} suppressed" if suppressed_count else ""
        ),
        "blocking": blocking,
        "findings_summary": by_sev,
        "top_findings": top,
        "suppressed_count": suppressed_count,
        "files": files,
        "not_reviewed": gaps,
        "notes": notes,
        "skipped": skipped,
        # v1.8.0 · RFC-003 Nivel 1 · ontology outputs
        "requires_human_review": requires_review,
        "ontology_counts": ontology_counts,
        # v1.9.0 · RFC-003 Nivel 2 · LLM classifier metrics
        "llm_overrides": llm_overrides,
    }
