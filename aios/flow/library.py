"""Lo que Dowser sabe de las bibliotecas: qué trae datos de fuera, qué destino es peligroso y qué sólo hace cuentas.

Las funciones puras no se describen: se ejecutan. `html.escape`, `shlex.quote`, `os.path.join` o `re.sub` dan aquí el
mismo resultado que darían en el programa, y por eso una limpieza que no limpia se nota.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import decimal
import html
import ipaddress
import json
import posixpath
import re
import shlex
import string
import textwrap
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any, Optional

HERE = "/srv/app"                               # carpeta donde se supone que corre el programa analizado

# ── De dónde llegan datos que no controla el programa ────────────────────────────────────────────────────

REQUESTS = {"flask.request", "quart.request", "bottle.request", "web.request"}
REQUEST_MAPS = {"args", "form", "values", "cookies", "headers", "files", "GET", "POST", "COOKIES", "META", "FILES",
                "query_params", "path_params", "match_info", "query", "environ", "params", "view_args", "forms",
                "arguments"}
REQUEST_JSON = {"json", "get_json", "data", "body_arguments"}
REQUEST_TEXTS = {"full_path", "url", "base_url", "referrer", "user_agent", "host", "host_url", "text", "content_type",
                 "rel_url", "raw_path", "build_absolute_uri", "get_full_path", "get_argument", "get_query_argument",
                 "get_body_argument", "get_cookie", "get_header", "remote_user", "form_value"}
# Volver a la página de donde vino, o a la misma, no lleva a nadie a un sitio que no conociera.
SAME_PAGE = re.compile(r"(?i)^request\.(path|full_path|url|base_url|referrer|get_full_path\(\)|build_absolute_uri\(\)|"
                       r"(headers|META)\[\"(http_)?referer\"\])$")
REQUEST_BYTES = {"query_string", "get_data", "body", "read", "raw_body"}

LOCAL_TEXTS = {"input", "raw_input", "sys.stdin.read", "sys.stdin.readline", "getpass.getpass", "click.prompt"}
LOCAL_LISTS = {"sys.argv", "sys.stdin", "sys.stdin.readlines", "sys.stdin.read().splitlines"}
LOCAL_OBJECTS = {"argparse.ArgumentParser().parse_args", "docopt.docopt"}

# Quien corre un programa en su máquina ya puede abrir sus archivos y visitar cualquier dirección: ahí no hay ataque.
# Que lo que escribe se vuelva SQL, un comando o código sí es un defecto, aunque menor.
LOCAL_RULES = {"FLOW-SQL", "FLOW-COMMAND", "FLOW-CODE"}
LOCAL_SEVERITY = "MEDIUM"

# Lo que escribe un modelo de lenguaje es texto ajeno: pudo leer una página o un correo con instrucciones dentro.
MODEL_CALLS = re.compile(r"\.(messages|chat\.completions|completions|responses)\.(create|parse|stream)$|"
                         r"\.models\.generate_content$|\.generate_content$|^litellm\.a?completion$|^ollama\.(chat|generate)$")
MODEL_TOOLS = re.compile(r"(^|\.)(tool|function_tool|kernel_function|register_tool|ai_callable|call_tool)(\(\))?$")

ROUTE_METHODS = {"route", "get", "post", "put", "patch", "delete", "head", "options", "websocket", "api_route",
                 "errorhandler"}
LAMBDA_HANDLERS = {"lambda_handler", "handler"}

# ── Destinos peligrosos: regla y argumentos que importan (posición o nombre) ─────────────────────────────

SINKS: dict[str, tuple[str, tuple[Any, ...]]] = {}


def _sinks(rule: str, args: tuple[Any, ...], names: str) -> None:
    for name in names.split():
        SINKS[name] = (rule, args)


_sinks("FLOW-COMMAND", (0, "command", "cmd"),
       "os.system os.popen subprocess.getoutput subprocess.getstatusoutput asyncio.create_subprocess_shell "
       "commands.getoutput commands.getstatusoutput")
_sinks("FLOW-PROGRAM", (0, "file", "path", "program"),
       "os.execv os.execve os.execvp os.execvpe os.execl os.execle os.execlp os.execlpe os.posix_spawn os.posix_spawnp "
       "asyncio.create_subprocess_exec")
_sinks("FLOW-PROGRAM", (1, "file", "path"), "os.spawnv os.spawnve os.spawnvp os.spawnvpe os.spawnl os.spawnle os.spawnlp os.spawnlpe")
_sinks("FLOW-CODE", (0, "source"), "eval exec compile")
_sinks("FLOW-TEMPLATE", (0, "source", "template_string"),
       "flask.render_template_string jinja2.Template jinja2.Environment().from_string mako.template.Template "
       "django.template.Template")
_sinks("FLOW-DESERIALIZE", (0, "data", "file", "s", "string", "stream"),
       "pickle.loads pickle.load cPickle.loads cPickle.load _pickle.loads dill.loads dill.load cloudpickle.loads "
       "cloudpickle.load marshal.loads marshal.load shelve.open jsonpickle.decode joblib.load pandas.read_pickle "
       "yaml.unsafe_load yaml.unsafe_load_all")
_sinks("FLOW-PATH", (0, "file", "path", "filename", "name", "top", "src", "path_or_file"),
       "open io.open codecs.open os.open os.remove os.unlink os.rmdir os.removedirs os.mkdir os.makedirs os.listdir "
       "os.scandir os.walk os.stat os.chmod os.path.exists os.path.isfile os.path.isdir os.path.getsize "
       "os.path.getmtime shutil.rmtree zipfile.ZipFile tarfile.open flask.send_file django.http.FileResponse "
       "fastapi.responses.FileResponse starlette.responses.FileResponse aiofiles.open")
# Aquí `..` solo ya sirve: listar o borrar la carpeta de arriba. Abrirla como archivo, en cambio, falla.
FOLDER_SINKS = {"os.listdir", "os.scandir", "os.walk", "os.rmdir", "os.removedirs", "shutil.rmtree", "os.chmod",
                "iterdir", "glob", "rglob", "rmdir", "mkdir", "rename"}
_sinks("FLOW-PATH", (0, 1, "src", "dst"), "os.rename os.replace shutil.copy shutil.copyfile shutil.copy2 shutil.move")
_sinks("FLOW-REDIRECT", (0, "location", "url", "to"),
       "flask.redirect werkzeug.utils.redirect quart.redirect bottle.redirect django.shortcuts.redirect "
       "django.http.HttpResponseRedirect django.http.HttpResponsePermanentRedirect "
       "fastapi.responses.RedirectResponse starlette.responses.RedirectResponse aiohttp.web.HTTPFound")
_sinks("FLOW-SSRF", (0, "url"),
       "urllib.request.urlopen urllib.request.Request urllib.request.urlretrieve "
       + " ".join(f"{c}.{m}" for c in ("requests", "requests.Session()", "httpx", "httpx.Client()",
                                        "httpx.AsyncClient()", "aiohttp.ClientSession()")
                  for m in ("get", "post", "put", "patch", "delete", "head", "options")))
_sinks("FLOW-SSRF", (1, "url"), "requests.request httpx.request requests.Session().request")
_sinks("FLOW-XSS", (0, "response", "content", "s", "base", "object"),
       "flask.make_response flask.Response flask.Markup markupsafe.Markup django.utils.safestring.mark_safe "
       "django.http.HttpResponse fastapi.responses.HTMLResponse starlette.responses.HTMLResponse "
       "aiohttp.web.Response")
_sinks("FLOW-XPATH", (0, "path"), "lxml.etree.XPath lxml.etree.ETXPath")
_sinks("FLOW-XPATH", (1, "path"), "elementpath.select elementpath.iter_select")
_sinks("FLOW-SQL", (0, "sql", "statement"), "pandas.read_sql pandas.read_sql_query django.db.models.expressions.RawSQL")

# Métodos peligrosos cuyo dueño casi nunca se conoce: se reconocen por el nombre y por lo que reciben.
METHOD_SINKS: dict[str, tuple[str, tuple[Any, ...]]] = {
    **dict.fromkeys(("execute", "executemany", "executescript", "raw", "exec_driver_sql"),
                    ("FLOW-SQL", (0, "sql", "statement", "query", "raw_query"))),
    "exec_command": ("FLOW-COMMAND", (0, "command")),
    "xpath": ("FLOW-XPATH", (0, "_path")),
    **dict.fromkeys(("search", "search_s", "search_st", "search_ext", "search_ext_s", "paged_search"),
                    ("FLOW-LDAP", (0, 1, 2, "search_filter", "filterstr"))),
    **dict.fromkeys(("find", "findall", "iterfind", "findtext"), ("FLOW-XPATH", (0, "path"))),
}
LOOKS_SQL = re.compile(r"(?i)\b(select|insert|update|delete|create|drop|alter|merge|replace|truncate|where|from|union|call|"
                       r"exec|pragma|with|order\s+by)\b")
LOOKS_DB = re.compile(r"(?i)cur(sor)?\b|conn|connect|session|engine|sqlite|psycopg|mysql|\bdb\b|database|objects")
LOOKS_LDAP = re.compile(r"\(\s*[&|!(]|\([\w;-]+\s*[~<>]?=")
LOOKS_XML = re.compile(r"(?i)etree|xml|\broot\b|\btree\b")

# Destinos que no deberían armarse pegando texto, venga de donde venga. Si llega algo que no se sabe de dónde salió
# (una cola, un archivo, el argumento de una función que nadie llama), se avisa, en gravedad baja y diciendo que no se sabe.
UNTRACED = {"FLOW-SQL": "UNTRACED-SQL", "FLOW-COMMAND": "UNTRACED-COMMAND", "FLOW-CODE": "UNTRACED-CODE",
            "FLOW-DESERIALIZE": "UNTRACED-DESERIALIZE"}
PASTES = {"execute", "executemany", "executescript", "exec_driver_sql", "raw", "read_sql", "read_sql_query", "RawSQL",
          "system", "popen", "getoutput", "getstatusoutput", "create_subprocess_shell", "exec_command", "subprocess", "Popen",
          "check_output", "check_call", "eval", "exec", "pickle", "cPickle", "dill", "cloudpickle", "marshal", "shelve",
          "jsonpickle", "joblib", "read_pickle", "unsafe_load"}
COUNTS = {"int", "float", "len", "ord", "abs", "round", "hash", "id", "bool", "divmod", "sum"}

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
SHELL_FLAGS = {"-c", "/c", "/C", "-Command", "-lc", "-ic"}
RUNNERS = {f"subprocess.{f}" for f in ("run", "call", "check_call", "check_output", "Popen")}
PATH_READS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "exists", "is_file", "is_dir", "iterdir",
              "glob", "rglob", "unlink", "rmdir", "mkdir", "stat", "touch", "rename", "replace"}

SESSIONS = {"flask.session", "web.request.session", "flask.request.session"}
# Sólo una contraseña se adivina probando: la elige una persona. Una llave larga al azar, no, ni con sha1.
PASSWORD = re.compile(r"(?i)passw|pwd|passphrase|contrase|clave(?!s)|\bpin\b")
SENSITIVE = re.compile(r"(?i)token|passw|secret|session|cookie|nonce|\botp|csrf|api_?key|remember|reset_?code|salt|"
                       r"\bpin\b|captcha|verification")

NEVER_RETURN = {"sys.exit", "exit", "quit", "os._exit", "os.abort", "flask.abort", "werkzeug.exceptions.abort",
                "quart.abort", "bottle.abort"}

WEAK_HASHES = {"md5", "sha1", "md4", "md2", "ripemd160", "sha", "sha-1", "md5-sha1"}
UNSAFE_LOADERS = {"yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader", "yaml.loader.Loader", "yaml.loader.UnsafeLoader",
                  "yaml.cyaml.CLoader"}

# ── Funciones que sólo hacen cuentas: se ejecutan con lo que ataca ───────────────────────────────────────


def _absolute(path: Any) -> Any:
    out = posixpath.normpath(posixpath.join(HERE, str(path)))
    return PurePosixPath(out) if isinstance(path, PurePosixPath) else out


def secure_filename(name: str) -> str:
    """La de Werkzeug, sin instalar Werkzeug."""
    joined = "_".join(name.replace("/", " ").split())
    return re.sub(r"[^A-Za-z0-9_.-]", "", joined).strip("._")


def safe_join(folder: Any, *names: str) -> Optional[str]:
    """La de Werkzeug: None si la ruta se sale de la carpeta."""
    clean = [posixpath.normpath(name) if name else "" for name in names]
    if any(name.startswith(("/", "../")) or name == ".." for name in clean):
        return None
    return posixpath.join(str(folder) or ".", *clean)


def _safe_join_or_fail(folder: Any, *names: str) -> str:
    """La de Django, que en ese caso lanza un error."""
    found = safe_join(folder, *names)
    if found is None:
        raise ValueError(names)
    return found


def _safe_url(url: Any, *_rest: Any, **_options: Any) -> bool:
    """La de Django: sí a una dirección de este mismo sitio."""
    clean = str(url or "").strip().replace("\\", "/")
    parts = urllib.parse.urlsplit(clean)
    return bool(clean) and not clean.startswith("///") and not parts.netloc and not parts.scheme


def _escape_ldap(text: str) -> str:
    return "".join(f"\\{ord(c):02x}" if c in "\\*()\0" else c for c in text)


def _unhex(text: Any) -> bytes:
    return binascii.unhexlify(text)


PURE: dict[str, Callable[..., Any]] = {
    "html.escape": html.escape, "html.unescape": html.unescape, "cgi.escape": html.escape,
    "markupsafe.escape": lambda s: html.escape(str(s)), "flask.escape": lambda s: html.escape(str(s)),
    "django.utils.html.escape": lambda s: html.escape(str(s)), "bleach.clean": lambda s, **_: html.escape(str(s)),
    "nh3.clean": lambda s, **_: html.escape(str(s)), "xml.sax.saxutils.escape": html.escape,
    "xml.sax.saxutils.quoteattr": lambda s: '"' + html.escape(s) + '"',
    "shlex.quote": shlex.quote, "pipes.quote": shlex.quote, "shlex.split": shlex.split, "shlex.join": shlex.join,
    "os.path.join": posixpath.join, "os.path.basename": posixpath.basename, "os.path.dirname": posixpath.dirname,
    "os.path.normpath": posixpath.normpath, "os.path.splitext": posixpath.splitext, "os.path.split": posixpath.split,
    "os.path.isabs": posixpath.isabs, "os.path.abspath": _absolute, "os.path.realpath": _absolute,
    "os.path.commonpath": posixpath.commonpath, "os.path.commonprefix": posixpath.commonprefix,
    "os.path.relpath": posixpath.relpath, "os.path.expanduser": lambda p: p, "os.path.normcase": posixpath.normcase,
    "os.fspath": str, "posixpath.join": posixpath.join, "posixpath.basename": posixpath.basename,
    "ntpath.basename": lambda p: re.split(r"[/\\]", p)[-1],
    **{f"pathlib.{c}": lambda *a: PurePosixPath(*map(str, a)) for c in
       ("Path", "PurePath", "PosixPath", "PurePosixPath")},
    "urllib.request.url2pathname": urllib.parse.unquote, "urllib.request.pathname2url": urllib.parse.quote,
    **{f"urllib.parse.{f}": getattr(urllib.parse, f) for f in
       ("quote", "quote_plus", "unquote", "unquote_plus", "urlparse", "urlsplit", "urljoin", "urlencode", "urlunparse",
        "urlunsplit", "parse_qs", "parse_qsl")},
    "werkzeug.utils.secure_filename": secure_filename, "django.utils.text.get_valid_filename": secure_filename,
    **{f"{m}.safe_join": safe_join for m in ("werkzeug.utils", "werkzeug.security", "flask", "flask.helpers")},
    "django.utils._os.safe_join": _safe_join_or_fail,
    "django.utils.http.url_has_allowed_host_and_scheme": _safe_url, "django.utils.http.is_safe_url": _safe_url,
    "ldap3.utils.conv.escape_filter_chars": _escape_ldap, "ldap.filter.escape_filter_chars": _escape_ldap,
    "json.dumps": json.dumps, "json.loads": json.loads,
    "base64.b64encode": base64.b64encode, "base64.b64decode": base64.b64decode, "base64.b32encode": base64.b32encode,
    "base64.urlsafe_b64encode": base64.urlsafe_b64encode, "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
    "base64.b32decode": base64.b32decode, "base64.standard_b64decode": base64.standard_b64decode,
    "base64.standard_b64encode": base64.standard_b64encode, "base64.b16decode": base64.b16decode,
    "binascii.unhexlify": _unhex, "binascii.hexlify": binascii.hexlify, "bytes.fromhex": bytes.fromhex,
    "uuid.UUID": lambda s, *_a, **_k: uuid.UUID(s), "ipaddress.ip_address": ipaddress.ip_address,
    "ipaddress.ip_network": ipaddress.ip_network, "decimal.Decimal": decimal.Decimal,
    "datetime.datetime.strptime": datetime.datetime.strptime, "datetime.date.fromisoformat": datetime.date.fromisoformat,
    "datetime.datetime.fromisoformat": datetime.datetime.fromisoformat,
    "textwrap.dedent": textwrap.dedent, "textwrap.shorten": textwrap.shorten,
    **{f"re.{f}": getattr(re, f) for f in ("match", "fullmatch", "search", "sub", "split", "findall", "escape", "compile",
                                           "subn")},
    "str": str, "int": int, "float": float, "bool": bool, "bytes": bytes, "ord": ord, "chr": chr, "hex": hex, "oct": oct,
    "bin": bin, "repr": repr, "ascii": ascii, "abs": abs, "round": round, "format": format, "sum": sum, "min": min,
    "max": max, "sorted": sorted, "any": any, "all": all, "len": len, "divmod": divmod, "pow": pow, "tuple": tuple,
    "list": list, "set": set, "frozenset": frozenset, "dict": dict, "range": lambda *a: list(range(*a)),
    "enumerate": lambda it, start=0: list(enumerate(it, start)), "zip": lambda *a: list(zip(*a)),
    "reversed": lambda it: list(reversed(it)), "bytearray": bytes,
}
IDENTITY = {"copy.copy", "copy.deepcopy", "iter", "django.utils.encoding.force_str", "django.utils.encoding.smart_str",
            "typing.cast", "str.strip"}
# SQLAlchemy arma la consulta y manda los valores aparte. Sólo aquí pega el texto tal como llega.
SQL_PIECES = {f"sqlalchemy{part}.{name}" for part in ("", ".sql", ".sql.expression") for name in ("text", "literal_column")}
SQL_PIECE_METHODS = {"prefix_with", "suffix_with", "with_hint", "with_statement_hint", "op", "bool_op"}
SAME_SQL = {"bindparams", "columns", "execution_options"}       # `text(…).bindparams(…)` sigue siendo esa consulta
SQL_STATEMENT = re.compile(r"(?i)\s*\(*\s*(select|insert|update|delete|with|create|drop|alter|merge|replace|truncate|call|exec|"
                           r"pragma|values|begin|set|show|explain)\b")
# Preguntarle algo a una columna da una condición con el valor aparte, venga el modelo de donde venga.
COLUMN_TESTS = {"like", "ilike", "not_like", "notlike", "not_ilike", "notilike", "in_", "not_in", "notin_", "contains",
                "icontains", "startswith", "istartswith", "endswith", "iendswith", "between", "is_distinct_from",
                "is_not_distinct_from", "regexp_match", "any_", "is_", "is_not", "isnot"}
# Quien ataca puede escribir justo lo que, al decodificarse, da el texto que quiere.
DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.b32decode", "base64.b16decode",
            "base64.standard_b64decode", "binascii.unhexlify", "bytes.fromhex", "urllib.parse.unquote",
            "urllib.parse.unquote_plus", "html.unescape", "zlib.decompress", "gzip.decompress", "codecs.decode"}
# Cómo se manda un ataque a cada decodificador cuando antes pasa por un filtro.
ENCODINGS: dict[str, Callable[[str], str]] = {
    "b64": lambda s: base64.b64encode(s.encode()).decode(),
    "b64 sin =": lambda s: base64.b64encode((" " * (-len(s.encode()) % 3) + s).encode()).decode(), "b32": lambda s: base64.b32encode(s.encode()).decode(),
    "hex": lambda s: s.encode().hex(), "quote": lambda s: "".join(f"%{b:02X}" for b in s.encode()),
    "html": lambda s: "".join(f"&#{ord(c)};" for c in s),
    "json": lambda s: json.dumps(s, ensure_ascii=False)}


def encodings_for(decoder: str) -> tuple[str, ...]:
    last = decoder.rsplit(".", 1)[-1]
    kinds = {"b64decode": ("b64", "b64 sin ="), "b32decode": ("b32",), "hex": ("hex",), "b16decode": ("hex",),
             "unquote": ("quote",), "unescape": ("html",), "loads": ("json",), "safe_load": ("json",), "literal_eval": ("json",)}
    return next((kind for word, kind in kinds.items() if word in last), ())


PARSERS = {"json.loads", "json.load", "simplejson.loads", "orjson.loads", "ujson.loads", "yaml.safe_load", "yaml.full_load",
           "tomllib.loads", "urllib.parse.parse_qs", "ast.literal_eval"}
SAFE_LOADS = {"yaml.safe_load"}

CONSTANTS: dict[str, Any] = {
    **{f"string.{n}": getattr(string, n) for n in ("ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits",
                                                    "hexdigits", "punctuation", "printable", "whitespace", "octdigits")},
    "os.sep": "/", "os.path.sep": "/", "os.linesep": "\n", "os.curdir": ".", "os.pardir": "..",
    "xml.sax.handler.feature_external_ges": "http://xml.org/sax/features/external-general-entities",
    "xml.sax.handler.feature_external_pes": "http://xml.org/sax/features/external-parameter-entities",
    "re.IGNORECASE": re.IGNORECASE, "re.I": re.I, "re.ASCII": re.ASCII, "re.A": re.A, "re.DOTALL": re.DOTALL,
    "re.S": re.S, "re.MULTILINE": re.MULTILINE, "re.M": re.M, "re.VERBOSE": re.VERBOSE, "re.X": re.X,
    "re.UNICODE": re.UNICODE, "re.U": re.U,
}

GUESSABLE = {f"random.{f}": v for f, v in {
    "random": 0.5488135, "randint": 73, "randrange": 73, "getrandbits": 2357136044, "uniform": 0.5488135,
    "normalvariate": 0.4001572, "gauss": 0.4001572, "betavariate": 0.4, "expovariate": 0.7, "triangular": 0.5,
    "randbytes": b"\x8f\x1c\x07", "lognormvariate": 1.4, "vonmisesvariate": 0.4, "gammavariate": 0.4,
    "paretovariate": 1.4, "weibullvariate": 0.4, "binomialvariate": 1}.items()}
GUESSABLE_PICKS = {"random.choice", "random.choices", "random.sample"}

TEXT_METHODS = {m for m in dir(str) if not m.startswith("_")} - {"maketrans"}
BYTES_METHODS = {m for m in dir(bytes) if not m.startswith("_")} - {"maketrans"}
PATH_METHODS = {"joinpath", "with_suffix", "with_name", "with_stem", "as_posix", "is_absolute", "is_relative_to",
                "relative_to", "match"}
PATH_ATTRS = {"name", "stem", "suffix", "parent", "parts", "suffixes", "anchor", "parents"}
URL_ATTRS = {"scheme", "netloc", "hostname", "path", "query", "fragment", "port", "params", "username", "password"}
PATTERN_METHODS = {"match", "fullmatch", "search", "sub", "split", "findall", "subn"}
MATCH_METHODS = {"group", "groups", "groupdict", "start", "end", "span"}
NUMBER_METHODS = {"bit_length", "is_integer", "to_bytes", "hex", "isoformat", "strftime", "quantize", "date", "year"}
WIDE = {"ljust", "rjust", "center", "zfill", "expandtabs"}
MAX_TEXT = 4000

_REPEATED_GROUP = re.compile(r"\((?:\?:|\?P<\w+>)?([^()]*)\)(?:[+*]|\{\d*,)")
_OPTIONAL_PART = re.compile(r"(?:\[[^\]]*\]|\\?.)(?:\{[^}]*\}|[+*?])\??")


def runs_long(pattern: Any) -> bool:
    """Un grupo repetido cuyo contenido también se repite, sin nada fijo que lo separe, como `(a+)+`, puede tardar
    años en contestar. Un patrón así no se ejecuta."""
    text = getattr(pattern, "pattern", pattern)
    if isinstance(text, bytes):
        text = text.decode("latin-1")
    if not isinstance(text, str) or len(text) > 500:
        return True
    return any(re.search(r"[+*]|\{\d*,", body) and not _OPTIONAL_PART.sub("", body)
               for body in _REPEATED_GROUP.findall(text))

