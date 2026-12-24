"""Qué se intenta y cómo se sabe si funcionó.

Cada familia tiene unos cuantos ataques y una función que resume la **forma** de lo que llega al destino: en SQL,
la secuencia de palabras y literales; en una ruta, la carpeta; en una dirección, el servidor. Si el ataque produce
una forma que un texto inofensivo no produce, quien escribió ese texto está cambiando la instrucción y no sólo un dato.
"""

from __future__ import annotations

import ast
import contextlib
import posixpath
import re
import sqlite3
from collections.abc import Callable, Hashable, Iterable
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urlsplit

from .values import parse

# Dos textos sin malicia. Se eligieron para que también sean base64, hexadecimal e identificador válidos, y el
# segundo además un número: así llegan al destino aunque el código los convierta o los revise.
HARMLESS = ("abcd", "1234")


_KEYWORDS = frozenset("""or and not in is null like glob between exists case when then else end union intersect except select
from where group having order by limit offset join on as distinct all insert into values update set delete drop alter create
table index view exec execute call pragma attach begin commit div mod true false""".split())


def sql_shape(text: str, escapes: bool = True) -> Hashable:
    """Palabras clave, operadores y literales en orden. El contenido de un literal no importa; que se abra otro, sí."""
    quoted = r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|`[^`]*`" if escapes else r"'[^']*'|\"[^\"]*\""
    token = re.compile(rf"(?P<lit>{quoted})|(?P<note>--[^\n]*|/\*.*?(?:\*/|$))|(?P<num>\b\d+(?:\.\d+)?\b)|(?P<word>\w+)|"
                       r"(?P<open>['\"`])|(?P<op>[^\s\w])", re.DOTALL)
    return tuple((m.lastgroup, m.group().lower() if m.lastgroup in ("op", "open") or m.group().lower() in _KEYWORDS else "")
                 for m in token.finditer(text))


def xpath_shape(text: str) -> Hashable:
    return sql_shape(text, escapes=False)


_SHELL_OPS = re.compile(r"\$\(|\$\{|\$\w|`|\|\||&&|[;|&<>\n]")


def _shell(text: str) -> tuple[str, str, tuple[str, ...], bool]:
    """Cómo lee una terminal este texto: lo que sigue vivo, lo que además está fuera de comillas dobles, los operadores
    activos y si quedó una comilla abierta. Entre comillas simples y después de `#` nada cuenta."""
    live, bare, ops = [], [], []
    quote = ""
    i = 0
    while i < len(text):
        c = text[i]
        if quote == "'":
            quote = "" if c == "'" else quote
        elif c == "\\":
            i += 1
        elif c == '"':
            quote = "" if quote else c
        elif quote:
            live.append(c)
            if c == "`" or text.startswith("$(", i):
                ops.append("$(")
        elif c == "'":
            quote = c
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;|&()"):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        else:
            m = _SHELL_OPS.match(text, i)
            word = m.group() if m else c
            if m:
                ops.append(word)
            live.append(word)
            bare.append(word)
            i += len(word)
            continue
        if c in "'\"":                          # una comilla pega lo que rodea: `a''b` es una sola palabra
            live.append("'")
            bare.append("'")
        i += 1
    return "".join(live), "".join(bare), tuple(ops), bool(quote)


def shell_shape(text: str) -> Hashable:
    """Operadores que quedan activos: fuera de comillas todos; entre comillas dobles, sólo `$()` y el acento grave."""
    return _shell(text)[2:]


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.shape: list[Hashable] = []
        self.runs = False                       # el navegador ejecutaría algo de lo que se mandó
        self.last = ""

    def handle_starttag(self, tag, attrs):
        links = tuple(v.split(":")[0].strip().lower() for k, v in attrs
                      if k in ("href", "src", "action") and v and re.match(r"\s*\w+:", v))
        self.shape.append((tag, tuple(k for k, _ in attrs), links))
        self.last = tag
        self.runs = self.runs or any(v and ("alert(1)" in v or v.startswith("stop()//")) and
                                     (k.startswith("on") or "javascript" in links) for k, v in attrs)
        self.runs = self.runs or tag == "script" and _HIS.fullmatch(url_shape(dict(attrs).get("src") or "")[1]) is not None

    def handle_data(self, data):
        self.runs = self.runs or self.last == "script" and "alert(1)" in data

    def handle_endtag(self, tag):
        self.shape.append("/" + tag)
        self.last = ""

    def handle_comment(self, data):
        self.shape.append("!--")


def html_shape(text: str) -> Hashable:
    """Etiquetas y atributos, sin el texto. Un ataque que sigue siendo texto no cambia nada."""
    tags = _Tags()
    tags.feed(text)
    tags.close()
    return (tuple(tags.shape), tags.rawdata.count("<"))


def path_shape(text: str) -> Hashable:
    """La carpeta a la que se llega de verdad, después de resolver los `..`."""
    return posixpath.dirname(posixpath.normpath(text))


def url_shape(text: str) -> tuple[str, str]:
    """El servidor al que se va. Un navegador lee `/\\evil.example` y `///evil.example` como `//evil.example`."""
    clean = re.sub(r"^/{2,}", "//", re.sub(r"[\t\r\n]", "", text.strip()).replace("\\", "/"))
    try:
        parts = urlsplit(clean)
        return (parts.scheme if parts.scheme not in ("http", "https") else "http" if parts.netloc else "",
                parts.hostname or "")
    except ValueError:
        return ("", clean)


def redirect_shape(text: str) -> tuple[str, str]:
    """El servidor al que acaba yendo el navegador. Flask, Django, Starlette y aiohttp mandan `\\` como `%5C`, así que
    `/\\evil.example` se queda en el sitio. `////evil.example` y `https:///evil.example` no: las diagonales de más se ignoran,
    y `urlsplit` dice que ninguna de las dos tiene servidor."""
    sent = re.sub(r"[\t\r\n]", "", text.strip()).replace("\\", "%5C")
    return url_shape(re.sub(r"(?i)^(https?:)?/{2,}", r"\1//", sent))


def ldap_shape(text: str) -> Hashable:
    """Paréntesis, operadores y comodines del filtro. `&`, `|` y `!` sólo operan justo después de un paréntesis (RFC 4515)."""
    return tuple(re.findall(r"\(\s*[&|!]?|\)|\*", re.sub(r"\\[0-9a-fA-F]{2}", "", text)))


def code_shape(text: str) -> Hashable:
    """Llamadas, accesos e importaciones que ejecutaría Python. Un texto que no es código no ejecuta nada."""
    try:
        tree = parse(text.strip())
    except (SyntaxError, ValueError):
        return "no es código"
    return tuple(sorted(type(n).__name__ for n in ast.walk(tree)
                        if isinstance(n, (ast.Call, ast.Attribute, ast.Import, ast.ImportFrom, ast.Delete))))


def template_shape(text: str) -> Hashable:
    return tuple(re.findall(r"\{\{|\{%", text))


def exact(text: str) -> Hashable:
    """Para los destinos donde basta con que el dato sea de fuera: leer un pickle ajeno ya es ejecutarlo."""
    return text


# ── ¿El ataque funciona, o sólo descompone la instrucción? ──────────────────────────────────────────────


def _sql_parses(text: str) -> bool:
    """Lo decide el analizador de SQLite. Que falte la tabla no importa: primero revisa que la frase esté bien escrita."""
    plain = re.sub(r"(?i)\bilike\b", "LIKE", re.sub(r"%\(\w+\)s|%s", "?", re.sub(r"::\w+", "", text)))
    try:
        with contextlib.closing(sqlite3.connect(":memory:")) as con:
            # Base vacía en memoria, y EXPLAIN no ejecuta la frase: aquí lo peligroso es justo lo que se quiere leer.
            # nosemgrep: python.sqlalchemy.security.sqlalchemy-execute-raw-query.sqlalchemy-execute-raw-query
            con.execute("EXPLAIN " + plain)
    except sqlite3.Error as error:
        return not re.search(r"syntax error|unrecognized token|incomplete input|one statement", str(error))
    except (ValueError, sqlite3.Warning):
        return False
    return True


def _condition(text: str) -> str:
    """Sólo el WHERE. Entre un motor de base de datos y otro cambia lo demás; las condiciones se escriben igual."""
    found = re.search(r"(?is)\bwhere\b.*?(?=\breturning\b|$)", text)
    return "SELECT 1 " + found.group() if found else text


def _skeleton(text: str) -> list[str]:
    return [word for _, word in sql_shape(text) if word]


def _names(text: str) -> set[str]:
    """Tablas y columnas: las palabras sueltas que no son de SQL."""
    bare = re.sub(r"'(?:[^']|'')*'|\"[^\"]*\"|--[^\n]*|/\*.*?(?:\*/|$)", " ", text, flags=re.DOTALL)
    return {word.lower() for word in re.findall(r"\b[^\W\d]\w*", bare)} - _KEYWORDS


# Un pedazo de consulta, como el de `where(text(…))`, se comprueba en el lugar donde iría.
_PIECES = ("SELECT * FROM t WHERE {}", "SELECT * FROM t ORDER BY {}", "SELECT {} FROM t")


def sql_works(text: str, normal: Iterable[str]) -> bool:
    """Hay operadores nuevos fuera de las comillas, la frase completa sigue siendo SQL y no nombra columnas inventadas."""
    if _skeleton(text) in map(_skeleton, normal) or _names(text) - set.intersection(*map(_names, normal)):
        return False
    for around in ("{}", *_PIECES):
        if any(_sql_parses(around.format(usual)) for usual in normal):
            return _sql_parses(around.format(text))
    # Es de otro motor. Si ni la condición se entiende, no hay cómo comprobarlo y no se promete.
    return any(_sql_parses(_condition(usual)) for usual in normal) and _sql_parses(_condition(text))


def xpath_works(text: str, _normal: Iterable[str]) -> bool:
    bare = re.sub(r"'[^']*'|\"[^\"]*\"", "", text)
    return not re.search(r"['\"]", bare) and all(bare.count(a) == bare.count(b) for a, b in ("()", "[]"))


def shell_works(text: str, _normal: Iterable[str]) -> bool:
    """Queda un `id` solo, en el lugar de un comando y con las comillas cerradas."""
    live, bare, _, unclosed = _shell(text)
    if unclosed:
        return False
    return bool(re.search(r"\$\(id\)|`id`", live)) or any(
        part.strip() == "id" for part in re.split(r"\|\||&&|[;|&\n]", bare))


def _is_statement(text: str) -> bool:
    """`x = 1` sólo se puede correr con `exec`."""
    try:
        return any(not isinstance(node, ast.Expr) for node in parse(text.strip()).body)
    except (SyntaxError, ValueError):
        return False


def code_works(text: str, normal: Iterable[str]) -> bool:
    """`eval` sólo acepta expresiones. El ataque puede ser otra cosa si algún texto normal ya lo era."""
    try:
        tree = parse(text.strip())
    except (SyntaxError, ValueError):
        return False
    if (len(tree.body) != 1 or not isinstance(tree.body[0], ast.Expr)) and not any(map(_is_statement, normal)):
        return False
    return any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "exit" for n in ast.walk(tree))


def path_works(text: str, normal: Iterable[str]) -> bool:
    """La ruta llega a una carpeta que existe en cualquier Linux, y paso a paso, como lo hace el sistema: `foto_../..`
    falla, porque no hay una carpeta `foto_..`."""
    known = ("/", "/etc", "/bin", "/srv", "/srv/app")
    folder = posixpath.normpath(posixpath.join("/srv/app", posixpath.dirname(text)))
    if folder not in known or text.rstrip(".").endswith("/") or posixpath.normpath(posixpath.join("/srv/app", text)) in known:
        return False                            # o es una carpeta, y una carpeta no se abre como archivo
    given = [part for part in text.split("/") if part not in ("", ".")]
    usual = {part for path in normal for part in path.split("/")[:-1]}
    real: list[str] = []
    for part in given:
        if part != "..":
            real.append(part)
            continue
        if any(name not in usual for name in real):
            return False
        if real:
            real.pop()
    return "\0" not in text


def html_works(text: str, _normal: Iterable[str]) -> bool:
    tags = _Tags()
    tags.feed(text)
    tags.close()
    return tags.runs


# `https://bueno` + `.evil.example` sí le pertenece a quien ataca; `https://.evil.example` no lleva a ningún lado.
# Tampoco `evil.bueno.example`, que es de `bueno.example`; `evilbueno.example`, en cambio, lo registra cualquiera.
_HIS = re.compile(r"([\w-]+\.)*(evil|bad)[\w-]*\.((com|co|org|net|gob|gov|edu|ac)\.)?[a-z]+")
_OWNED = re.compile(r"[\w-]+\.((com|co|org|net|gob|gov|edu|ac)\.)?[a-z]+$")       # lo que se registra: `bueno.com.mx`


def url_works(text: str, _normal: Iterable[str]) -> bool:
    """Quien se conecta es una biblioteca, que pide la dirección completa: `//evil.example` y `buenohttps://…` le dan error."""
    scheme, host = url_shape(text)
    return scheme in ("http", "ftp") and _HIS.fullmatch(host) is not None


def redirect_works(text: str, _normal: Iterable[str]) -> bool:
    """El navegador completa `//evil.example` con el protocolo de la página, pero con `buenohttps://evil.example` no va a
    ningún lado: para él, `buenohttps` es un protocolo que no conoce."""
    scheme, host = redirect_shape(text)
    return scheme in ("http", "") and _HIS.fullmatch(host) is not None


def ldap_works(text: str, _normal: Iterable[str]) -> bool:
    bare = re.sub(r"\\[0-9a-fA-F]{2}", "", text)
    return bare.count("(") == bare.count(")")


def _always(_text: str, _normal: Iterable[str]) -> bool:
    return True


Works = Callable[[str, Iterable[str]], bool]


class Family:
    """Un destino peligroso: cómo se llama la falla, qué tan grave es, qué se intenta y cómo se mide."""

    def __init__(self, rule: str, cwe: int, severity: str, shape: Callable[[str], Hashable],
                 attacks: tuple[str, ...] = (), works: Works = _always, harmless_shapes: tuple[Hashable, ...] = (),
                 samples: tuple[str, ...] = HARMLESS):
        self.rule, self.cwe, self.severity, self.shape = rule, cwe, severity, shape
        self.attacks = attacks
        self.works = works
        self.harmless_shapes = harmless_shapes
        self.samples = samples                  # para saber si, pegado a una palabra, algo así pasa la revisión

    def breaks(self, attacked: str, normal: set[Hashable]) -> bool:
        shape = self.shape(attacked)
        return shape not in normal and shape not in self.harmless_shapes

    def given(self, _words: Iterable[str]) -> tuple[str, ...]:
        """Ataques que salen de lo que el propio código compara."""
        return ()


class _PathFamily(Family):
    """Salirse de la carpeta es la falla; entrar a una subcarpeta, no."""

    def given(self, words: Iterable[str]) -> tuple[str, ...]:
        """`ruta.startswith("/srv/menu")` también lo cumple `/srv/menu-viejo`, que es otra carpeta."""
        return tuple(f"../{posixpath.basename(word)}-x" for word in words if word.startswith("/") and posixpath.basename(word))

    def breaks(self, attacked: str, normal: set[Hashable]) -> bool:
        path = posixpath.normpath(attacked)
        try:                                    # la carpeta que comparten las rutas inofensivas
            folder = posixpath.commonpath([str(f) for f in normal])
        except ValueError:                      # unas empiezan con `/` y otras no, o no hay ninguna
            folder = ""
        if not folder:
            return path.startswith(("/", "../")) or path == ".."
        return folder != "/" and path != folder and not path.startswith(f"{folder}/")


class _ServerFamily(Family):
    """Ir a otro servidor es la falla; ir a otro del mismo dueño, no: `loquesea.bueno.example`."""

    def breaks(self, attacked: str, normal: set[Hashable]) -> bool:
        def owner(shape: Any) -> Optional[str]:
            found = _OWNED.search(shape[1])
            return found[0] if found else None

        mine = owner(self.shape(attacked))
        return super().breaks(attacked, normal) and (mine is None or {mine} != {owner(shape) for shape in normal})


FAMILIES: dict[str, Family] = {f.rule: f for f in (
    Family("FLOW-SQL", 89, "CRITICAL", sql_shape,
           ("' OR '1'='1", "1 OR 1=1", '" OR "1"="1', "' OR 1=1--", "1) OR (1=1", "') OR ('1'='1", "'OR'1'='1", "'/**/OR/**/1=1--",
            "1/**/OR/**/1=1", "'='", '"="', "1=0", "1 OR 1"), sql_works),      # `id = 1=0`: todos menos el 1
    Family("FLOW-COMMAND", 78, "CRITICAL", shell_shape,
           (";id;", "$(id)", "`id`", "';id;'", '";id;"', "|id;", "&id&", "\nid\n", "'$(id)'", "';id #", '";id #'), shell_works),
    _PathFamily("FLOW-PROGRAM", 78, "CRITICAL", path_shape, ("../../../../../../bin/sh", "/bin/sh"), path_works),
    Family("FLOW-CODE", 94, "CRITICAL", code_shape,
           ("exit()", "'+exit()+'", '"+exit()+"', "');exit()#", '");exit()#', "1);exit()#", "';exit()#", '";exit()#',
            " if exit() else 1", "exit()#", ";exit()#"), code_works, harmless_shapes=("no es código", ())),
    Family("FLOW-TEMPLATE", 1336, "CRITICAL", template_shape, ("{{7*7}}", "{%print(7)%}")),
    Family("FLOW-DESERIALIZE", 502, "CRITICAL", exact),
    _PathFamily("FLOW-PATH", 22, "HIGH", path_shape,
                (*(climb + target for target in ("etc/passwd", "etc")
                   for climb in ("../" * 6, "/", "....//" * 6, "..././" * 6, "/" + "../" * 6, "../" * 3)), "../x", ".."),
                path_works),
    Family("FLOW-XSS", 79, "HIGH", html_shape,
           ("<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "'><img src=x onerror=alert(1)>",
            '" onfocus="alert(1)', "' onfocus='alert(1)", "javascript:alert(1)", "<img src=x onerror=alert(1)>",
            "<svg/onload=stop()//",             # corto, sin espacios, y lo cierra el `>` que siga en la página
            "<script src=//evil.example></script>"), html_works),       # no le importan las mayúsculas
    _ServerFamily("FLOW-SSRF", 918, "HIGH", url_shape,
                  ("evil.example/x", ".evil.example/x", "@evil.example/x", "https://evil.example/x", "//evil.example/x",
                   "https://bad.example/x", "https://evil"), url_works,      # `https://evil` + `bueno.example`
                  samples=(*HARMLESS, "https://abcd")),
    Family("FLOW-XXE", 611, "HIGH", exact),
    Family("FLOW-LDAP", 90, "HIGH", ldap_shape, ("*)(uid=*", "*", "x)(|(uid=*", "*))(|(uid=*"), ldap_works),
    Family("FLOW-XPATH", 643, "HIGH", xpath_shape,
           ("' or '1'='1", "'or'1'='1", '" or "1"="1', "1 or 1=1", "'] | //*['"), xpath_works),
    _ServerFamily("FLOW-REDIRECT", 601, "MEDIUM", redirect_shape,
                  ("evil.example/x", ".evil.example/x", "@evil.example/x", "https://evil.example/x", "/evil.example/x", "//evil.example/x",
                   "////evil.example/x", "https:///evil.example/x", "https://bad.example/x", "https://evil"), redirect_works,
                  harmless_shapes=(("", ""),),        # se queda en el mismo sitio
                  samples=(*HARMLESS, "https://abcd")),
    Family("FLOW-SESSION", 501, "LOW", exact),
)}

# Fallas que se ven sin seguir ningún dato: basta con la llamada y sus argumentos.
CALLS: dict[str, tuple[int, str]] = {
    "CALL-WEAK-HASH": (328, "LOW"),
    "CALL-WEAK-HASH-SECRET": (328, "HIGH"),
    "CALL-WEAK-RANDOM": (330, "HIGH"),
    "CALL-COOKIE": (614, "MEDIUM"),
    "UNTRACED-SQL": (89, "LOW"),
    "UNTRACED-COMMAND": (78, "LOW"),
    "UNTRACED-CODE": (94, "LOW"),
    "UNTRACED-DESERIALIZE": (502, "LOW"),
}
