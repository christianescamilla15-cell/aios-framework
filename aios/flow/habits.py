"""Costumbres peligrosas que se ven sin seguir ningún dato: el modo de depuración encendido, una contraseña en la bitácora,
una petición sin límite de tiempo.

Se leen del árbol del programa y no de su texto: un comentario o una cadena que las mencione no cuentan, y una llamada
partida en varias líneas se lee completa. Las reglas por forma de `security_gate` con el mismo nombre quedan de respaldo
para los archivos que no se pueden leer.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from typing import NamedTuple, Optional, Union

Function = Union[ast.FunctionDef, ast.AsyncFunctionDef]


class Habit(NamedTuple):
    rule: str
    line: int


# Regla → (gravedad, tipo de falla). Baja: conviene arreglarlo, pero por sí solo no abre ninguna puerta.
KINDS: dict[str, tuple[str, str]] = {
    "DEBUG-CODE-FLASK-ACTIVE": ("CRITICAL", "CWE-489"),
    "DEBUG-CODE-DJANGO-SETTING": ("HIGH", "CWE-489"),
    "INSECURE-BIND-DJANGO-WILDCARD-HOST": ("HIGH", "CWE-284"),
    "INSECURE-BIND-PYTHON": ("MEDIUM", "CWE-284"),
    "SENSITIVE-DATA-LOG-PY": ("HIGH", "CWE-532"),
    "CREDENTIAL-PLAINTEXT-FILE-WRITE-PY": ("HIGH", "CWE-256"),
    "SESSION-KEY-IN-CODE-PY": ("HIGH", "CWE-798"),
    "STATIC-AUTH-BYPASS-NONE": ("HIGH", "CWE-287"),
    "AUTH-MISSING-FLASK-ROUTE": ("MEDIUM", "CWE-306"),
    "VERBOSE-ERROR-TRACEBACK-PY": ("HIGH", "CWE-209"),
    "VERBOSE-ERROR-EXCEPTION-IN-RESPONSE-PY": ("MEDIUM", "CWE-209"),
    "MISSING-TIMEOUT-REQUESTS-PY": ("MEDIUM", "CWE-400"),
    "MISSING-TIMEOUT-URLLIB-PY": ("MEDIUM", "CWE-400"),
    "MISSING-TIMEOUT-SUBPROCESS-PY": ("LOW", "CWE-400"),
    "MISSING-RATE-LIMIT-FLASK-ROUTE": ("LOW", "CWE-770"),
    "BARE-EXCEPT-HANDLER-PY": ("LOW", "CWE-703"),
}


def habits(tree: ast.Module, file: str = "", guarded: bool = False) -> list[Habit]:
    """Las costumbres peligrosas de un archivo. `guarded`: en otro archivo del proyecto se cuida la entrada a las rutas."""
    names = _imported(tree)
    found = list(_settings(tree, file))
    guarded = guarded or guards_routes(tree)
    limited = any(_LIMITER.search(_last_name(node)) for node in ast.walk(tree) if isinstance(node, (ast.Name, ast.Attribute)))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            found += _call(node, names)
        elif isinstance(node, ast.Assign):
            found += _debug_flag(node, names)
            found += _session_key(node, names)
        elif isinstance(node, ast.ExceptHandler) and _swallows(node):
            found.append(Habit("BARE-EXCEPT-HANDLER-PY", node.lineno))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found += _function(node, names, guarded, limited)
    return sorted(set(found), key=lambda habit: (habit.line, habit.rule))


# ── Nombres ──────────────────────────────────────────────────────────────────────────────────────────────


def _imported(tree: ast.AST) -> dict[str, str]:
    """Cómo se llama en realidad cada nombre importado: con `from requests import get as g`, g es requests.get."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update({alias.asname: alias.name for alias in node.names if alias.asname})
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names.update({alias.asname or alias.name: f"{node.module}.{alias.name}" for alias in node.names})
    return names


def _dotted(node: ast.AST, names: dict[str, str]) -> str:
    """El nombre completo de lo que se usa: «requests.get», «self.log.info», «logging.getLogger().info»."""
    if isinstance(node, ast.Name):
        return names.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value, names)}.{node.attr}"
    if isinstance(node, ast.Call):
        return f"{_dotted(node.func, names)}()"
    return ""


def _is(node: Optional[ast.AST], value: object) -> bool:
    return isinstance(node, ast.Constant) and type(node.value) is type(value) and node.value == value


def _keyword(call: ast.Call, name: str) -> Optional[ast.expr]:
    return next((k.value for k in call.keywords if k.arg == name), None)


# ── Llamadas ─────────────────────────────────────────────────────────────────────────────────────────────

_NETWORK = re.compile(r"requests\.(get|post|put|delete|patch|head|options|request)")
_PROCESS = re.compile(r"subprocess\.(run|call|check_call|check_output)")
_SERVERS = frozenset({"run", "listen", "bind", "serve", "make_server", "run_simple", "create_server"})
_EVERYWHERE = frozenset({"0.0.0.0", "::"})
_LOG_LEVELS = frozenset({"debug", "info", "warning", "warn", "error", "exception", "critical", "fatal", "log"})
_KEY_FILE = re.compile(r"(^|[/_.-])(passwords?|passwd|secrets?|credentials?|api[-_]?keys?|private[-_]?key|token)([/_.-]|$)"
                       r"|(^|/)\.env|\.(pem|key)$", re.IGNORECASE)
_SECRET = re.compile(r"(^|_)(passw(or)?d|pwd|passphrase|contrase(n|ñ)a|secret(_key)?|api_?key|private_?key|credentials?|bearer|"
                     r"(access|refresh|auth|api|session|bearer|id|csrf|jwt)_?token)$", re.IGNORECASE)


def _call(call: ast.Call, names: dict[str, str]) -> Iterator[Habit]:
    name = _dotted(call.func, names)
    owner, _, last = name.rpartition(".")
    given = {k.arg for k in call.keywords}
    if last in ("update", "from_mapping") and owner.rpartition(".")[2] == "config" and _written(_keyword(call, "SECRET_KEY")):
        yield Habit("SESSION-KEY-IN-CODE-PY", call.lineno)
    if "timeout" not in given and None not in given:              # None es **opciones: ahí puede venir el límite
        if _NETWORK.fullmatch(name):
            yield Habit("MISSING-TIMEOUT-REQUESTS-PY", call.lineno)
        elif name == "urllib.request.urlopen" and len(call.args) < 3:
            yield Habit("MISSING-TIMEOUT-URLLIB-PY", call.lineno)
        elif _PROCESS.fullmatch(name):
            yield Habit("MISSING-TIMEOUT-SUBPROCESS-PY", call.lineno)
    if last in ("run", "run_server") and _is(_keyword(call, "debug"), True) and (
            owner.endswith("()") or owner.rpartition(".")[2] in ("app", "application", "server")
            or any(real.split(".")[0] in ("flask", "dash") for real in names.values())):
        yield Habit("DEBUG-CODE-FLASK-ACTIVE", call.lineno)
    if last in _SERVERS and any(_opens_to_all(part) for part in [*call.args, *(k.value for k in call.keywords)]):
        yield Habit("INSECURE-BIND-PYTHON", call.lineno)
    if name in ("open", "io.open", "codecs.open") and _writes_keys(call):
        yield Habit("CREDENTIAL-PLAINTEXT-FILE-WRITE-PY", call.lineno)
    if name in ("print", "sys.stdout.write", "sys.stderr.write") or last in _LOG_LEVELS and "log" in owner.lower():
        shown = [*call.args, *(k.value for k in call.keywords)]
        if any(_SECRET.search(_last_name(part)) for arg in shown for part in _shown(arg)) or any(map(_labelled, shown)):
            yield Habit("SENSITIVE-DATA-LOG-PY", call.lineno)


def _opens_to_all(node: ast.expr) -> bool:
    if isinstance(node, (ast.Tuple, ast.List)):
        return any(_opens_to_all(part) for part in node.elts)
    return isinstance(node, ast.Constant) and node.value in _EVERYWHERE


def _writes_keys(call: ast.Call) -> bool:
    path = call.args[0] if call.args else _keyword(call, "file")
    mode = call.args[1] if len(call.args) > 1 else _keyword(call, "mode")
    return (isinstance(path, ast.Constant) and isinstance(path.value, str) and bool(_KEY_FILE.search(path.value))
            and isinstance(mode, ast.Constant) and isinstance(mode.value, str) and bool(set(mode.value) & set("wax")))


def _shown(node: ast.expr) -> Iterator[ast.expr]:
    """Las partes que se escriben tal cual. Lo que antes pasa por otra función (mask, len, hash) ya no es el secreto."""
    if isinstance(node, ast.JoinedStr):
        for value in node.values:
            if isinstance(value, ast.FormattedValue):
                yield from _shown(value.value)
    elif isinstance(node, ast.BinOp):
        yield from _shown(node.left)
        yield from _shown(node.right)
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        for part in node.elts:
            yield from _shown(part)
    elif isinstance(node, ast.Dict):
        for part in node.values:
            yield from _shown(part)
    elif isinstance(node, ast.IfExp):
        yield from _shown(node.body)
        yield from _shown(node.orelse)
    elif isinstance(node, ast.Call):
        if (isinstance(node.func, ast.Attribute) and node.func.attr == "format"
                or isinstance(node.func, ast.Name) and node.func.id in ("str", "repr")):
            for part in [*node.args, *(k.value for k in node.keywords)]:
                yield from _shown(part)
    else:
        yield node


def _labelled(node: ast.expr) -> bool:
    """`f"auth token={token}"`: «token» solo puede ser cualquier cosa; el texto de al lado dice que es una credencial."""
    parts = node.values if isinstance(node, ast.JoinedStr) else []
    for before, value in zip(parts, parts[1:]):
        if isinstance(before, ast.Constant) and isinstance(value, ast.FormattedValue):
            label = re.search(r"([\w -]+?)\s*[:=]\s*['\"]?$", str(before.value))
            name = _last_name(value.value).lower()
            whole = re.sub(r"[ -]+", "_", label[1].strip().lower()) if label else ""
            if name and whole.endswith(name) and _SECRET.search(whole):
                return True
    return False


def _last_name(node: ast.expr) -> str:
    """El nombre que dice qué es el dato: `cfg.password`, `datos["password"]` y `password` son «password»."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
        return str(node.slice.value)
    return ""


# ── Ajustes del proyecto y excepciones ───────────────────────────────────────────────────────────────────


def _debug_flag(node: ast.Assign, names: dict[str, str]) -> Iterator[Habit]:
    """`app.debug = True` y `app.config["DEBUG"] = True`."""
    for target in node.targets:
        where = target.value if isinstance(target, ast.Subscript) and _is(target.slice, "DEBUG") else target
        if _is(node.value, True) and re.search(r"(^|\.)(app|application)\.(debug|config)$", _dotted(where, names)):
            if not (isinstance(target, ast.Attribute) and target.attr == "config"):
                yield Habit("DEBUG-CODE-FLASK-ACTIVE", node.lineno)


def _written(node: Optional[ast.AST]) -> bool:
    """Un texto fijo y con algo adentro."""
    return isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and bool(node.value)


def _session_key(node: ast.Assign, names: dict[str, str]) -> Iterator[Habit]:
    """`app.secret_key = "…"` y `app.config["SECRET_KEY"] = "…"`: con ella se firman las sesiones."""
    for target in node.targets:
        named = isinstance(target, ast.Attribute) and target.attr == "secret_key"
        if isinstance(target, ast.Subscript) and _is(target.slice, "SECRET_KEY"):
            named = _dotted(target.value, names).rpartition(".")[2] == "config"
        if named and _written(node.value):
            yield Habit("SESSION-KEY-IN-CODE-PY", node.lineno)


def _settings(tree: ast.Module, file: str) -> Iterator[Habit]:
    """Los ajustes de Django escritos fijos. Dentro de un `if` no cuentan: ahí alguien ya decidió cuándo."""
    fixed: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            fixed.update({target.id: node.value for target in node.targets if isinstance(target, ast.Name)})
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            fixed[node.target.id] = node.value
    django = "settings" in file.lower() or bool(fixed.keys() & {"INSTALLED_APPS", "MIDDLEWARE", "ROOT_URLCONF", "ALLOWED_HOSTS"})
    if django and _is(fixed.get("DEBUG"), True):
        yield Habit("DEBUG-CODE-DJANGO-SETTING", fixed["DEBUG"].lineno)
    if django and _written(fixed.get("SECRET_KEY")):
        yield Habit("SESSION-KEY-IN-CODE-PY", fixed["SECRET_KEY"].lineno)
    hosts = fixed.get("ALLOWED_HOSTS")
    if isinstance(hosts, (ast.List, ast.Tuple)) and any(_is(host, "*") for host in hosts.elts):
        yield Habit("INSECURE-BIND-DJANGO-WILDCARD-HOST", hosts.lineno)


def _broad(handler: ast.ExceptHandler) -> bool:
    """Si atrapa cualquier error, y no uno que el programa esperaba."""
    caught = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any(kind is None or isinstance(kind, ast.Name) and kind.id in ("Exception", "BaseException") for kind in caught)


def _swallows(handler: ast.ExceptHandler) -> bool:
    """Atrapa cualquier error y sigue como si nada."""
    return _broad(handler) and all(isinstance(step, (ast.Pass, ast.Continue)) or isinstance(step, ast.Expr)
                                   and isinstance(step.value, ast.Constant) for step in handler.body)


# ── Rutas web ────────────────────────────────────────────────────────────────────────────────────────────

_CHANGES = frozenset({"post", "put", "delete", "patch"})
_ROUTES = _CHANGES | {"get", "head", "options", "route", "api_route", "websocket"}
# Lo que se llama así revisa quién es: @login_required, Depends(current_user), check_token().
_GUARD = re.compile(r"auth(?!or(?!i[sz]))|log_?in|jwt|token|permission|role|scope|requir|protect|admin|current_?user|principal|"
                    r"verif|signature|api_?key|tenant|credential|access", re.IGNORECASE)
_LIMITER = re.compile(r"limiter|rate_?limit|throttl", re.IGNORECASE)
# Rutas que por fuerza se usan sin haber entrado, o que se cuidan de otra forma (la firma del aviso).
_OPEN_WORDS = frozenset(("login logout signin signup signout register registration auth oauth token password forgot reset verify "
                         "verification health healthz ready ping webhook webhooks callback public contact csp").split())
_ENTRY = re.compile(r"(^|_)(auth\w*|login|permit\w*|permission\w*|access|allowed|allow|is_admin|authorized)($|_)|^can_",
                    re.IGNORECASE)


def guards_routes(tree: ast.AST) -> bool:
    """Si aquí se cuida la entrada para muchas rutas a la vez: una revisión previa, un middleware o dependencias comunes."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            last = _dotted(node.func, {}).rpartition(".")[2]
            if last in ("FastAPI", "APIRouter", "include_router") and _keyword(node, "dependencies") is not None:
                return True
            if last == "add_middleware" and node.args and _GUARD.search(_dotted(node.args[0], {})):
                return True
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            hooks = [_dotted(d.func if isinstance(d, ast.Call) else d, {}) for d in node.decorator_list]
            if any(h.endswith((".before_request", ".before_app_request", ".middleware")) for h in hooks) and _checks(node):
                return True
    return False


def _checks(fn: Function) -> bool:
    """Si la función revisa quién la llama: pregunta por el usuario, por un permiso o por una llave."""
    for step in fn.body:
        for node in ast.walk(step):
            if isinstance(node, (ast.Name, ast.Attribute)) and _GUARD.search(_last_name(node)):
                return True
            if isinstance(node, (ast.Subscript, ast.Attribute)) and _dotted(node.value, {}) in ("session", "g"):
                return True                                       # session["usuario"], g.user
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 40 and _GUARD.search(node.value):
                return True
    return False


def _route(fn: Function) -> Optional[tuple[str, bool]]:
    """La dirección de la ruta y si cambia algo, o nada si la función no es una ruta."""
    for mark in fn.decorator_list:
        if not isinstance(mark, ast.Call) or not isinstance(mark.func, ast.Attribute) or mark.func.attr not in _ROUTES:
            continue
        path = mark.args[0] if mark.args else _keyword(mark, "path") or _keyword(mark, "rule")
        if not isinstance(path, ast.Constant) or not isinstance(path.value, str) or path.value[:1] not in ("/", ""):
            continue                                              # `@mock.patch("modulo.x")` no es una ruta
        methods = _keyword(mark, "methods")
        verbs = {str(v.value).lower() for v in getattr(methods, "elts", []) if isinstance(v, ast.Constant)}
        return path.value, bool(_CHANGES & {mark.func.attr, *verbs})
    return None


def _function(fn: Function, names: dict[str, str], guarded: bool, limited: bool) -> Iterator[Habit]:
    if _ENTRY.search(fn.name):
        yield from _lets_in(fn)
    route = _route(fn)
    if route is None:
        if not any(_dotted(d, {}).endswith(("errorhandler()", "exception_handler()")) for d in fn.decorator_list):
            return
    else:
        path, changes = route
        if changes and not limited:
            yield Habit("MISSING-RATE-LIMIT-FLASK-ROUTE", fn.lineno)
        words = set(re.findall(r"[a-z]+", f"{path} {fn.name}".lower()))
        if changes and not guarded and not words & _OPEN_WORDS and not _asks_who(fn):
            yield Habit("AUTH-MISSING-FLASK-ROUTE", fn.lineno)
    yield from _tells_errors(fn, names)


def _lets_in(fn: Function) -> Iterator[Habit]:
    """`if token is None: return True`: sin credencial, adelante."""
    given = {a.arg for a in [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]}
    for node in ast.walk(fn):
        if not isinstance(node, ast.If) or not node.body or not isinstance(node.body[0], ast.Return):
            continue
        test = node.test
        absent = (test.left if isinstance(test, ast.Compare) and isinstance(test.ops[0], ast.Is) and _is(test.comparators[0], None)
                  else test.operand if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) else None)
        if isinstance(absent, ast.Name) and _is(node.body[0].value, True):
            if absent.id in given or _GUARD.search(absent.id):
                yield Habit("STATIC-AUTH-BYPASS-NONE", node.lineno)


def _asks_who(fn: Function) -> bool:
    """Si la ruta pide credencial: en un decorador, en un parámetro o adentro."""
    marks = [_dotted(d, {}) for d in fn.decorator_list if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                                                              and d.func.attr in _ROUTES)]
    wanted = [_dotted(node, {}) for node in ast.walk(fn.args) if isinstance(node, (ast.Call, ast.Name, ast.Attribute))]
    needs = [_dotted(node.args[0], {}) for node in ast.walk(fn.args) if isinstance(node, ast.Call) and node.args]
    return any(_GUARD.search(name) for name in [*marks, *wanted, *needs]) or _checks(fn)


def _tells_errors(fn: Function, names: dict[str, str]) -> Iterator[Habit]:
    """Lo que la ruta contesta cuando falla. El error completo le sirve más a quien ataca que a quien usa la página."""
    broad = [node for node in ast.walk(fn) if isinstance(node, ast.ExceptHandler) and _broad(node)]
    scopes: list[tuple[list[ast.stmt], str]] = [(h.body, h.name or "") for h in broad]
    marks = [d for d in fn.decorator_list if isinstance(d, ast.Call) and d.args]
    if any(_dotted(d.func, {}).endswith((".errorhandler", ".exception_handler")) and (
            _is(d.args[0], 500) or _dotted(d.args[0], {}) == "Exception") for d in marks) and fn.args.args:
        scopes.append((fn.body, fn.args.args[-1].arg))
    only_debug = {id(n) for node in ast.walk(fn) if isinstance(node, ast.If) and "debug" in ast.unparse(node.test).lower()
                  for step in node.body for n in ast.walk(step)}
    for body, error in scopes:
        kept: dict[str, str] = {}
        for node in (n for step in body for n in ast.walk(step)):
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                kept[node.targets[0].id] = _tells(node.value, error, kept, names)
            elif isinstance(node, (ast.Return, ast.Raise)) and id(node) not in only_debug:
                value = node.value if isinstance(node, ast.Return) else node.exc
                rule = _tells(value, error, kept, names) if value is not None else ""
                if rule and (isinstance(node, ast.Return) or isinstance(value, ast.Call) and "HTTP" in _dotted(value.func, names)):
                    yield Habit(rule, node.lineno)


def _tells(node: ast.AST, error: str, kept: dict[str, str], names: dict[str, str]) -> str:
    """La regla que rompe esta respuesta, si trae el error tal cual; vacío si no."""
    rule = ""
    for part in ast.walk(node):
        if isinstance(part, ast.Call) and _dotted(part.func, names) in ("traceback.format_exc", "traceback.format_exception"):
            return "VERBOSE-ERROR-TRACEBACK-PY"
        inside = (part.args[:1] if isinstance(part, ast.Call) and _dotted(part.func, {}) in ("str", "repr")
                  else [part.value] if isinstance(part, ast.FormattedValue) or isinstance(part, ast.Attribute) and part.attr == "args"
                  else [])
        if error and any(isinstance(value, ast.Name) and value.id == error for value in inside):
            rule = "VERBOSE-ERROR-EXCEPTION-IN-RESPONSE-PY"
        elif isinstance(part, ast.Name) and kept.get(part.id):
            rule = kept[part.id]
    return rule
