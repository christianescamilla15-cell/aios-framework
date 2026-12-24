"""Dirige la búsqueda: encuentra por dónde entran datos ajenos y prueba cada destino con ataques.

Por cada función se hace primero un recorrido que sigue todas las ramas, para saber a qué destinos peligrosos llega algo
de fuera. Si no llega nada, ahí termina. Si llega, se repite con textos inofensivos y con ataques, y sólo hay hallazgo
cuando el ataque cambia la forma de lo que recibe el destino. Nada del código analizado se ejecuta.
"""

from __future__ import annotations

import ast
import heapq
import itertools
import json
import sys
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional

from aios.words import Phrase

from . import library as lib
from .attacks import CALLS, FAMILIES, HARMLESS, Family
from .calls import _closed_type
from .names import WORDS, Names
from .samples import COMMON
from .values import (NOTHING, NUMBER, Class, Dirt, Frame, Func, Hostile, Known, ListCell, Module, ObjCell, OutOfSteps, Ref, State,
                     Stop, Unknown, Value, join, parse)
from .walker import Hit, Walker

Site = tuple[str, str, int]                     # regla, archivo, línea

MORE_HARMLESS = ("abcd" * 6, "Abcd1234", "a", "1", "https://example.com/a", "abcd@example.com", "abcd.txt", "2026-01-01")
ANY = "cualquiera"                              # lo que se pone en una entrada para ver si importa lo que traiga
MAX_OPENINGS = 80                               # intentos para que las demás entradas dejen llegar al destino
MAX_INPUTS = 8                                  # entradas de una función que se atacan una por una
MAX_WORDS = 10
PADS = (("a", ""), ("", "a"), ("abcd", ""))     # relleno, para cuando el código corta el principio o el final
MAX_WORK = 300_000                              # pasos entre todos los ataques a una misma función
WEB_BASES = lib.re.compile(r"View|Resource|RequestHandler|HTTPEndpoint|ViewSet")
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "list", "create", "retrieve", "update", "destroy",
              "dispatch"}


@dataclass(frozen=True)
class Finding:
    rule: str
    cwe: int
    severity: str
    file: str
    line: int
    origin: str = ""                            # request.args · argumento de una herramienta · ""
    origin_kind: str = ""                       # web · model · local
    trail: tuple[tuple[str, int], ...] = ()     # por dónde pasó el dato, de la entrada al destino
    attack: str = ""                            # lo que habría que mandar
    result: str = ""                            # lo que recibe el destino cuando se manda eso
    works: bool = True                          # False: el ataque descompone la instrucción, pero no la completa
    others: tuple[tuple[str, str], ...] = ()    # lo que traen las demás entradas; con `ANY`, da igual qué
    assumes: tuple[str, ...] = ()               # lo que se da por hecho de funciones que no se conocen


@dataclass(frozen=True)
class Unfinished:
    """Código demasiado largo para seguirlo completo. No quedó revisado, y se dice."""

    file: str
    name: str
    lines: frozenset[int] = field(default_factory=frozenset, repr=False)

    def __str__(self) -> str:
        return f"{self.file}:{self.name}"


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    resisted: list[tuple[str, str, int]] = field(default_factory=list)      # llega algo de fuera, ningún ataque sirvió
    unreached: list[tuple[str, str, int]] = field(default_factory=list)     # parece que llega, pero no se supo cómo
    files: int = 0
    unread: list[str] = field(default_factory=list)         # archivos que Python no pudo leer
    unfinished: list[Unfinished] = field(default_factory=list)
    broken: list[tuple[str, str]] = field(default_factory=list)     # (archivo, error): falló este motor, no el código


@dataclass(frozen=True, eq=False)
class Entry:
    """Un punto por el que empieza a correr código: una función o el archivo mismo."""

    module: Module
    func: Optional[Func] = None
    kind: str = ""                              # page · api · view · tool · lambda · cli · script · ""
    route: Optional[str] = None


@dataclass(frozen=True)
class Aim:
    """Atacar una sola entrada: las demás traen `sample`, o lo que diga `given`."""

    name: str
    sample: str
    given: tuple[tuple[str, str], ...] = ()


@dataclass
class Plan:
    """Una forma de atacar, y qué llega a cada destino con ella cuando el texto no tiene malicia."""

    aim: Optional[Aim]                          # None: el mismo texto en todas las entradas
    words: list[str]
    normal: dict[Site, set[str]] = field(default_factory=lambda: defaultdict(set))
    path: tuple[Any, ...] = ()                  # por dónde pasaron los textos sin malicia
    easy: set[Site] = field(default_factory=set)    # destinos a los que llega un texto cualquiera


@dataclass
class Shot:
    """Un ataque que cambió lo que recibe el destino."""

    hit: Hit
    attack: str
    works: bool
    run: Walker                                 # el recorrido en el que pasó
    dress: Callable[[str], str]                 # cómo se envuelve un texto inofensivo para que pase por el mismo lugar


class Project:
    """Los archivos que se analizan. Los importados se cargan sólo cuando hacen falta."""

    def __init__(self, root: Path, sources: Optional[dict[str, str]] = None):
        self.root = root
        self.sources = sources                  # {ruta: texto}, para analizar sin disco
        self.cells: dict[int, Any] = {}
        self.modules: dict[str, Module] = {}
        self.found: dict[str, list[Func]] = {}
        self.first: dict[str, Walker] = {}
        self.unread: list[str] = []
        self.halted: set[str] = set()           # archivos cuyo código suelto no se terminó de recorrer
        self.kinds: dict[str, str] = {}
        self.reach = Names()
        self.names: dict[int, tuple[str, ...]] = {}     # nombres que usa cada condición
        # Funciones que ni leen de fuera ni llegan a un destino: lo que devuelven, y los objetos que eso contiene.
        self.inert: dict[int, tuple[Value, dict[int, Any]]] = {}

    def _read(self, file: str) -> Optional[str]:
        if self.sources is not None:
            return self.sources.get(file)
        path = self.root / file
        try:
            return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
        except OSError:
            return None

    def _exists(self, file: str) -> str:
        """"file", "folder" o "", recordando la respuesta: cada importación pregunta por las mismas rutas."""
        if file not in self.kinds:
            self.kinds[file] = "file" if self._read(file) is not None else "folder" if self._is_folder(file) else ""
        return self.kinds[file]

    def _is_folder(self, file: str) -> bool:
        if self.sources is not None:
            return any(name.startswith(f"{file}/") for name in self.sources)
        return (self.root / file).is_dir()

    def absolute(self, name: str, level: int, near: Module) -> str:
        if not level:
            return name
        parts = near.name.split(".")
        keep = len(parts) - level + (near.file.endswith("__init__.py"))
        return ".".join([*parts[:max(keep, 0)], *([name] if name else [])])

    def load(self, name: str, near: Module, level: int = 0) -> Optional[Module]:
        if not level and name.split(".")[0] in sys.stdlib_module_names:
            return None                         # `import re` es el de Python aunque haya un archivo llamado igual
        inside = name.replace(".", "/")
        folders = [""]
        folder = near.file.rpartition("/")[0]
        while folder:
            folders.insert(0, folder + "/")
            folder = folder.rpartition("/")[0]
        for base in dict.fromkeys([*folders, "src/"]):
            for file in (f"{base}{inside}.py", f"{base}{inside}/__init__.py"):
                if file in self.modules:
                    return self.modules[file]
                if self._exists(file) == "file":
                    return self.module(file, self._read(file) or "")
            if inside and self._exists(base + inside) == "folder":
                key = f"{base}{inside}/"
                if key not in self.modules:
                    self.modules[key] = Module(name, key, ast.Module([], []), self)
                return self.modules[key]
        return None

    def _preload(self, node: ast.Import | ast.ImportFrom, near: Module) -> None:
        """Los importados se leen antes, para saber si alguna de sus funciones toca algo de fuera."""
        if isinstance(node, ast.Import):
            for alias in node.names:
                self.load(alias.name, near)
            return
        base = self.absolute(node.module or "", node.level, near)
        found = self.load(base, near, node.level)
        for alias in node.names:
            if found is None or found.file.endswith("/"):
                self.load(f"{base}.{alias.name}", near, node.level)

    def module(self, file: str, text: str) -> Optional[Module]:
        """Lee un archivo y lo recorre una vez, para conocer sus nombres."""
        if file in self.modules:
            return self.modules[file]
        if file in self.unread:
            return None
        try:
            tree = parse(text, file)
        except (SyntaxError, ValueError, RecursionError):
            self.unread.append(file)
            return None
        name = file.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
        module = self.modules[file] = Module(name, file, tree, self)
        self.reach.learn(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                self._preload(node, module)
        walker = self.first[file] = Walker(self, HARMLESS[0], free=True)
        if not _run_file(walker, module):
            self.halted.add(file)
        module.ready = True
        self.found[file] = walker.found
        return module


def _run_file(walker: Walker, module: Module) -> bool:
    """Recorre el código suelto de un archivo. Dice si lo terminó."""
    walker.frames.append(Frame(None, module))
    st: Optional[State] = State({})
    done = True
    try:
        for stmt in module.tree.body:
            st = walker.block([stmt], st)
            if st is None:
                break
            module.env.update(st.env)
            walker.project.cells.update(st.heap)
    except (OutOfSteps, RecursionError):
        done = False
    walker.frames.pop()
    return done


def _runs_with_arguments(tree: ast.Module) -> bool:
    """`if __name__ == "__main__": main(sys.argv[1])`. Si sólo dice `main()`, basta con recorrer `main`."""
    blocks = [s for s in tree.body if isinstance(s, ast.If) and "__name__" in ast.unparse(s.test)]
    return any(isinstance(n, (ast.Name, ast.Attribute)) and (n.id if isinstance(n, ast.Name) else n.attr) in WORDS
               for block in blocks for n in ast.walk(block))


# ── Por dónde entran datos ───────────────────────────────────────────────────────────────────────────────


def entry_for(func: Func) -> Entry:
    """Qué clase de función es, por sus decoradores, su nombre o su clase."""
    module = func.module
    spec = func.node.args
    params = [a.arg for a in (*spec.posonlyargs, *spec.args)]
    imports = module.imports
    for name, dec in func.decorators:
        last = name.rsplit(".", 1)[-1]
        if lib.MODEL_TOOLS.search(name):
            return Entry(module, func, "tool")
        if name.startswith("click.") or last == "command":
            return Entry(module, func, "cli")
        if last not in lib.ROUTE_METHODS or not isinstance(dec, ast.Call):
            continue
        route = next((a.value for a in [*dec.args[:1], *(k.value for k in dec.keywords if k.arg in ("path", "rule"))]
                      if isinstance(a, ast.Constant) and isinstance(a.value, str)), None)
        if route is None or route and not route.startswith("/"):
            continue
        asks_html = any(k.arg == "response_class" and "HTML" in ast.unparse(k.value) for k in dec.keywords)
        known_api = any(w in name for w in ("fastapi", "starlette", "litestar"))
        known_page = any(w in name for w in ("flask", "quart", "bottle", "sanic"))
        imported_api = any(i.split(".")[0] in ("fastapi", "starlette", "litestar") for i in imports)
        api = known_api or not known_page and imported_api
        return Entry(module, func, "api" if api and not asks_html else "page", route)
    if func.owner is not None and func.name in HTTP_VERBS and any(WEB_BASES.search(b) for b in func.owner.external_bases()):
        return Entry(module, func, "view")
    if params[:1] == ["request"] and any(i.split(".")[0] in ("django", "rest_framework") for i in imports):
        return Entry(module, func, "view")
    if func.name in lib.LAMBDA_HANDLERS and params[:2] == ["event", "context"]:
        return Entry(module, func, "lambda")
    return Entry(module, func)


def _arguments(walker: Walker, entry: Entry, st: State) -> dict[str, Value]:
    func = entry.func
    assert func is not None
    spec = func.node.args
    env: dict[str, Value] = {}
    params = [*spec.posonlyargs, *spec.args, *spec.kwonlyargs]
    if func.owner is not None and params and not any(n == "staticmethod" for n, _ in func.decorators):
        env[params[0].arg] = _instance(walker, func.owner, st)
        params = params[1:]
    for i, param in enumerate(params):
        env[param.arg] = _argument(walker, entry, param, i, func.defaults.get(param.arg), st)
    if spec.vararg:
        env[spec.vararg.arg] = NOTHING
    if spec.kwarg:
        env[spec.kwarg.arg] = NOTHING
    return env


def _instance(walker: Walker, cls: Class, st: State) -> Value:
    try:
        return walker.create(cls, [], {}, st)
    except Stop:
        return walker.new(ObjCell(cls), st)


def _argument(walker: Walker, entry: Entry, param: ast.arg, index: int, default: Optional[Value], st: State) -> Value:
    kind, name, note = entry.kind, param.arg, param.annotation
    written = ast.unparse(note) if note is not None else ""
    if name in ("request", "req") and default is None or lib.re.search(r"\b(Http)?Request\b", written):
        return (Unknown("web.request"),)
    if kind == "" or kind == "page" and not entry.route:
        return join(default, NUMBER if _closed_type(note) else NOTHING)
    if kind == "lambda":
        return (Hostile(walker.outside("web", "event")),) if index == 0 else NOTHING
    if kind in ("page", "api") and entry.route is not None:
        place = lib.re.search(rf"<(?:(\w+)(?:\([^)]*\))?:)?{name}>|\{{{name}(?::(\w+))?\}}", entry.route)
        if place:
            converter = place.group(1) or place.group(2) or "string"
            if converter in ("int", "float", "uuid", "any") or _closed_type(note):
                return NUMBER
            said = walker.says(walker.outside("web", f"{name} ({entry.route})"))
            if converter != "path" and "/" in said.value:       # por ahí una diagonal no puede llegar
                if said.dirt is not None:
                    walker.sent[said.dirt.input] = HARMLESS[0]
                return (Known(HARMLESS[0], said.dirt),)
            return (said,)
        if kind == "page":
            return join(default, NOTHING)
    origin, label = {"tool": ("model", f"{entry.func.name}({name})" if entry.func else name),
                     "cli": ("local", name)}.get(kind, ("web", name))
    return _from_outside(walker, walker.outside(origin, label), note, written, default, st)


def _from_outside(walker: Walker, dirt: Dirt, note: Optional[ast.expr], written: str, default: Optional[Value],
                  st: State) -> Value:
    """Un argumento que llena quien está afuera, según el tipo que declara."""
    if _closed_type(note) or lib.re.search(r"Depends|Security|BackgroundTasks|Response\b|Session|Context\b", written):
        return NOTHING
    if any(isinstance(a, Unknown) and lib.re.search(r"(Depends|Security)\(\)$", a.name) for a in default or ()):
        return NOTHING
    if "UploadFile" in written:
        return (Hostile(dirt, "file"),)
    if note is not None:
        for alt in walker.ev(note, State({}, st.heap)) if isinstance(note, (ast.Name, ast.Attribute)) else ():
            if isinstance(alt, Class):
                try:
                    return walker.create(alt, [], {"**": (Hostile(dirt),)}, st)
                except Stop:
                    return NOTHING
    if lib.re.search(r"\b([Ll]ist|[Ss]equence|[Ss]et|[Tt]uple)\[", written):
        return walker.new(ListCell((walker.typed(dirt),), walker.typed(dirt)), st)
    if lib.re.search(r"\b([Dd]ict|Mapping|Any|JSON)\b", written):
        return (Hostile(dirt),)
    return walker.typed(dirt)


# ── Recorrer y comparar ──────────────────────────────────────────────────────────────────────────────────


class Scanner:
    def __init__(self, project: Project):
        self.project = project
        self.report = Report()
        self.work = 0
        self.proven: set[Site] = set()          # destinos con un ataque que funciona: no hace falta otro

    def scan(self, files: Iterable[tuple[str, str]]) -> Report:
        found: dict[Site, Finding] = {}
        for file, text in files:
            self.report.files += 1
            try:
                module = self.project.module(file, text)
                here = list(self._module(module)) if module is not None else []
            except Exception as error:          # un defecto de este motor no deja sin revisar los demás archivos
                self.report.broken.append((file, f"{type(error).__name__}: {error}"))
                continue
            for finding in here:
                found.setdefault((finding.rule, finding.file, finding.line), finding)
        for rule, untraced in lib.UNTRACED.items():     # si por otro camino sí se supo de dónde viene, eso es lo que vale
            for site in [s for s in found if s[0] == untraced]:
                same = (rule, *site[1:])
                if same in found or same in self.report.resisted or same in self.report.unreached:
                    del found[site]
        self.report.findings = sorted(found.values(), key=lambda f: (f.file, f.line, f.rule))
        self.report.unread = list(self.project.unread)
        self.report.resisted = sorted(set(self.report.resisted) - found.keys())
        self.report.unreached = sorted(set(self.report.unreached) - found.keys() - set(self.report.resisted))
        return self.report

    def _module(self, module: Module) -> Iterator[Finding]:
        if module.file in self.project.halted:
            self._unfinished(Entry(module))
        yield from self._judge(Entry(module), self.project.first[module.file])
        if _runs_with_arguments(module.tree):
            script = Entry(module, kind="script")
            yield from self._judge(script, self.run(script, HARMLESS[0], free=True))
        pending = [entry_for(f) for f in self.project.found[module.file]]
        seen: set[int] = set()
        while pending:
            entry = pending.pop(0)
            if entry.func is None or id(entry.func.node) in seen:
                continue
            seen.add(id(entry.func.node))
            reach = self.project.reach
            if not entry.kind and not reach.matter(entry.func.node) and not reach.pastes(entry.func.node):
                continue
            probe = self.run(entry, HARMLESS[0], free=True)
            pending += [entry_for(f) for f in probe.found]
            yield from self._judge(entry, probe)

    def run(self, entry: Entry, sample: str, given: Optional[dict[str, str]] = None, aim: Optional[str] = None,
            free: bool = False, forced: Optional[dict[tuple[str, int, str], bool]] = None) -> Walker:
        """Un recorrido completo desde este punto, con `sample` en todo lo que llega de fuera, salvo lo que diga `given`."""
        walker = Walker(self.project, sample, free, given, aim)
        walker.forced = forced or {}
        if entry.func is None:
            walker.script = entry.kind == "script"
            kept = dict(entry.module.env)
            if not _run_file(walker, entry.module):
                self._unfinished(entry)
            entry.module.env.clear()
            entry.module.env.update(kept)
            return walker
        walker.route = entry.route
        frame = Frame(entry.func, entry.module)
        walker.frames.append(frame)
        walker.line = entry.func.node.lineno
        st = State({}, {})
        try:
            st.env = _arguments(walker, entry, st)
            walker.block(entry.func.node.body if not isinstance(entry.func.node, ast.Lambda) else [], st)
            if entry.kind == "page":
                self._page(walker, frame)
        except Stop:
            pass                                # el programa terminó por este camino, y eso también es un resultado
        except (OutOfSteps, RecursionError):
            self._unfinished(entry)
        self.work += walker.steps
        return walker

    def _unfinished(self, entry: Entry) -> None:
        """Las líneas que faltaron: las de la función, o las que están sueltas en el archivo."""
        blocks = [entry.func.node] if entry.func else [
            s for s in entry.module.tree.body if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        lines = frozenset(n for b in blocks for n in range(b.lineno, (b.end_lineno or b.lineno) + 1))
        missing = Unfinished(entry.module.file, entry.func.name if entry.func else "<archivo>", lines)
        if missing not in self.report.unfinished:
            self.report.unfinished.append(missing)

    def _page(self, walker: Walker, frame: Frame) -> None:
        """Lo que devuelve la función de una ruta es la página: ahí termina un XSS."""
        for value, st, line in frame.returns:
            walker.visit("FLOW-XSS", line)
            for alt in value:
                if isinstance(alt, Ref):
                    content = walker.cell(alt, st)
                    if not isinstance(content, ListCell) or content.kind != "tuple" or not content.items:
                        continue                # un diccionario o una lista salen como JSON
                    alt = walker.pick(content.items[0], st)
                if isinstance(alt, (Known, Hostile)) and alt.dirt is not None and alt.dirt.kind == "outside":
                    shown = walker.text(alt, st, as_bytes=True).value
                    text = shown.decode("latin-1") if isinstance(shown, bytes) else shown
                    walker.record("FLOW-XSS", text, alt.dirt, line)

    def _judge(self, entry: Entry, probe: Walker) -> Iterator[Finding]:
        for hit in probe.hits:
            if hit.rule in CALLS:
                cwe, severity = CALLS[hit.rule]
                yield Finding(hit.rule, cwe, severity, hit.file, hit.line, hit.dirt.input if hit.dirt else "",
                              hit.dirt.origin if hit.dirt else "", hit.dirt.trail if hit.dirt else (), "", hit.text)
        reached: dict[str, set[Site]] = defaultdict(set)
        for hit in probe.hits:
            if hit.rule in FAMILIES and _site(hit) not in self.proven:
                reached[hit.rule].add(_site(hit))
        if not reached:
            return
        self.work = 0
        wraps = sorted({kind for d in probe.decoders for kind in lib.encodings_for(d)})
        arrived: set[Site] = set()
        halfway: dict[Site, Shot] = {}
        for plan in self._plans(entry, probe, wraps, set().union(*reached.values())):
            for rule, sites in reached.items():
                arrived |= sites & plan.normal.keys()
                # Si lo que trae esa entrada no llega al destino, atacarla no sirve.
                left = {s for s in sites - self.proven if plan.aim is None or s in plan.normal}
                if not left:
                    continue
                family = FAMILIES[rule]
                for shot in (self._attacked if family.attacks else self._controlled)(entry, family, left, plan, wraps):
                    if shot.works:
                        self.proven.add(_site(shot.hit))
                        yield self._finding(entry, family, shot)
                    else:
                        halfway.setdefault(_site(shot.hit), shot)
                arrived |= sites & plan.normal.keys()       # también cuentan los que llegaron con relleno
        for sites in reached.values():
            for site in sorted(sites - self.proven):
                if site in halfway:
                    yield self._finding(entry, FAMILIES[site[0]], halfway[site])
                else:
                    (self.report.resisted if site in arrived else self.report.unreached).append(site)

    # ── Qué se manda en cada entrada ─────────────────────────────────────────────────────────────────────

    def _fire(self, entry: Entry, sent: str, aim: Optional[Aim]) -> Walker:
        if aim is None:
            return self.run(entry, sent)
        return self.run(entry, aim.sample, given={**dict(aim.given), aim.name: sent}, aim=aim.name)

    def _plan(self, entry: Entry, aim: Aim, words: list[str], wraps: list[str], usual: Optional[str]) -> Plan:
        plan = Plan(aim, words[:MAX_WORDS])
        for dress in (_dress("", "", wrap) for wrap in ("", *wraps)):
            for sample in (*HARMLESS, ANY, *([usual] if usual is not None else ())):
                walker = self._fire(entry, dress(sample), aim)
                arrived = _note(walker, plan.normal)
                plan.path += (walker.path, *sorted(arrived))
                if sample != usual:
                    plan.easy |= arrived
        return plan

    def _plans(self, entry: Entry, probe: Walker, wraps: list[str], sites: set[Site]) -> Iterator[Plan]:
        """Primero el mismo ataque en todas las entradas, que es lo más rápido. Lo que quede se ataca entrada por entrada,
        con las demás en un valor que las deje pasar."""
        together = Plan(None, list(probe.words)[:MAX_WORDS])
        for sample in HARMLESS:
            together.easy |= _note(self._fire(entry, sample, None), together.normal)
        yield together
        if len(probe.inputs) < 2 and sites <= together.normal.keys():
            return
        done: set[Any] = set()
        for sample, given, inputs in self._openings(entry, probe, wraps, sites):
            for name in list(inputs)[:MAX_INPUTS]:
                if sites <= self.proven or self.work > MAX_WORK:
                    return
                rest = tuple((n, text) for n, text in given.items() if n != name)
                words = list({**probe.inputs.get(name, {}), **inputs[name]})
                plan = self._plan(entry, Aim(name, sample, rest), words, wraps, given.get(name))
                if (name, plan.path) not in done:           # si pasa por lo mismo que otro ya atacado, no se repite
                    done.add((name, plan.path))
                    yield plan

    def _openings(self, entry: Entry, probe: Walker, wraps: list[str],
                  sites: set[Site]) -> Iterator[tuple[str, dict[str, str], dict[str, dict[str, None]]]]:
        """Valores sin malicia con los que el programa llega a sus destinos, uno por cada camino: `pagina` tiene que ser un
        número y `accion` tiene que decir «buscar». Cada intento corrige la entrada que detuvo al anterior; probar otros
        caminos cuesta más, así que se deja para después."""
        turn = itertools.count()
        todo: list[tuple[int, int, str, dict[str, str]]] = [
            (0, next(turn), _dress("", "", wrap)(sample), {}) for wrap in ("", *wraps) for sample in HARMLESS]
        tried: set[Any] = set()
        paths: set[int] = set()
        while todo and len(tried) < MAX_OPENINGS and self.work < MAX_WORK:
            cost, _, sample, given = heapq.heappop(todo)
            mark = (sample, frozenset(given.items()))
            if mark in tried:
                continue
            tried.add(mark)
            walker = self.run(entry, sample, given=given)
            if walker.path in paths:            # siguió por el mismo camino que otro intento: por aquí no se avanza
                continue
            paths.add(walker.path)
            arrives = bool(walker.visited & sites - self.proven)
            if arrives:
                yield sample, given, walker.inputs
            for i, name in enumerate(reversed(walker.decided)):
                stopped = i == 0 and not arrives
                expected = {**walker.inputs.get(name, {}), **probe.inputs.get(name, {})}
                for text in (*expected, *(COMMON if stopped else ())):
                    if given.get(name, sample) != text:
                        extra = 0 if stopped and text in expected else 1
                        heapq.heappush(todo, (cost + extra, next(turn), sample, {**given, name: text}))

    # ── Atacar ───────────────────────────────────────────────────────────────────────────────────────────

    def _attacked(self, entry: Entry, family: Family, sites: set[Site], plan: Plan,
                  wraps: list[str]) -> Iterator[Shot]:
        """Destinos cuya forma cambia con un ataque. Primero tal cual; después codificado, con relleno, y pegado a lo que
        el código espera ver. Se busca uno que funcione; si ninguno llega a tanto, se entrega el que la rompió."""
        left, normal, aim = set(sites), plan.normal, plan.aim
        halfway: dict[Site, Shot] = {}
        closed = sites - plan.easy              # un texto cualquiera no llega: el código pide algo especial
        around = [("", ""), *PADS]
        ways = [(*pair, wrap) for pair in around for wrap in ("", *wraps)]
        ways += [(*pair, wrap) for w in plan.words for pair in ((w, ""), ("", w), (w, w)) for wrap in ("", *wraps) if closed]
        for step, (before, after, wrap) in enumerate(ways):
            if not left or self.work > MAX_WORK:
                break
            dress = _dress(before, after, wrap)
            if step:
                seen = [_note(self._fire(entry, dress(sample), aim), normal) for sample in family.samples]
                if step >= len(around) * (1 + len(wraps)) and left.isdisjoint(set().union(*seen)):
                    continue                    # con esa palabra tampoco pasa ni un texto inofensivo
            for attack in (*family.attacks, *family.given(plan.words)):
                if not left:
                    break
                walker = self._fire(entry, dress(attack), aim)
                for hit in walker.hits:
                    site = _site(hit)
                    if hit.rule != family.rule or site not in left:
                        continue
                    if site not in normal:
                        for sample in MORE_HARMLESS:
                            _note(self._fire(entry, dress(sample), aim), normal)
                    usual = normal.get(site, set())
                    if not family.breaks(hit.text, {family.shape(t) for t in usual}):
                        continue
                    shot = Shot(hit, dress(attack), bool(usual) and family.works(hit.text, usual), walker, dress)
                    if shot.works and aim is None:      # iba en todas las entradas: se confirma con una sola, la que llegó
                        shot = self._confirmed(entry, family, shot, attack)
                    if shot.works:
                        left.discard(site)
                        yield shot
                    else:
                        halfway.setdefault(site, shot)
        for site in sorted(left & halfway.keys()):
            yield halfway[site]

    def _controlled(self, entry: Entry, family: Family, sites: set[Site], plan: Plan,
                    wraps: list[str]) -> Iterator[Shot]:
        """Destinos donde basta con que el dato sea de fuera: cambia lo que se manda, cambia lo que llega."""
        left = set(sites)
        for before, wrap in [("", ""), *(("", w) for w in wraps), *((w, "") for w in plan.words)]:
            dress = _dress(before, "", wrap)
            seen: list[dict[Site, Hit]] = []
            for sample in HARMLESS:
                walker = self._fire(entry, dress(sample), plan.aim)
                seen.append({_site(h): h for h in walker.hits if h.rule == family.rule})
            for site in sorted(left & seen[0].keys() & seen[1].keys()):
                if seen[0][site].text != seen[1][site].text:
                    left.discard(site)
                    yield Shot(seen[0][site], "", True, walker, dress)
            if not left:
                return


    # ── Contarlo ─────────────────────────────────────────────────────────────────────────────────────────

    def _finding(self, entry: Entry, family: Family, shot: Shot) -> Finding:
        shot = self._least(entry, family, shot)
        hit, dirt, run = shot.hit, shot.hit.dirt, shot.run
        main = dirt.input if dirt else ""
        others = tuple((n, _written(run, n, text)) for n, text in run.sent.items() if n != main and n not in run.opened
                       and not (main in run.opened and n.startswith(f"{main}[")))
        severity = lib.LOCAL_SEVERITY if dirt and dirt.origin == "local" else family.severity
        return Finding(family.rule, family.cwe, severity, hit.file, hit.line, main, dirt.origin if dirt else "",
                       dirt.trail if dirt else (), shot.attack, hit.text, shot.works, others,
                       self._assumed(entry, family, shot))

    def _confirmed(self, entry: Entry, family: Family, shot: Shot, attack: str) -> Shot:
        """El mismo ataque en la entrada que llegó al destino, y en las demás un texto que no cuenta como ataque."""
        for each in (Shot(shot.hit, attack, True, shot.run, _dress("", "", "")), shot):
            again = self._repeats(entry, family, each, {**shot.run.sent, _main(shot): each.attack})
            if again is not None:
                return again
        return replace(shot, works=False)

    def _least(self, entry: Entry, family: Family, shot: Shot) -> Shot:
        """Lo mínimo que hay que mandar. Se cambia cada una de las otras entradas por un texto cualquiera: si el ataque
        sigue funcionando, lo que traiga ésa no importa."""
        attack = shot.attack
        for name in [n for n in shot.run.sent if n != _main(shot)]:
            sent = shot.run.sent
            for text in dict.fromkeys((ANY, *HARMLESS, *map(shot.dress, HARMLESS)) if sent.get(name) == attack else (ANY,)):
                again = self._repeats(entry, family, shot, {**sent, name: text})
                if again is not None:
                    shot = again
                    break
        return shot

    def _assumed(self, entry: Entry, family: Family, shot: Shot) -> tuple[str, ...]:
        """De qué depende el ataque que no se puede saber leyendo el código: lo que hacen funciones de otras bibliotecas."""
        guess = shot.hit.dirt.guess if shot.hit.dirt else ""
        out = [Phrase("{name} no cambia el dato", name=guess)] if guess else []
        for key in list(shot.run.supposed)[:MAX_INPUTS]:
            holds = [v for v in (True, False) if self._repeats(entry, family, shot, shot.run.sent, {key: v}) is not None]
            if len(holds) == 1:
                out.append(Phrase("«{condition}» da verdadero" if holds[0] else "«{condition}» da falso", condition=key[2]))
        return (*out, *(Phrase("{name} lo deja pasar", name=name) for name in shot.run.passed))

    def _repeats(self, entry: Entry, family: Family, shot: Shot, sent: dict[str, str],
                 forced: Optional[dict[tuple[str, int, str], bool]] = None) -> Optional[Shot]:
        """El mismo ataque con esto en cada entrada, si logra lo mismo."""
        main = _main(shot)

        def fire(text: str) -> tuple[Walker, Optional[Hit]]:
            given = {n: text if n == main or t == shot.attack else t for n, t in sent.items()}
            walker = self.run(entry, ANY, given, main, forced=forced)
            return walker, next((h for h in walker.hits if _site(h) == _site(shot.hit)), None)

        def usual(samples: Iterable[str]) -> set[str]:
            return {hit.text for hit in (fire(shot.dress(sample))[1] for sample in samples) if hit is not None}

        normal = usual(family.samples)
        if family.attacks:
            normal = normal or usual(MORE_HARMLESS)
            walker, hit = fire(shot.attack)
            good = hit is not None and family.breaks(hit.text, {family.shape(t) for t in normal}) and (
                not shot.works or bool(normal) and family.works(hit.text, normal))
        else:
            walker, hit = fire(shot.dress(HARMLESS[0]))
            good = hit is not None and len(normal) > 1
        return replace(shot, hit=hit, run=walker) if good and hit is not None else None


def _main(shot: Shot) -> str:
    """La entrada que lleva el ataque."""
    return shot.hit.dirt.input if shot.hit.dirt else ""


def _written(walker: Walker, name: str, text: str) -> str:
    """Cómo se escribe ese texto en esa entrada: si el código la lee como JSON, va entre comillas."""
    return json.dumps(text, ensure_ascii=False) if name in walker.parsed - walker.opened else text


def _dress(before: str, after: str, wrap: str) -> Callable[[str], str]:
    encode = lib.ENCODINGS.get(wrap, str)
    return lambda text: encode(before + text + after)


def _site(hit: Hit) -> Site:
    return (hit.rule, hit.file, hit.line)


def _note(walker: Walker, normal: dict[Site, set[str]]) -> set[Site]:
    for hit in walker.hits:
        normal[_site(hit)].add(hit.text)
    return set(map(_site, walker.hits))


def scan_text(text: str, file: str = "codigo.py") -> Report:
    """Analiza un solo archivo que llega como texto."""
    return Scanner(Project(Path("."), {file: text})).scan([(file, text)])


def scan_folder(root: Path, files: Iterable[Path]) -> Report:
    """Analiza los archivos indicados; los que importen se buscan dentro de `root`."""
    project = Project(root)

    def read() -> Iterator[tuple[str, str]]:
        for path in files:
            try:
                yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue

    return Scanner(project).scan(read())
