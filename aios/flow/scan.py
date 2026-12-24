"""Dirige la búsqueda: encuentra por dónde entran datos ajenos y prueba cada destino con ataques.

Por cada función se hace primero un recorrido que sigue todas las ramas, para saber a qué destinos peligrosos llega algo
de fuera. Si no llega nada, ahí termina. Si llega, se repite con textos inofensivos y con ataques, y sólo hay hallazgo
cuando el ataque cambia la forma de lo que recibe el destino. Nada del código analizado se ejecuta.
"""

from __future__ import annotations

import ast
import sys
import warnings
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import library as lib
from .attacks import CALLS, FAMILIES, HARMLESS, Family
from .calls import _closed_type
from .names import WORDS, Names
from .values import NOTHING, Class, Dirt, Func, Hostile, Known, ListCell, Module, ObjCell, OutOfSteps, Ref, State, Stop, Unknown, Value, join
from .walker import Frame, Hit, Walker

Site = tuple[str, str, int]                     # regla, archivo, línea

MORE_HARMLESS = ("abcd" * 6, "Abcd1234", "a", "1", "https://example.com/a", "abcd@example.com", "abcd.txt", "2026-01-01")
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


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    resisted: list[tuple[str, str, int]] = field(default_factory=list)      # llega algo de fuera, ningún ataque sirvió
    files: int = 0
    unread: list[str] = field(default_factory=list)         # archivos que Python no pudo leer
    unfinished: list[str] = field(default_factory=list)     # funciones demasiado largas: no quedaron revisadas


@dataclass(frozen=True, eq=False)
class Entry:
    """Un punto por el que empieza a correr código: una función o el archivo mismo."""

    module: Module
    func: Optional[Func] = None
    kind: str = ""                              # page · api · view · tool · lambda · cli · script · ""
    route: Optional[str] = None

    @property
    def name(self) -> str:
        return f"{self.module.file}:{self.func.name if self.func else '<archivo>'}"


class _Impossible(Exception):
    """Ese texto no puede llegar por ahí: `<nombre>` en una ruta nunca trae `/`."""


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
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text, filename=file)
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
        _run_file(walker, module)
        module.ready = True
        self.found[file] = walker.found
        return module


def _run_file(walker: Walker, module: Module) -> None:
    walker.frames.append(Frame(None, module))
    st: Optional[State] = State({})
    try:
        for stmt in module.tree.body:
            st = walker.block([stmt], st)
            if st is None:
                break
            module.env.update(st.env)
            walker.project.cells.update(st.heap)
    except (OutOfSteps, RecursionError):
        pass
    walker.frames.pop()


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
    if kind in ("", "page", "lambda") and kind != "lambda" and not (kind == "page" and entry.route):
        return join(default, NOTHING)
    if kind == "lambda":
        return (Hostile(walker.outside("web", "event")),) if index == 0 else NOTHING
    if kind in ("page", "api") and entry.route is not None:
        place = lib.re.search(rf"<(?:(\w+)(?:\([^)]*\))?:)?{name}>|\{{{name}(?::(\w+))?\}}", entry.route)
        if place:
            converter = place.group(1) or place.group(2) or "string"
            if converter in ("int", "float", "uuid", "any") or _closed_type(note):
                return NOTHING
            if converter != "path" and "/" in walker.sample:
                raise _Impossible
            return walker.typed(walker.outside("web", f"la ruta {entry.route}"))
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
            module = self.project.module(file, text)
            if module is None:
                continue
            for finding in self._module(module):
                found.setdefault((finding.rule, finding.file, finding.line), finding)
        self.report.findings = sorted(found.values(), key=lambda f: (f.file, f.line, f.rule))
        self.report.unread = list(self.project.unread)
        self.report.resisted = sorted(set(self.report.resisted) - found.keys())
        return self.report

    def _module(self, module: Module) -> Iterator[Finding]:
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
            if not entry.kind and not self.project.reach.matter(entry.func.node):
                continue
            probe = self.run(entry, HARMLESS[0], free=True)
            pending += [entry_for(f) for f in probe.found]
            yield from self._judge(entry, probe)

    def run(self, entry: Entry, sample: str, free: bool = False) -> Walker:
        """Un recorrido completo desde esta entrada, con `sample` en todo lo que llega de fuera."""
        walker = Walker(self.project, sample, free)
        if entry.func is None:
            walker.script = entry.kind == "script"
            kept = dict(entry.module.env)
            _run_file(walker, entry.module)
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
        except (_Impossible, Stop):
            pass
        except (OutOfSteps, RecursionError):
            if entry.name not in self.report.unfinished:
                self.report.unfinished.append(entry.name)
        self.work += walker.steps
        return walker

    def _page(self, walker: Walker, frame: Frame) -> None:
        """Lo que devuelve la función de una ruta es la página: ahí termina un XSS."""
        for value, st, line in frame.returns:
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
                yield Finding(hit.rule, cwe, severity, hit.file, hit.line, hit.dirt.label if hit.dirt else "",
                              hit.dirt.origin if hit.dirt else "", hit.dirt.trail if hit.dirt else (), "", hit.text)
        reached: dict[str, set[Site]] = defaultdict(set)
        for hit in probe.hits:
            if hit.rule in FAMILIES and _site(hit) not in self.proven:
                reached[hit.rule].add(_site(hit))
        if not reached:
            return
        normal: dict[Site, set[str]] = defaultdict(set)
        for sample in HARMLESS:
            _note(self.run(entry, sample), normal)
        self.work = 0
        words = list(probe.words)[:MAX_WORDS]
        for rule, sites in reached.items():
            family = FAMILIES[rule]
            wraps = sorted({kind for d in probe.decoders for kind in lib.encodings_for(d)})
            hits = self._controlled(entry, family, sites, words, wraps) if not family.attacks else self._attacked(
                entry, family, sites, normal, words, wraps)
            broken = set()
            for hit, attack, works in hits:
                broken.add(_site(hit))
                if works:
                    self.proven.add(_site(hit))
                yield _finding(family, hit, attack, works)
            self.report.resisted += sorted(sites - broken)

    def _attacked(self, entry: Entry, family: Family, sites: set[Site], normal: dict[Site, set[str]],
                  words: list[str], wraps: list[str]) -> Iterator[tuple[Hit, str, bool]]:
        """Destinos cuya forma cambia con un ataque. Primero tal cual; después codificado, con relleno, y pegado a lo que
        el código espera ver. Se busca uno que funcione; si ninguno llega a tanto, se entrega el que la rompió."""
        left = set(sites)
        halfway: dict[Site, tuple[Hit, str]] = {}
        closed = sites - normal.keys()          # ni un texto inofensivo llega: el código pide algo especial
        ways = [("", "", ""), *(("", "", wrap) for wrap in wraps), *((*pad, "") for pad in PADS)]
        ways += [(*pair, "") for w in words for pair in ((w, ""), ("", w), (w, w)) if closed]
        for step, (before, after, wrap) in enumerate(ways):
            if not left or self.work > MAX_WORK:
                break
            encode = lib.ENCODINGS.get(wrap, str)
            if step:
                seen = [_note(self.run(entry, encode(before + sample + after)), normal) for sample in HARMLESS]
                if step > len(wraps) + len(PADS) and left.isdisjoint(set().union(*seen)):
                    continue                    # con esa palabra tampoco pasa ni un texto inofensivo
            for attack in family.attacks:
                sent = encode(before + attack + after)
                for hit in self.run(entry, sent).hits if left else ():
                    site = _site(hit)
                    if hit.rule != family.rule or site not in left:
                        continue
                    if site not in normal:
                        for sample in MORE_HARMLESS:
                            _note(self.run(entry, encode(before + sample + after)), normal)
                    usual = normal.get(site, set())
                    if not family.breaks(hit.text, {family.shape(t) for t in usual}):
                        continue
                    if usual and family.works(hit.text, usual):
                        left.discard(site)
                        yield hit, sent, True
                    else:
                        halfway.setdefault(site, (hit, sent))
        for site in sorted(left & halfway.keys()):
            yield *halfway[site], False

    def _controlled(self, entry: Entry, family: Family, sites: set[Site], words: list[str],
                    wraps: list[str]) -> Iterator[tuple[Hit, str, bool]]:
        """Destinos donde basta con que el dato sea de fuera: cambia lo que se manda, cambia lo que llega."""
        left = set(sites)
        for before, wrap in [("", ""), *(("", w) for w in wraps), *((w, "") for w in words)]:
            encode = lib.ENCODINGS.get(wrap, str)
            seen: list[dict[Site, Hit]] = []
            for sample in HARMLESS:
                hits = self.run(entry, encode(before + sample)).hits
                seen.append({_site(h): h for h in hits if h.rule == family.rule})
            for site in sorted(left & seen[0].keys() & seen[1].keys()):
                if seen[0][site].text != seen[1][site].text:
                    left.discard(site)
                    yield seen[0][site], "", True
            if not left:
                return


def _site(hit: Hit) -> Site:
    return (hit.rule, hit.file, hit.line)


def _note(walker: Walker, normal: dict[Site, set[str]]) -> set[Site]:
    for hit in walker.hits:
        normal[_site(hit)].add(hit.text)
    return set(map(_site, walker.hits))


def _finding(family: Family, hit: Hit, attack: str, works: bool) -> Finding:
    dirt = hit.dirt
    severity = lib.LOCAL_SEVERITY if dirt and dirt.origin == "local" else family.severity
    return Finding(family.rule, family.cwe, severity, hit.file, hit.line, dirt.label if dirt else "",
                   dirt.origin if dirt else "", dirt.trail if dirt else (), attack, hit.text, works)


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
