"""Lo que puede valer un nombre mientras Dowser recorre el código.

Un valor es una tupla de alternativas: lo que ese nombre puede ser según el camino que se tomó. La mayoría son
datos de verdad (`Known`), porque el recorrido hace las cuentas con ellos: así un `replace` o un `if` que limpian
lo que llega se evalúan en vez de adivinarse.
"""

from __future__ import annotations

import ast
import re
import warnings
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Optional

MAX_ALTERNATIVES = 6
MAX_TRAIL = 24
MAX_KEY = 60
PLACE = "zq"                                    # texto de relleno para lo que no se conoce y no viene de fuera


class Stop(Exception):
    """Por este camino no se sigue: `raise`, `abort()` o una cuenta que falla."""


class OutOfSteps(Exception):
    """El recorrido se hizo demasiado largo. Se dice, no se da por revisado."""


class Opaque(Exception):
    """No se puede calcular con datos concretos."""


# Python 3.14 deja escribir `except A, B:` sin paréntesis; quien revisa con un Python anterior también tiene que leerlo.
_BARE_EXCEPT = re.compile(r"^([ \t]*except\*?[ \t]+)([\w.]+(?:[ \t]*,[ \t]*[\w.]+)+)(?=[ \t]*:)", re.MULTILINE)


def parse(text: str, file: str = "<texto>") -> ast.Module:
    """El árbol del programa, sin los avisos de Python (`"\\d"` mal escapado), que son del autor y no de quien revisa."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.parse(text, filename=file)
        except SyntaxError:
            newer = _BARE_EXCEPT.sub(r"\1(\2)", text)
            if newer == text:
                raise
            return ast.parse(newer, filename=file)


@dataclass(frozen=True)
class Dirt:
    """De dónde salió un dato que no controla el programa, y por qué líneas pasó."""

    # "outside": lo escribió alguien más · "given": también, pero no es la entrada que se está atacando ·
    # "about": no lo trae, pero depende de él, como lo que responde `es_valido(dato)` · "guessable": azar predecible
    kind: str
    origin: str                                 # "web" · "model" · "local" · "random"
    label: str                                  # request.args · input() · argumento de una herramienta
    trail: tuple[tuple[str, int], ...] = ()
    free: bool = True                           # quien ataca elige el texto completo, no sólo una parte
    key: str = ""                               # cuál de todas: `["folio"]`, `.nombre`
    guess: str = ""                             # función desconocida por la que pasó: se supone que no lo cambió

    @property
    def input(self) -> str:
        """La entrada como se lee en el código: `request.args["folio"]`."""
        return self.label + self.key

    @property
    def sent(self) -> bool:
        """Lo trae una entrada, la que se ataca u otra."""
        return self.kind in ("outside", "given")

    def at(self, key: str) -> Dirt:
        return self if not self.sent or len(self.key) > MAX_KEY else replace(self, key=self.key + key)

    def through(self, file: str, line: int) -> Dirt:
        if self.trail and self.trail[-1] == (file, line) or len(self.trail) >= MAX_TRAIL:
            return self
        return replace(self, trail=(*self.trail, (file, line)))


@dataclass(frozen=True)
class Known:
    """Un dato concreto: texto, número, ruta, patrón…"""

    value: Any
    dirt: Optional[Dirt] = None


@dataclass(frozen=True)
class Unknown:
    """Algo de fuera del código que se analiza. `name` es su nombre completo, si se sabe: `os.system`."""

    name: str = ""
    dirt: Optional[Dirt] = None


@dataclass(frozen=True)
class Hostile:
    """Un objeto que arma quien está afuera (un JSON, un formulario): cualquier llave da lo que esa persona quiera."""

    dirt: Dirt
    kind: str = "json"                          # "json" · "map" (sus valores son texto) · "file" (archivo subido)


@dataclass(frozen=True)
class Ref:
    """Una lista, un diccionario o un objeto; su contenido vive en `State.heap`."""

    cell: int


@dataclass(frozen=True)
class Bound:
    """Un método todavía sin llamar: `texto.strip`."""

    owner: Any
    attr: str

    @property
    def dirt(self) -> Optional[Dirt]:
        """`dato.title` sin llamar, en un objeto que armó quien está afuera, es un campo y no un método. Y un campo de lo
        que contestó una función desconocida, como `resuelve(dato).nombre`, depende del dato aunque no lo traiga."""
        if isinstance(self.owner, Known) and self.owner.dirt is not None and self.owner.dirt.guess:
            return None if hasattr(self.owner.value, self.attr) else replace(self.owner.dirt, kind="about")
        return self.owner.dirt if isinstance(self.owner, Hostile) else None


@dataclass(frozen=True, eq=False)
class Func:
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
    module: Any
    scope: dict[str, Any]                       # nombres de la función que la contiene
    defaults: dict[str, Any] = field(default_factory=dict)
    decorators: tuple[tuple[str, ast.expr], ...] = ()
    owner: Optional["Class"] = None
    bound: Any = None                           # `self`, si es un método ya ligado

    @property
    def name(self) -> str:
        return getattr(self.node, "name", "<lambda>")


@dataclass(frozen=True, eq=False)
class Class:
    name: str
    module: Any
    env: dict[str, Any]
    bases: tuple[Any, ...] = ()
    fields: tuple[tuple[str, Optional[ast.expr]], ...] = ()     # anotaciones: `cantidad: int`

    def find(self, attr: str) -> Any:
        if attr in self.env:
            return self.env[attr]
        for base in self.bases:
            if isinstance(base, Class) and (found := base.find(attr)) is not None:
                return found
        return None

    def external_bases(self) -> list[str]:
        names = [b.name for b in self.bases if isinstance(b, Unknown)]
        for b in self.bases:
            if isinstance(b, Class):
                names += b.external_bases()
        return names


@dataclass(frozen=True)
class ListCell:
    items: tuple[Any, ...] = ()                 # valores en orden conocido
    rest: Any = None                            # lo que puede haber además, en posición desconocida
    kind: str = "list"


@dataclass(frozen=True)
class DictCell:
    items: tuple[tuple[Any, Any], ...] = ()
    rest: Any = None

    def get(self, key: Any) -> Any:
        return next((v for k, v in self.items if k == key and type(k) is type(key)), None)

    def with_item(self, key: Any, value: Any) -> DictCell:
        kept = tuple((k, v) for k, v in self.items if not (k == key and type(k) is type(key)))
        return replace(self, items=(*kept, (key, value)))


@dataclass(frozen=True)
class ObjCell:
    cls: Any = None                             # Class del código analizado, o None
    name: str = ""                              # nombre del constructor externo: configparser.ConfigParser()
    fields: tuple[tuple[str, Any], ...] = ()

    def get(self, attr: str) -> Any:
        return next((v for k, v in self.fields if k == attr), None)

    def with_field(self, attr: str, value: Any) -> ObjCell:
        return replace(self, fields=(*((k, v) for k, v in self.fields if k != attr), (attr, value)))


Alternative = Known | Unknown | Hostile | Ref | Bound | Func | Class | Any
Value = tuple[Alternative, ...]

NOTHING: Value = (Unknown(),)
NUMBER: Value = (Unknown("#"),)                 # no se sabe cuánto vale, pero es un número: no puede traer texto
NONE: Value = (Known(None),)
CONDITION = "¿?"                                 # lo que da comparar: sí, no, o un pedazo de consulta con el dato aparte


class Module:
    """Un archivo del proyecto. `env` son sus nombres, después de recorrerlo una vez."""

    def __init__(self, name: str, file: str, tree: ast.Module, project: Any = None):
        self.name, self.file, self.tree, self.project = name, file, tree, project
        self.env: dict[str, Value] = {}
        self.imports: set[str] = set()
        self.ready = False


def known(value: Any, dirt: Optional[Dirt] = None) -> Value:
    return (Known(value, dirt),)


def slot(key: Any) -> str:
    """Cómo se nombra una entrada dentro de otra: `["folio"]`, `[1]`, o `[]` si no se sabe cuál."""
    if not isinstance(key, Known) or not isinstance(key.value, (str, int)):
        return "[]"
    return f'["{key.value}"]' if isinstance(key.value, str) else f"[{key.value}]"


def hashable(value: Any) -> bool:
    try:
        hash(value)
    except TypeError:
        return False
    return True


def dirt_of(alt: Alternative) -> Optional[Dirt]:
    return getattr(alt, "dirt", None)


def first_dirt(values: Iterable[Value]) -> Optional[Dirt]:
    """La marca que se queda cuando se juntan varios valores."""
    return strongest(d for v in values for alt in v if (d := dirt_of(alt)) is not None)


def strongest(dirts: Iterable[Dirt]) -> Optional[Dirt]:
    """La de la entrada que se ataca, si está; si no, la de otra entrada; al final, la del azar predecible."""
    return min(dirts, key=lambda d: ("outside", "given", "about", "guessable").index(d.kind), default=None)


def alike(alt: Alternative) -> Any:
    """Dos alternativas con la misma marca cuentan como una."""
    if isinstance(alt, Known):
        d = alt.dirt
        if not hashable(alt.value):
            return ("known", id(alt.value))
        return ("known", type(alt.value), alt.value, d and (d.kind, d.label, d.free, d.guess))
    if isinstance(alt, (Unknown, Hostile)):
        d = alt.dirt
        return (type(alt), getattr(alt, "name", ""), getattr(alt, "kind", ""), d and (d.kind, d.label))
    if isinstance(alt, (Func, Class, Module)):
        return id(alt)
    return alt


def join(*values: Optional[Value]) -> Value:
    """Une lo que un nombre puede valer por cada camino. Si son demasiadas alternativas, conserva las sucias."""
    seen: dict[Any, Alternative] = {}
    for value in values:
        for alt in value or ():
            seen.setdefault(alike(alt), alt)
    alts = list(seen.values())
    if len(alts) <= MAX_ALTERNATIVES:
        return tuple(alts) or NOTHING
    dirty = [a for a in alts if dirt_of(a) is not None]
    clean = [a for a in alts if dirt_of(a) is None]
    kept = (dirty + clean)[: MAX_ALTERNATIVES - 1]
    return (*kept, Unknown())


class State:
    """Un camino a medio recorrer: qué vale cada nombre y qué contiene cada objeto."""

    __slots__ = ("env", "heap")

    def __init__(self, env: Optional[dict[str, Value]] = None, heap: Optional[dict[int, Any]] = None):
        self.env = env if env is not None else {}
        self.heap = heap if heap is not None else {}

    def copy(self) -> State:
        return State(dict(self.env), dict(self.heap))


def _join_cells(a: Any, b: Any) -> Any:
    if a == b:
        return a
    if isinstance(a, ListCell) and isinstance(b, ListCell):
        if len(a.items) == len(b.items):
            rest = join(a.rest, b.rest) if a.rest or b.rest else None
            return ListCell(tuple(join(x, y) for x, y in zip(a.items, b.items)), rest, a.kind)
        return ListCell((), join(*a.items, *b.items, a.rest, b.rest), a.kind)
    if isinstance(a, DictCell) and isinstance(b, DictCell):
        keys = dict.fromkeys([k for k, _ in a.items] + [k for k, _ in b.items])
        rest = join(a.rest, b.rest) if a.rest or b.rest else None
        return DictCell(tuple((k, join(a.get(k), b.get(k))) for k in keys), rest)
    if isinstance(a, ObjCell) and isinstance(b, ObjCell):
        names = dict.fromkeys([k for k, _ in a.fields] + [k for k, _ in b.fields])
        return ObjCell(a.cls, a.name, tuple((k, join(a.get(k), b.get(k))) for k in names))
    return a


def join_states(*states: Optional[State]) -> Optional[State]:
    """El estado después de una bifurcación. None quiere decir que por ahí ya no se sigue."""
    alive = [s for s in states if s is not None]
    if not alive:
        return None
    out = alive[0]
    for other in alive[1:]:
        env, heap = dict(out.env), dict(out.heap)
        for name, value in other.env.items():
            mine = env.get(name)
            if mine is not value:
                env[name] = value if mine is None else join(mine, value)
        for cell, content in other.heap.items():
            held = heap.get(cell)
            if held is not content:             # casi todo es el mismo objeto: sólo se junta lo que cambió
                heap[cell] = content if held is None else _join_cells(held, content)
        out = State(env, heap)
    return out


@dataclass
class Frame:
    """Una llamada en curso: qué función es y con qué ha terminado hasta ahora."""

    func: Optional[Func]
    module: Module
    returns: list[tuple[Value, State, int]] = field(default_factory=list)
    yields: list[Value] = field(default_factory=list)
    raised: bool = False
