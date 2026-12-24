"""Recorre el código como lo haría Python, pero sin ejecutarlo.

Las cuentas se hacen de verdad con datos concretos y todo lo que toca el mundo (bases de datos, archivos, procesos)
sólo se anota. Donde no se sabe qué rama se toma, se siguen las dos y después se juntan.
"""

from __future__ import annotations

import ast
import builtins
import itertools
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from typing import Any, Optional

from . import library as lib
from .calls import Calls
from .expressions import Expressions
from .values import (NOTHING, Bound, Class, DictCell, Dirt, Func, Hostile, Known, ListCell, Module, ObjCell, OutOfSteps, Ref,
                     State, Stop, Unknown, Value, dirt_of, first_dirt, hashable, join, join_states, known)

MAX_STEPS = 30_000                              # más que esto y el recorrido se declara sin terminar
TIRED = 1_500                                   # a partir de aquí ya no se entra otra vez a una función inerte
MAX_DEPTH = 12
MAX_UNROLL = 48                                 # vueltas que se dan una por una; las demás se resumen en una
MAX_TEXT_UNROLL = 300                           # al recorrer letra por letra lo que llegó de fuera
LOOP_STEPS = 1_500                              # pasos después de los cuales un ciclo se resume, si no lee nada de fuera


@dataclass(frozen=True)
class Hit:
    """Algo que llegó a un destino peligroso en un recorrido."""

    rule: str
    file: str
    line: int
    text: str
    dirt: Optional[Dirt]


@dataclass
class Frame:
    func: Optional[Func]
    module: Module
    returns: list[tuple[Value, State, int]] = field(default_factory=list)
    yields: list[Value] = field(default_factory=list)
    raised: bool = False


@dataclass
class Loop:
    broken: list[State] = field(default_factory=list)
    skipped: list[State] = field(default_factory=list)


class Walker(Expressions, Calls):
    """Un recorrido con un solo texto en la mano. `free` sigue las dos ramas cuando deciden los datos de fuera."""

    _cells = itertools.count(1)

    def __init__(self, project: Any, sample: str = "abcd", free: bool = False, given: Optional[dict[str, str]] = None,
                 aim: Optional[str] = None):
        self.project, self.sample, self.free = project, sample, free
        self.given = given or {}                # texto que trae cada entrada, cuando no es `sample`
        self.aim = aim                          # la entrada que se ataca; las demás cuentan como datos del programa
        self.inputs: dict[str, dict[str, None]] = {}    # entradas que se leyeron → textos que el código espera en ellas
        self.sent: dict[str, str] = {}          # lo que trajo cada una
        self.parsed: set[str] = set()           # las que traen un JSON escrito como texto
        self.opened: set[str] = set()           # las que se leyeron por partes: `datos["folio"]`
        self.decided: dict[str, None] = {}      # entradas que decidieron por dónde seguir, la última al final
        self.path = 0                           # resumen de esas decisiones: dos recorridos iguales dan el mismo número
        # Condiciones que dependen del dato y no se pudieron resolver; se siguieron las dos ramas. Y las que ya se fijaron.
        self.supposed: dict[tuple[str, int, str], None] = {}
        self.forced: dict[tuple[str, int, str], bool] = {}
        self.passed: dict[str, None] = {}       # `revisa(dato)` suelto: si no le gusta, lanza un error que no se ve venir
        self.hits: list[Hit] = []
        self.visited: set[tuple[str, str, int]] = set()     # destinos por los que pasó, aunque no llevaran nada de fuera
        self.words: dict[str, None] = {}        # textos con los que el código compara lo que llega
        self.found: list[Func] = []             # funciones definidas durante el recorrido
        self.frames: list[Frame] = []
        self.trys: list[Optional[State]] = []
        self.loops: list[Loop] = []
        self.route: Optional[str] = None
        self.decoders: set[str] = set()         # decodificadores que reciben un texto que el código ya tocó
        self.script = False                     # se corre el archivo como programa: `__name__ == "__main__"`
        self.steps = 0
        self.sources = 0                        # veces que se leyó algo de fuera
        self.walked: dict[Any, tuple[Value, dict[int, Any]]] = {}       # llamadas ya recorridas, con esos argumentos
        self.line = 0

    # ── Contabilidad ──────────────────────────────────────────────────────────────────────────────────

    @property
    def frame(self) -> Frame:
        return self.frames[-1]

    @property
    def file(self) -> str:
        return self.frame.module.file

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise OutOfSteps

    def cell(self, ref: Ref, st: State) -> Any:
        found = st.heap.get(ref.cell)
        return found if found is not None else self.project.cells.get(ref.cell, ObjCell())

    def new(self, content: Any, st: State) -> Value:
        ref = Ref(next(Walker._cells))
        st.heap[ref.cell] = content
        return (ref,)

    def reachable(self, roots: Iterable[Any], st: State) -> dict[int, Any]:
        """Las celdas a las que se puede llegar desde estos valores o contenidos."""
        found: dict[int, Any] = {}
        todo = list(roots)
        while todo:
            each = todo.pop()
            if isinstance(each, Ref):
                if each.cell not in found and each.cell in st.heap:
                    found[each.cell] = st.heap[each.cell]
                    todo.append(found[each.cell])
            elif isinstance(each, tuple):
                todo += each
            elif isinstance(each, (ListCell, DictCell)):
                todo += [each.items, each.rest]
            elif isinstance(each, ObjCell):
                todo.append(each.fields)
            elif isinstance(each, Bound):
                todo.append(each.owner)
            elif isinstance(each, Func):        # lo que usa de afuera ya quedó guardado al definirla
                todo.append(each.bound)
        return found

    def mark(self, value: Value, line: Optional[int] = None) -> Value:
        """Anota que el dato de fuera pasó por esta línea."""
        at = line or self.line
        return tuple(replace(a, dirt=a.dirt.through(self.file, at)) if dirt_of(a) is not None and not isinstance(a, Bound)
                     else a for a in value)

    def outside(self, origin: str, label: str) -> Dirt:
        self.sources += 1
        return self.aimed(Dirt("outside", origin, label, ((self.file, self.line),)))

    def aimed(self, dirt: Dirt) -> Dirt:
        """Si se ataca una sola entrada, lo que traen las demás no cuenta como ataque."""
        kind = "outside" if self.aim in (None, dirt.input) else "given"
        return replace(dirt, kind=kind) if dirt.sent and dirt.kind != kind else dirt

    def says(self, dirt: Dirt) -> Known:
        """Lo que trae esa entrada en este recorrido."""
        name = dirt.input
        self.inputs.setdefault(name, {})
        self.sent[name] = text = self.given.get(name, self.sample)
        return Known(text, self.aimed(dirt))

    def written(self, alt: Any) -> Known:
        """Un dato de fuera usado como texto. Si en este recorrido es una lista o un objeto, eso falla."""
        if isinstance(alt, Hostile) and (self.aim or "").startswith(f"{alt.dirt.input}["):
            raise Stop
        return self.says(alt.dirt)

    def typed(self, dirt: Dirt) -> Value:
        """El texto que escribe quien está afuera."""
        return (self.says(dirt),)

    def ask(self, dirt: Optional[Dirt], *texts: Optional[str]) -> None:
        """El código espera uno de estos textos en esa entrada."""
        if dirt is not None and dirt.kind == "outside":
            self.inputs.setdefault(dirt.input, {}).update(dict.fromkeys(t for t in texts if t is not None and len(t) <= 80))

    def blame(self, dirt: Optional[Dirt], outcome: Any) -> None:
        """De lo que trajo esa entrada dependió por dónde siguió el programa."""
        if dirt is not None and dirt.sent:
            self.path = hash((self.path, self.line, dirt.input, outcome))
            self.decided.pop(dirt.input, None)
            self.decided[dirt.input] = None

    def visit(self, rule: str, line: Optional[int] = None) -> None:
        self.visited.add((rule, self.file, line or self.line))

    def record(self, rule: str, text: str, dirt: Optional[Dirt], line: Optional[int] = None) -> None:
        if dirt is not None and dirt.origin == "local" and rule not in lib.LOCAL_RULES:
            return
        if dirt is not None and rule == "FLOW-REDIRECT" and lib.SAME_PAGE.match(dirt.input):
            return
        at = line or self.line
        self.hits.append(Hit(rule, self.file, at, text, dirt and dirt.through(self.file, at)))

    def maybe(self, st: State) -> None:
        """Algo de fuera del código puede fallar aquí, así que el `except` es alcanzable."""
        if self.trys and self.trys[-1] is None:
            self.trys[-1] = st.copy()

    def failed(self, st: State) -> None:
        if self.trys:
            self.trys[-1] = join_states(self.trys[-1], st.copy())
        else:
            self.frame.raised = True

    # ── Verdad y ramas ────────────────────────────────────────────────────────────────────────────────

    def truth(self, value: Value, st: State) -> Optional[bool]:
        """True, False, o None si depende de algo que no se sabe."""
        seen = {self._truth(alt, st) for alt in value}
        return seen.pop() if len(seen) == 1 else None

    def _truth(self, alt: Any, st: State) -> Optional[bool]:
        if isinstance(alt, Known):
            if alt.dirt is not None and (self.free or alt.dirt.guess and isinstance(alt.value, (str, bytes))):
                return None                     # `es_valido(dato)`, de una función que no se conoce, no es un texto
            self.blame(alt.dirt, bool(alt.value))
            return bool(alt.value)
        if isinstance(alt, (Hostile, Unknown)) or isinstance(alt, Bound) and alt.dirt is not None:
            return None
        if isinstance(alt, Ref):
            content = self.cell(alt, st)
            if isinstance(content, (ListCell, DictCell)):
                return True if content.items else None if content.rest else False
        return True

    def decide(self, test: ast.expr, st: State) -> tuple[Optional[State], Optional[State]]:
        """Los estados por los que se sigue si la condición se cumple y si no."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            no, yes = self.decide(test.operand, st)
            return yes, no
        if isinstance(test, ast.BoolOp):
            stops_on = isinstance(test.op, ast.Or)
            on: Optional[State] = st
            left = []
            for part in test.values:
                if on is None:
                    break
                yes, no = self.decide(part, on)
                left.append(yes if stops_on else no)
                on = no if stops_on else yes
            out = join_states(*left)
            return (out, on) if stops_on else (on, out)
        name = next((n for n in self._names(test) if len(st.env.get(n, ())) > 1), None)
        if name is None:
            return self._decide(test, st)
        yeses, noes = [], []                    # una variable con varios valores posibles: se prueba con cada uno
        for alt in st.env[name]:
            each = st.copy()
            each.env[name] = (alt,)
            yes, no = self._decide(test, each)
            yeses.append(yes)
            noes.append(no)
        return join_states(*yeses), join_states(*noes)

    def _names(self, test: ast.expr) -> tuple[str, ...]:
        names = self.project.names.get(id(test))
        if names is None:
            names = tuple(dict.fromkeys(n.id for n in ast.walk(test) if isinstance(n, ast.Name)))
            self.project.names[id(test)] = names
        return names

    def _decide(self, test: ast.expr, st: State) -> tuple[Optional[State], Optional[State]]:
        value = self.ev(test, st)
        outcome = self.truth(value, st)
        if outcome is None and not self.free and first_dirt([value]) is not None:
            key = (self.file, self.line, " ".join(ast.unparse(test).split()))
            outcome = self.forced.get(key)
            self.supposed[key] = None
        if outcome is not None:
            return (st, None) if outcome else (None, st)
        yes, no = st, st.copy()
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            op = test.ops[0]
            if isinstance(op, (ast.In, ast.Eq, ast.NotIn, ast.NotEq)):
                self._trust(test, yes if isinstance(op, (ast.In, ast.Eq)) else no)
        return yes, no

    def _trust(self, test: ast.Compare, st: State) -> None:
        """Si el dato resultó ser uno de los que el programa ya tenía, deja de ser de quien lo mandó."""
        left, right = test.left, test.comparators[0]
        while isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) and not left.args:
            left = left.func.value              # `nombre.lower() in PERMITIDOS`
        if not isinstance(left, ast.Name) or left.id not in st.env:
            return
        allowed = self.ev(right, st)
        if first_dirt([allowed]) is not None or any(isinstance(a, Ref) and self._dirty_inside(a, st) for a in allowed):
            return
        st.env[left.id] = tuple(replace(a, dirt=None) if isinstance(a, (Known, Unknown)) else Unknown()
                                for a in st.env[left.id])

    def _dirty_inside(self, ref: Ref, st: State) -> bool:
        content = self.cell(ref, st)
        inner = [*getattr(content, "items", ()), *([content.rest] if getattr(content, "rest", None) else [])]
        return first_dirt([v[1] if isinstance(content, DictCell) and len(v) == 2 and isinstance(v[1], tuple) else v
                           for v in inner if isinstance(v, tuple)]) is not None

    # ── Instrucciones ─────────────────────────────────────────────────────────────────────────────────

    def block(self, body: Iterable[ast.stmt], st: Optional[State]) -> Optional[State]:
        for stmt in body:
            if st is None:
                return None
            self.tick()
            self.line = stmt.lineno
            step: Callable[[Any, State], Optional[State]] = getattr(self, f"do_{type(stmt).__name__}", self.do_other)
            try:
                st = step(stmt, st)
            except Stop:
                self.failed(st)
                return None
        return st

    def do_other(self, _node: ast.stmt, st: State) -> State:
        return st

    def do_Expr(self, node: ast.Expr, st: State) -> State:
        for alt in self.ev(node.value, st):
            if isinstance(alt, Unknown) and alt.dirt is not None and alt.dirt.kind == "about":
                self.passed[alt.name] = None
        return st

    def do_Assign(self, node: ast.Assign, st: State) -> State:
        value = self.mark(self.ev(node.value, st), node.lineno)
        for target in node.targets:
            self.assign(target, value, st)
        return st

    def do_AnnAssign(self, node: ast.AnnAssign, st: State) -> State:
        if node.value is not None:
            self.assign(node.target, self.mark(self.ev(node.value, st), node.lineno), st)
        return st

    def do_AugAssign(self, node: ast.AugAssign, st: State) -> State:
        left = self.ev(node.target, st)
        right = self.ev(node.value, st)
        if isinstance(node.op, ast.Add) and any(isinstance(a, Ref) for a in left):
            self.method(left, "extend", [right], {}, node, st)
            return st
        self.assign(node.target, self.mark(self.binary(node.op, left, right, st), node.lineno), st)
        return st

    def do_Delete(self, node: ast.Delete, st: State) -> State:
        for target in node.targets:
            if isinstance(target, ast.Name):
                st.env.pop(target.id, None)
        return st

    def do_Return(self, node: ast.Return, st: State) -> None:
        value = self.mark(self.ev(node.value, st) if node.value else known(None), node.lineno)
        func = self.frame.func
        if func is not None:
            self.secret(func.name, value)
        self.frame.returns.append((value, st, node.lineno))

    def do_Raise(self, node: ast.Raise, st: State) -> None:
        if node.exc is not None:
            self.ev(node.exc, st)
        raise Stop

    def do_Assert(self, node: ast.Assert, st: State) -> Optional[State]:
        yes, no = self.decide(node.test, st)
        if no is not None:
            self.failed(no)
        return yes

    def do_If(self, node: ast.If, st: State) -> Optional[State]:
        yes, no = self.decide(node.test, st)
        return join_states(self.block(node.body, yes), self.block(node.orelse, no) if node.orelse else no)

    def do_While(self, node: ast.While, st: State) -> Optional[State]:
        loop = Loop()
        self.loops.append(loop)
        done: list[Optional[State]] = []
        on: Optional[State] = st
        guesses = 0
        try:
            for _ in range(MAX_TEXT_UNROLL):
                if on is None:
                    break
                yes, no = self.decide(node.test, on)
                done.append(no)
                guesses += yes is not None and no is not None
                if yes is None or guesses > 2:
                    on = None if yes is None else yes
                    break
                exits = len(loop.broken) + len(self.frame.returns)
                after = self.block(node.body, yes)
                on = join_states(after, *loop.skipped)
                loop.skipped.clear()
                guesses += on is not None and len(loop.broken) + len(self.frame.returns) > exits    # quizá ya salió
        finally:
            self.loops.pop()
        out = join_states(*done, on)
        if node.orelse and out is not None:
            out = self.block(node.orelse, out)
        return join_states(out, *loop.broken)

    def do_For(self, node: ast.For | ast.AsyncFor, st: State) -> Optional[State]:
        over = self.ev(node.iter, st)
        if len(over) > 1 and not self.free and first_dirt([over]) is not None:
            return join_states(*(self._for(node, (alt,), st.copy()) for alt in over))
        return self._for(node, over, st)

    def _for(self, node: ast.For | ast.AsyncFor, over: Value, st: State) -> Optional[State]:
        items, exact = self.few(*self.elements(over, st))
        loop = Loop()
        self.loops.append(loop)
        on: Optional[State] = st
        ends: list[Optional[State]] = [] if exact else [st.copy()]
        rounds = list(items) if exact else [join(*items)] * 2 if items else []
        start, dirty = self.steps, first_dirt(items) is not None
        try:
            while rounds and on is not None:
                item = rounds.pop(0)
                if self.steps - start > LOOP_STEPS and len(rounds) > 1 and not dirty:
                    item, rounds, exact = join(item, *rounds), [], False
                self.line = node.lineno
                self.assign(node.target, self.mark(item, node.lineno), on)
                on = join_states(self.block(node.body, on), *loop.skipped)
                loop.skipped.clear()
                if not exact and on is not None:
                    ends.append(on.copy())
        finally:
            self.loops.pop()
        out = join_states(on, *ends)
        if node.orelse and out is not None:
            out = self.block(node.orelse, out)
        return join_states(out, *loop.broken)

    do_AsyncFor = do_For

    @staticmethod
    def few(items: list[Value], exact: bool) -> tuple[list[Value], bool]:
        """Una colección larga se trata como si no se supiera su orden: recorrerla entera no diría nada nuevo."""
        if len(items) <= (MAX_TEXT_UNROLL if first_dirt(items[:1]) else MAX_UNROLL):
            return items, exact
        return [join(*items)], False

    def do_Break(self, _node: ast.Break, st: State) -> None:
        if self.loops:
            self.loops[-1].broken.append(st)

    def do_Continue(self, _node: ast.Continue, st: State) -> None:
        if self.loops:
            self.loops[-1].skipped.append(st)

    def do_Try(self, node: ast.Try, st: State) -> Optional[State]:
        self.trys.append(None)
        try:
            after = self.block(node.body, st)
        finally:
            caught = self.trys.pop()
        if after is not None and node.orelse:
            after = self.block(node.orelse, after)
        ends = [after]
        if caught is not None:
            if not node.handlers:
                self.failed(caught)
            for handler in node.handlers:
                here = caught.copy()
                if handler.name:
                    here.env[handler.name] = NOTHING
                ends.append(self.block(handler.body, here))
        out = join_states(*ends)
        if node.finalbody:
            finished = self.block(node.finalbody, out if out is not None else (caught or st).copy())
            return finished if out is not None else None
        return out

    do_TryStar = do_Try

    def do_With(self, node: ast.With | ast.AsyncWith, st: State) -> Optional[State]:
        for item in node.items:
            value = self.ev(item.context_expr, st)
            if item.optional_vars is not None:
                self.assign(item.optional_vars, self.mark(value, node.lineno), st)
        return self.block(node.body, st)

    do_AsyncWith = do_With

    def do_Match(self, node: ast.Match, st: State) -> Optional[State]:
        name = next((n for n in self._names(node.subject) if len(st.env.get(n, ())) > 1), None)
        if name is None:
            return self._cases(node, st)
        ends = []                               # una variable con varios valores posibles: se prueba con cada uno
        for alt in st.env[name]:
            each = st.copy()
            each.env[name] = (alt,)
            ends.append(self._cases(node, each))
        return join_states(*ends)

    def _cases(self, node: ast.Match, st: State) -> Optional[State]:
        subject = self.ev(node.subject, st)
        ends: list[Optional[State]] = []
        on: Optional[State] = st
        for case in node.cases:
            if on is None:
                break
            here = on.copy()
            verdict = self.matches(case.pattern, subject, here)
            if verdict is False:
                continue
            if case.guard is not None:
                guarded, _ = self.decide(case.guard, here)
                verdict = None if guarded is not None else False
                here = guarded if guarded is not None else here
            if verdict is not False:
                ends.append(self.block(case.body, here))
            if verdict is True:
                on = None
        return join_states(*ends, on)

    def matches(self, pattern: ast.pattern, subject: Value, st: State) -> Optional[bool]:
        if isinstance(pattern, ast.MatchAs):
            verdict = True if pattern.pattern is None else self.matches(pattern.pattern, subject, st)
            if pattern.name and verdict is not False:
                st.env[pattern.name] = subject
            return verdict
        if isinstance(pattern, ast.MatchOr):
            verdicts = [self.matches(p, subject, st) for p in pattern.patterns]
            return True if True in verdicts else None if None in verdicts else False
        if isinstance(pattern, ast.MatchValue):
            return self.truth(self.compare(ast.Eq(), subject, self.ev(pattern.value, st), st), st)
        if isinstance(pattern, ast.MatchSingleton):
            return self.truth(self.compare(ast.Is(), subject, known(pattern.value), st), st)
        for inner in ast.walk(pattern):         # estructuras: no se decide, pero los nombres quedan ligados
            if isinstance(inner, (ast.MatchAs, ast.MatchStar)) and inner.name:
                dirt = first_dirt([subject])
                st.env[inner.name] = self.typed(dirt) if dirt else NOTHING
        return None

    def do_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef, st: State) -> State:
        st.env[node.name] = (self.function(node, st),)
        return st

    do_AsyncFunctionDef = do_FunctionDef

    def function(self, node: Any, st: State, owner: Optional[Class] = None) -> Func:
        spec = node.args
        named = [*spec.posonlyargs, *spec.args]
        defaults = {a.arg: self.ev(d, st) for a, d in zip(named[len(named) - len(spec.defaults):], spec.defaults)}
        defaults |= {a.arg: self.ev(d, st) for a, d in zip(spec.kwonlyargs, spec.kw_defaults) if d is not None}
        marks: list[tuple[str, ast.expr]] = []
        for dec in getattr(node, "decorator_list", []):
            target = dec.func if isinstance(dec, ast.Call) else dec
            marks += [(alt.name, dec) for alt in self.ev(target, st) if isinstance(alt, Unknown)]
        inside = self.frame.func is not None or owner is not None
        scope = {**(self.frame.func.scope if self.frame.func else {}), **st.env} if inside else {}
        func = Func(node, self.frame.module, scope, defaults, tuple(marks), owner)
        self.project.cells.update(st.heap)
        self.found.append(func)
        return func

    def do_ClassDef(self, node: ast.ClassDef, st: State) -> State:
        bases = tuple(alt for b in node.bases for alt in self.ev(b, st)[:1])
        env: dict[str, Value] = {}
        cls = Class(node.name, self.frame.module, env, bases,
                    tuple((s.target.id, s.annotation) for s in node.body
                          if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)))
        st.env[node.name] = (cls,)
        inner = State({}, st.heap)
        for stmt in node.body:
            self.line = stmt.lineno
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                env[stmt.name] = (self.function(stmt, State({**st.env, **env}, st.heap), cls),)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                done = self.block([stmt], State({**st.env, **env}, inner.heap))
                for target in (stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]):
                    if done is not None and isinstance(target, ast.Name) and target.id in done.env:
                        env[target.id] = done.env[target.id]
        return st

    def do_Import(self, node: ast.Import, st: State) -> State:
        for alias in node.names:
            self.frame.module.imports.add(alias.name)
            top = alias.name.split(".")[0]
            loaded = self.project.load(alias.name if alias.asname else top, self.frame.module)
            st.env[alias.asname or top] = (loaded or Unknown(alias.name if alias.asname else top),)
        return st

    def do_ImportFrom(self, node: ast.ImportFrom, st: State) -> State:
        base = self.project.absolute(node.module or "", node.level, self.frame.module)
        self.frame.module.imports.add(base)
        origin = self.project.load(base, self.frame.module, node.level)
        for alias in node.names:
            name = alias.asname or alias.name
            if alias.name == "*":
                st.env.update(origin.env if origin else {})
            elif origin is not None:
                st.env[name] = self.attribute(origin, alias.name, st)
            else:
                inner = self.project.load(f"{base}.{alias.name}", self.frame.module, node.level)
                full = f"{base}.{alias.name}"
                st.env[name] = (inner,) if inner else self.attribute(Unknown(base), alias.name, st) if (
                    full in lib.CONSTANTS or full in lib.LOCAL_LISTS) else (Unknown(full),)
        return st

    # ── Asignar ───────────────────────────────────────────────────────────────────────────────────────

    def assign(self, target: ast.expr, value: Value, st: State) -> None:
        if isinstance(target, ast.Name):
            st.env[target.id] = value
            self.secret(target.id, value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            self._unpack(target.elts, value, st)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, value, st)
        elif isinstance(target, ast.Attribute):
            self.secret(target.attr, value)
            for alt in self.ev(target.value, st):
                if isinstance(alt, Ref) and isinstance(content := self.cell(alt, st), ObjCell):
                    st.heap[alt.cell] = content.with_field(target.attr, value)
        elif isinstance(target, ast.Subscript):
            self._store(target, value, st)

    def _unpack(self, targets: list[ast.expr], value: Value, st: State) -> None:
        items, exact = self.elements(value, st)
        star = next((i for i, t in enumerate(targets) if isinstance(t, ast.Starred)), None)
        if exact and star is None and len(items) == len(targets):
            for each, item in zip(targets, items):
                self.assign(each, item, st)
            return
        any_item = join(*items) if items else NOTHING
        for i, each in enumerate(targets):
            if isinstance(each, ast.Starred):
                self.assign(each.value, self.new(ListCell((), any_item), st), st)
            else:
                known_item = exact and (star is None or i < star) and i < len(items)
                self.assign(each, items[i] if known_item else any_item, st)

    def _store(self, target: ast.Subscript, value: Value, st: State) -> None:
        where = ast.unparse(target.value)
        key = self.ev(target.slice, st) if not isinstance(target.slice, ast.Slice) else NOTHING
        self.secret(where, value)
        for k in key:
            if isinstance(k, Known) and isinstance(k.value, str):
                self.secret(k.value, value)
        for alt in self.ev(target.value, st):
            if isinstance(alt, Unknown) and alt.name in lib.SESSIONS:
                self.visit("FLOW-SESSION")
                for part in (*key, *value):
                    if (dirt := dirt_of(part)) is not None and dirt.kind == "outside":
                        self.record("FLOW-SESSION", str(self.text(part, st).value), dirt)
            if not isinstance(alt, Ref):
                continue
            content = self.cell(alt, st)
            only = key[0] if len(key) == 1 else None
            if isinstance(content, DictCell):
                if isinstance(only, Known) and only.dirt is None and hashable(only.value):
                    st.heap[alt.cell] = content.with_item(only.value, value)
                else:
                    st.heap[alt.cell] = replace(content, rest=join(content.rest, value))
            elif isinstance(content, ListCell):
                at = only.value if isinstance(only, Known) and isinstance(only.value, int) else None
                if at is not None and -len(content.items) <= at < len(content.items):
                    items = list(content.items)
                    items[at] = value
                    st.heap[alt.cell] = replace(content, items=tuple(items))
                else:
                    st.heap[alt.cell] = replace(content, rest=join(content.rest, value))

    def secret(self, name: str, value: Value) -> None:
        """Azar predecible guardado donde debería haber un secreto."""
        dirt = next((d for a in value if (d := dirt_of(a)) is not None and d.kind == "guessable"), None)
        if dirt is not None and lib.SENSITIVE.search(name):
            self.record("CALL-WEAK-RANDOM", name, dirt)

    # ── Nombres ───────────────────────────────────────────────────────────────────────────────────────

    def lookup(self, name: str, st: State) -> Value:
        if name in st.env:
            return st.env[name]
        func = self.frame.func
        if func is not None and name in func.scope:
            return func.scope[name]
        if name in self.frame.module.env:
            return self.frame.module.env[name]
        if name == "__file__":
            return known(f"{lib.HERE}/{self.file}")
        if name == "__name__":
            return known("__main__" if self.script else self.frame.module.name)
        if hasattr(builtins, name):
            return (Unknown(name),)
        return (Unknown("web.request"),) if name in ("request", "req") else NOTHING

    def path_text(self) -> Value:
        """`request.path`: en una ruta fija siempre vale lo mismo, así que nadie de fuera la controla."""
        if self.route is None:
            return self.typed(self.outside("web", "request.path"))
        fixed = "<" not in self.route and "{" not in self.route
        if fixed:
            return known(self.route)
        dirt = self.outside("web", "request.path")
        said = self.says(dirt)
        return known(lib.re.sub(r"<[^>]*>|\{[^}]*\}", lambda _m: said.value, self.route), said.dirt)

