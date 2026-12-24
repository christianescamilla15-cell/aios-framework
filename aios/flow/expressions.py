"""Cuánto vale cada expresión. Con datos concretos se calcula; con lo desconocido se conserva de dónde vino."""

from __future__ import annotations

import ast
import itertools
import operator
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Optional

from . import library as lib
from .values import (CONDITION, NOTHING, NUMBER, PLACE, Bound, Class, DictCell, Dirt, Func, Hostile, Known, ListCell, Module,
                     ObjCell, Opaque, Ref, State, Stop, Unknown, Value, dirt_of, first_dirt, hashable, join, known, slot,
                     strongest)

if TYPE_CHECKING:
    from .walker import Walker

MAX_COMBINATIONS = 36

_BINARY: dict[type, Callable[[Any, Any], Any]] = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.BitOr: operator.or_, ast.BitAnd: operator.and_,
    ast.BitXor: operator.xor, ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.Pow: operator.pow,
}
_COMPARE: dict[type, Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
    ast.GtE: operator.ge, ast.Is: lambda a, b: a is b or a == b, ast.IsNot: lambda a, b: not (a is b or a == b),
    ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
}


def too_big(op: ast.operator, a: Any, b: Any) -> bool:
    """El código que se analiza puede pedir cuentas enormes a propósito; ésas no se hacen."""
    numbers = [abs(x) for x in (a, b) if isinstance(x, (int, float))]
    if isinstance(op, (ast.Pow, ast.LShift)):
        return any(n > 64 for n in numbers)
    if isinstance(op, ast.Mult) and any(isinstance(x, (str, bytes, tuple)) for x in (a, b)):
        return any(n > lib.MAX_TEXT for n in numbers)
    return any(n > 1e30 for n in numbers)


class Expressions:
    """Se mezcla con `Walker`, que pone el estado y las cuentas del recorrido."""

    def ev(self: "Walker", node: ast.expr, st: State) -> Value:
        self.tick()
        if hasattr(node, "lineno"):
            self.line = node.lineno
        return getattr(self, f"ev_{type(node).__name__}", self.ev_other)(node, st)

    def ev_other(self, _node: ast.expr, _st: State) -> Value:
        return NOTHING

    def ev_Constant(self, node: ast.Constant, _st: State) -> Value:
        return known(node.value)

    def ev_Name(self: "Walker", node: ast.Name, st: State) -> Value:
        return self.lookup(node.id, st)

    def ev_NamedExpr(self: "Walker", node: ast.NamedExpr, st: State) -> Value:
        value = self.mark(self.ev(node.value, st), node.lineno)
        self.assign(node.target, value, st)
        return value

    def ev_Await(self: "Walker", node: ast.Await, st: State) -> Value:
        return self.ev(node.value, st)

    def ev_Yield(self: "Walker", node: ast.Yield, st: State) -> Value:
        self.frame.yields.append(self.ev(node.value, st) if node.value else known(None))
        return NOTHING

    def ev_YieldFrom(self: "Walker", node: ast.YieldFrom, st: State) -> Value:
        items, _ = self.elements(self.ev(node.value, st), st)
        self.frame.yields.extend(items)
        return NOTHING

    def ev_Lambda(self: "Walker", node: ast.Lambda, st: State) -> Value:
        scope = {**(self.frame.func.scope if self.frame.func else {}), **st.env}
        return (Func(node, self.frame.module, scope),)

    def ev_IfExp(self: "Walker", node: ast.IfExp, st: State) -> Value:
        yes, no = self.decide(node.test, st)
        return join(self.ev(node.body, yes) if yes else None, self.ev(node.orelse, no) if no else None)

    def ev_BoolOp(self: "Walker", node: ast.BoolOp, st: State) -> Value:
        stops_on = isinstance(node.op, ast.Or)
        out: list[Value] = []
        for part in node.values:
            value = self.ev(part, st)
            truth = self.truth(value, st)
            if truth is not (not stops_on) or part is node.values[-1]:
                kept = tuple(a for a in value if self._truth(a, st) is not (not stops_on))
                out.append(value if part is node.values[-1] else kept)
            if truth is stops_on:
                break
        return join(*out)

    def ev_UnaryOp(self: "Walker", node: ast.UnaryOp, st: State) -> Value:
        value = self.ev(node.operand, st)
        if isinstance(node.op, ast.Not):
            truth = self.truth(value, st)
            return known(not truth) if truth is not None else (Unknown(CONDITION, first_dirt([value])),)
        if isinstance(node.op, ast.Invert) and any(isinstance(a, Unknown) and a.name == CONDITION for a in value):
            return value
        fn = {ast.USub: operator.neg, ast.UAdd: operator.pos, ast.Invert: operator.invert}[type(node.op)]
        return self.compute(fn, [value], {}, st)

    def ev_BinOp(self: "Walker", node: ast.BinOp, st: State) -> Value:
        return self.binary(node.op, self.ev(node.left, st), self.ev(node.right, st), st)

    def binary(self: "Walker", op: ast.operator, left: Value, right: Value, st: State) -> Value:
        out, broke = [], False
        for a, b in itertools.islice(itertools.product(left, right), MAX_COMBINATIONS):
            try:
                out.append(self._binary(op, a, b, st))
            except Stop:
                broke = True
        if not out:
            raise Stop
        if broke:
            self.maybe(st)
        return join(*out)

    def _binary(self: "Walker", op: ast.operator, a: Any, b: Any, st: State) -> Value:
        dirt = first_dirt([(a,), (b,)])
        if isinstance(op, ast.Mod) and isinstance(a, Known) and isinstance(a.value, (str, bytes)):
            return self.percent(a, b, st)
        if isinstance(op, ast.Add) and (_is_text(a) or _is_text(b)):
            as_bytes = any(isinstance(x, Known) and isinstance(x.value, bytes) for x in (a, b))
            if any(isinstance(x, Known) and not isinstance(x.value, (str, bytes)) for x in (a, b)):
                raise Stop                      # sumar texto y número falla en Python también
            x, y = (self.text(v, st, as_bytes).value for v in (a, b))
            if type(x) is not type(y):
                raise Stop
            return known(x + y, _part(dirt))
        if isinstance(op, ast.Add) and isinstance(a, Ref) and isinstance(b, Ref):
            first, one = self.elements((a,), st)
            second, two = self.elements((b,), st)
            return self.new(ListCell((*first, *second) if one and two else (),
                                     None if one and two else join(*first, *second)), st)
        if isinstance(op, ast.Div) and isinstance(a, Known) and isinstance(a.value, PurePosixPath):
            return known(a.value / str(self.text(b, st).value), _part(dirt))
        if isinstance(a, Known) and isinstance(b, Known):
            if too_big(op, a.value, b.value):
                return (Unknown("", dirt),)
            return self.compute(_BINARY.get(type(op), operator.matmul), [(a,), (b,)], {}, st)
        if isinstance(op, ast.Mult) and dirt is None:
            for each in (a, b):                 # `"?, " * len(ids)` o `["?"] * len(ids)`: cuántas veces, no se sabe
                if _is_text(each) and isinstance(each, Known):
                    return (each,)
                if isinstance(each, Ref) and isinstance(content := self.cell(each, st), ListCell):
                    return self.new(ListCell((), join(*content.items, content.rest), content.kind), st)
        if isinstance(op, (ast.BitAnd, ast.BitOr)) and any(isinstance(x, Unknown) and x.name == CONDITION for x in (a, b)):
            return (Unknown(CONDITION, dirt),)  # `(tabla.a == x) | (tabla.b == y)`
        return NUMBER if NUMBER[0] in (a, b) and dirt is None else (Unknown("", dirt),)

    def percent(self: "Walker", template: Known, args: Any, st: State) -> Value:
        """`"… %s" % valores`"""
        dirt = first_dirt([(template,), (args,)])
        given: Any
        if isinstance(args, Ref) and isinstance(content := self.cell(args, st), DictCell):
            parts = {k: self.pick(v, st) for k, v in content.items}
            dirt = dirt or first_dirt(v for _, v in content.items)
            given = {k: self.bare(p, st) for k, p in parts.items()}
        elif isinstance(args, Ref) and isinstance(content, ListCell) and content.kind == "tuple":
            dirt = dirt or first_dirt(content.items)
            given = tuple(self.bare(self.pick(v, st), st) for v in content.items)
        else:
            given = self.bare(args, st)
        if isinstance(template.value, bytes):
            given = tuple(str(g).encode() for g in (given if isinstance(given, tuple) else (given,)))
        if lib.re.search(rb"\d{4,}" if isinstance(template.value, bytes) else r"%[^%]*\d{4,}", template.value):
            return (Unknown("", dirt),)
        try:
            return known(template.value % given, _part(dirt))
        except (TypeError, ValueError, KeyError) as error:
            if any(isinstance(a, Unknown) and a.dirt is None for a in (args,)):
                return (Unknown("", dirt),)
            raise Stop from error

    def ev_JoinedStr(self: "Walker", node: ast.JoinedStr, st: State) -> Value:
        out: Value = known("")
        for piece in node.values:
            if isinstance(piece, ast.FormattedValue):
                value = self.ev(piece.value, st)
                part = join(*(self.formatted(alt, piece, st) for alt in value))
            else:
                part = self.ev(piece, st)
            out = self.binary(ast.Add(), out, part, st)
        return out

    def formatted(self: "Walker", alt: Any, piece: ast.FormattedValue, st: State) -> Value:
        if piece.conversion == ord("r") or piece.conversion == ord("a"):
            return self.compute(repr, [(alt,)], {}, st)
        if piece.format_spec is None or piece.conversion == ord("s"):
            return (self.text(alt, st),)
        spec = self.ev(piece.format_spec, st)
        if isinstance(alt, Known) and len(spec) == 1 and isinstance(spec[0], Known) and not lib.re.search(
                r"\d{4,}", str(spec[0].value)):
            return self.compute(format, [(alt,), spec], {}, st)
        return (self.text(alt, st),)

    # ── Texto y objetos de Python ─────────────────────────────────────────────────────────────────────

    def text(self: "Walker", alt: Any, st: State, as_bytes: bool = False) -> Known:
        """El texto que saldría al meter este valor en una cadena."""
        dirt = dirt_of(alt)
        if isinstance(alt, Known):
            if as_bytes and isinstance(alt.value, bytes):
                return alt
            return Known(str(alt.value), dirt)
        if isinstance(alt, Ref):
            content = self.cell(alt, st)
            if isinstance(content, (ListCell, DictCell)):
                dirts: list[Dirt] = []
                try:
                    return Known(str(self.plain(alt, st, dirts)), _part(dirts[0]) if dirts else None)
                except Opaque:
                    return Known(PLACE)
            dirt = first_dirt(v for _, v in content.fields)
            return self.says(dirt) if dirt and content.name else Known(PLACE)
        out = self.written(alt) if dirt is not None else Known("7" if alt == NUMBER[0] else PLACE)
        return replace(out, value=out.value.encode()) if as_bytes else out

    def bare(self: "Walker", alt: Any, st: State) -> Any:
        if isinstance(alt, Known):
            return alt.value
        return self.text(alt, st).value

    def pick(self, value: Value, _st: State) -> Any:
        """Un solo valor cuando hacen falta datos concretos: primero el que viene de fuera."""
        found = first_dirt([value])
        return next((a for a in value if found is not None and dirt_of(a) == found), value[0])

    def plain(self: "Walker", alt: Any, st: State, dirts: list[Dirt], depth: int = 0) -> Any:
        """Un objeto normal de Python con el mismo contenido, para dárselo a una función de verdad."""
        if isinstance(alt, Hostile) or isinstance(alt, Unknown) and alt.dirt is not None:
            alt = self.written(alt)
        if (dirt := dirt_of(alt)) is not None:
            dirts.append(dirt)
        if isinstance(alt, Known):
            return alt.value
        if isinstance(alt, Ref) and depth < 5:
            content = self.cell(alt, st)
            if isinstance(content, ListCell) and content.rest is None:
                items = [self.plain(self.pick(v, st), st, dirts, depth + 1) for v in content.items]
                return tuple(items) if content.kind == "tuple" else set(items) if content.kind == "set" and all(
                    map(hashable, items)) else items
            if isinstance(content, DictCell) and content.rest is None:
                return {k: self.plain(self.pick(v, st), st, dirts, depth + 1) for k, v in content.items}
        raise Opaque

    def lift(self: "Walker", value: Any, dirt: Optional[Dirt], st: State, depth: int = 0) -> Value:
        """Lo contrario: el resultado de una función de verdad, como valor del recorrido."""
        if isinstance(value, (list, tuple, set, frozenset)) and type(value) in (list, tuple, set, frozenset):
            if len(value) > lib.MAX_TEXT or depth > 5:
                return (Unknown("", dirt),)
            kind = "tuple" if isinstance(value, tuple) else "set" if isinstance(value, (set, frozenset)) else "list"
            return self.new(ListCell(tuple(self.lift(v, dirt, st, depth + 1) for v in value), None, kind), st)
        if isinstance(value, dict) and depth <= 5:
            return self.new(DictCell(tuple((k, self.lift(v, dirt, st, depth + 1)) for k, v in value.items())), st)
        if isinstance(value, (str, bytes)) and len(value) > lib.MAX_TEXT:
            return (Unknown("", dirt),)
        return known(value, dirt)

    def compute(self: "Walker", fn: Callable[..., Any], args: list[Value], kwargs: dict[str, Value], st: State,
                keep_free: bool = False) -> Value:
        """Llama a una función pura de verdad con cada combinación de valores posibles."""
        names = list(kwargs)
        out: list[Value] = []
        broke: Optional[Dirt] = None
        failed = False
        for combo in itertools.islice(itertools.product(*args, *kwargs.values()), MAX_COMBINATIONS):
            dirts: list[Dirt] = []
            try:
                plain = [self.plain(a, st, dirts) for a in combo]
                dirt = strongest(dirts)
                result = fn(*plain[:len(args)], **dict(zip(names, plain[len(args):])))
                out.append(self.lift(result, dirt if keep_free else _part(dirt), st))
            except Opaque:
                out.append((Unknown("", first_dirt([(a,) for a in combo])),))
            except Exception:                   # noqa: BLE001 · la función falló, igual que fallaría en el programa
                failed = True
                broke = broke or next(iter(dirts), None)
        self.blame(broke, "falló")
        if self.free and broke is not None:     # con otro texto sí habría funcionado
            out.append((Unknown("", broke),))
        if not out:
            raise Stop
        if failed:
            self.maybe(st)
        return join(*out)

    # ── Comparar ──────────────────────────────────────────────────────────────────────────────────────

    def ev_Compare(self: "Walker", node: ast.Compare, st: State) -> Value:
        left = self.ev(node.left, st)
        out: Value = NOTHING
        for op, comparator in zip(node.ops, node.comparators):
            right = self.ev(comparator, st)
            out = self.compare(op, left, right, st)
            if self.truth(out, st) is False:
                return out
            left = right
        return out

    def compare(self: "Walker", op: ast.cmpop, left: Value, right: Value, st: State) -> Value:
        return join(*(self._compare(op, a, b, st) for a, b in
                      itertools.islice(itertools.product(left, right), MAX_COMBINATIONS)))

    def _compare(self: "Walker", op: ast.cmpop, a: Any, b: Any, st: State) -> Value:
        if isinstance(a, Hostile) and (isinstance(b, Ref) or isinstance(b, Known) and isinstance(b.value, str)):
            a = self.written(a)                 # comparado con un texto, se porta como texto
        if isinstance(b, Hostile) and isinstance(a, Known) and isinstance(a.value, str) and not a.value.isidentifier():
            b = self.written(b)                 # `";" in dato` revisa un texto; `"nombre" in dato`, un diccionario
        dirt = first_dirt([(a,), (b,)])
        self.learn(a, b)
        negated = isinstance(op, (ast.NotIn, ast.IsNot, ast.NotEq))
        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(b, Ref):
            self._expect(b, a, st)
            found = self._contains(b, a, st)
            return known(found is not negated, dirt) if found is not None else (Unknown(CONDITION, dirt),)
        if isinstance(a, Known) and isinstance(b, Known):
            if dirt is not None and dirt.guess and (a.value in (None, True, False) or b.value in (None, True, False)):
                return (Unknown(CONDITION, dirt),)     # `revisa(dato) is None`: no se sabe qué devuelve
            try:
                return known(bool(_COMPARE[type(op)](a.value, b.value)), dirt)
            except TypeError as error:
                raise Stop from error
        if (same := self._stands_for(op, a, b)) is not None:
            return known(same is not negated, dirt)
        nothing = [x for x in (a, b) if isinstance(x, Known) and x.value is None]
        solid = [x for x in (a, b) if isinstance(x, (Ref, Func, Class, Module, Bound))]
        if nothing and solid and isinstance(op, (ast.Is, ast.Eq, ast.IsNot, ast.NotEq)):
            return known(negated)
        return (Unknown(CONDITION, dirt),)

    def _stands_for(self: "Walker", op: ast.cmpop, a: Any, b: Any) -> Optional[bool]:
        """Comparado con algo que sólo se sabe al correr: una clave, una lista de la configuración. Quien usa bien el
        programa trae ese valor, que aquí se representa con `PLACE`; quien ataca no lo adivina."""
        if self.free or not isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
            return None
        for sent, other in ((a, b), (b, a)):
            if isinstance(other, Unknown) and other.dirt is None and isinstance(sent, (Known, Hostile)) and (
                    d := dirt_of(sent)) is not None and d.sent and not d.guess:
                text = str(self.written(sent).value if isinstance(sent, Hostile) else sent.value)
                place = "7" if other == NUMBER[0] else PLACE
                self.ask(d, place, f"https://{place}/", f"abcd@{place}", f"abcd.{place}")
                return place in text if other is a and isinstance(op, (ast.In, ast.NotIn)) else text == place
        return None

    def _contains(self: "Walker", container: Ref, needle: Any, st: State) -> Optional[bool]:
        content = self.cell(container, st)
        if isinstance(content, DictCell):
            if isinstance(needle, Known) and any(k == needle.value for k, _ in content.items):
                return True
            return False if isinstance(needle, Known) and content.rest is None else None
        if not isinstance(content, ListCell) or not isinstance(needle, Known):
            return None
        alts = [alt for item in content.items for alt in item]
        if any(isinstance(x, Known) and type(x.value) is type(needle.value) and x.value == needle.value for x in alts):
            return True if all(len(item) == 1 for item in content.items) else None
        return False if content.rest is None and all(isinstance(x, Known) for x in alts) else None

    def learn(self: "Walker", a: Any, b: Any) -> None:
        """Con qué compara el código lo que llega. Un ataque pegado a uno de estos textos puede pasar la revisión."""
        for dirty, fixed in ((a, b), (b, a)):
            if dirt_of(dirty) is not None and isinstance(fixed, Known) and fixed.dirt is None:
                word = fixed.value.decode("latin-1") if isinstance(fixed.value, bytes) else fixed.value
                if isinstance(word, str) and 0 < len(word) <= 80:
                    self.words.setdefault(word)
                    self.ask(dirt_of(dirty), *_as_sent(word))
                elif isinstance(word, int) and not isinstance(word, bool) and abs(word) < 10**9:
                    # `int(dato) > 5` o `len(dato) == 5`
                    self.ask(dirt_of(dirty), str(word), str(word + 1), str(word - 1), "1" * word if word <= 60 else None)

    def _expect(self: "Walker", options: Ref, needle: Any, st: State) -> None:
        """`dato in ("asc", "desc")` y `TABLA[dato]`: lo que el código espera en esa entrada."""
        content = self.cell(options, st)
        if dirt_of(needle) is None or not isinstance(content, (ListCell, DictCell)):
            return
        named = [k for k, _ in content.items] if isinstance(content, DictCell) else [
            a.value for item in content.items for a in item if isinstance(a, Known)]
        self.ask(dirt_of(needle), *(text for n in named[:8] if isinstance(n, (str, int)) for text in _as_sent(str(n))))
        self.blame(dirt_of(needle), getattr(needle, "value", None) in named)

    # ── Colecciones ───────────────────────────────────────────────────────────────────────────────────

    def ev_List(self: "Walker", node: ast.List | ast.Tuple | ast.Set, st: State) -> Value:
        kind = type(node).__name__.lower()
        items: list[Value] = []
        rest: Optional[Value] = None
        for each in node.elts:
            if isinstance(each, ast.Starred):
                inner, exact = self.elements(self.ev(each.value, st), st)
                items += inner if exact else []
                rest = rest if exact else join(rest, *inner)
            else:
                items.append(self.ev(each, st))
        return self.new(ListCell(tuple(items), rest, kind), st)

    ev_Tuple = ev_Set = ev_List

    def ev_Dict(self: "Walker", node: ast.Dict, st: State) -> Value:
        content = DictCell()
        for key_node, value_node in zip(node.keys, node.values):
            value = self.ev(value_node, st)
            if key_node is None:                # {**otro}
                for alt in value:
                    other = self.cell(alt, st) if isinstance(alt, Ref) else None
                    if isinstance(other, DictCell):
                        for k, v in other.items:
                            content = content.with_item(k, v)
                        content = replace(content, rest=join(content.rest, other.rest) if other.rest else content.rest)
                    else:
                        content = replace(content, rest=join(content.rest, (alt,)))
                continue
            key = self.ev(key_node, st)
            if isinstance(key_node, ast.Constant):
                self.secret(str(key_node.value), value)
            if len(key) == 1 and isinstance(key[0], Known) and hashable(key[0].value):
                content = content.with_item(key[0].value, value)
            else:
                content = replace(content, rest=join(content.rest, value))
        return self.new(content, st)

    def _comprehension(self: "Walker", node: Any, make: Callable[[State], Value], st: State,
                       over: Optional[Value] = None) -> tuple[list[Value], bool]:
        out: list[Value] = []
        exact = True
        before = dict(st.env)

        def level(depth: int, here: State) -> None:
            nonlocal exact
            if depth == len(node.generators):
                out.append(make(here))
                return
            gen = node.generators[depth]
            source = over if over is not None and depth == 0 else self.ev(gen.iter, here)
            items, known_items = self.few(*self.elements(source, here))
            if not known_items:
                exact = False
                items = [join(*items)] if items else []
            for item in items:
                self.assign(gen.target, item, here)
                on: Optional[State] = here
                for test in gen.ifs:
                    if on is not None:
                        yes, no = self.decide(test, on)
                        exact = exact and (yes is None or no is None)
                        on = yes
                if on is not None:
                    level(depth + 1, on)

        level(0, st)
        st.env = before
        return out, exact

    def ev_ListComp(self: "Walker", node: ast.ListComp | ast.SetComp | ast.GeneratorExp, st: State) -> Value:
        kind = "set" if isinstance(node, ast.SetComp) else "list"
        out = []
        for alt in self.ev(node.generators[0].iter, st):        # lo que puede ser varias cosas se recorre una por una
            items, exact = self._comprehension(node, lambda here: self.ev(node.elt, here), st, (alt,))
            out.append(self.new(ListCell(tuple(items), None, kind) if exact
                                else ListCell((), join(*items) if items else None, kind), st))
        return join(*out)

    ev_SetComp = ev_GeneratorExp = ev_ListComp

    def ev_DictComp(self: "Walker", node: ast.DictComp, st: State) -> Value:
        keys: list[Value] = []

        def make(here: State) -> Value:
            keys.append(self.ev(node.key, here))
            return self.ev(node.value, here)

        values, exact = self._comprehension(node, make, st)
        content = DictCell()
        for key, value in zip(keys, values):
            if exact and len(key) == 1 and isinstance(key[0], Known) and hashable(key[0].value):
                content = content.with_item(key[0].value, value)
            else:
                content = replace(content, rest=join(content.rest, value))
        return self.new(content, st)

    def elements(self: "Walker", value: Value, st: State) -> tuple[list[Value], bool]:
        """Lo que se obtiene al recorrer un valor, y si se sabe exactamente cuántos y en qué orden."""
        if len(value) == 1:
            return self._elements(value[0], st)
        items = [item for alt in value for item in self._elements(alt, st)[0]]
        return ([join(*items)] if items else []), False

    def _elements(self: "Walker", alt: Any, st: State) -> tuple[list[Value], bool]:
        if isinstance(alt, Known):
            if isinstance(alt.value, (str, bytes, tuple, frozenset)):
                return [known(x, _part(alt.dirt)) for x in alt.value], not (self.free and alt.dirt is not None)
            raise Stop
        if isinstance(alt, Ref):
            content = self.cell(alt, st)
            if isinstance(content, ListCell):
                return [*content.items, *([content.rest] if content.rest else [])], content.rest is None
            if isinstance(content, DictCell):
                keys = [known(k) for k, _ in content.items]
                return keys + ([NOTHING] if content.rest else []), content.rest is None
            return [NOTHING], False
        if isinstance(alt, Hostile):
            if alt.dirt.input == self.aim:      # lo que se ataca es un texto: se recorre letra por letra
                return self._elements(self.written(alt), st)
            return [self.inside(alt, "[]")], (self.aim or "").startswith(f"{alt.dirt.input}[]")
        if isinstance(alt, Unknown) and alt.dirt is not None:
            return [(alt,)], False
        return [NOTHING], False

    def ev_Subscript(self: "Walker", node: ast.Subscript, st: State) -> Value:
        owner = self.ev(node.value, st)
        if isinstance(node.slice, ast.Slice):
            bounds = [self.ev(b, st) if b is not None else known(None)
                      for b in (node.slice.lower, node.slice.upper, node.slice.step)]
            return join(*(self._slice(alt, bounds, st) for alt in owner))
        index = self.ev(node.slice, st)
        out = []
        for alt, key in itertools.islice(itertools.product(owner, index), MAX_COMBINATIONS):
            try:
                out.append(self._item(alt, key, st))
            except Stop:
                self.maybe(st)
        if not out:
            raise Stop
        return join(*out)

    def inside(self: "Walker", owner: Hostile, key: str) -> Value:
        """Uno de los datos de un formulario o de un JSON. Cada uno es una entrada distinta."""
        dirt = self.aimed(owner.dirt.at(key))
        self.opened.add(owner.dirt.input)
        if owner.kind == "map":
            return self.typed(dirt)
        self.says(dirt)
        return (replace(owner, dirt=dirt),)

    def _slice(self: "Walker", alt: Any, bounds: list[Value], st: State) -> Value:
        fixed = [b[0].value if len(b) == 1 and isinstance(b[0], Known) and isinstance(b[0].value, (int, type(None)))
                 else Opaque for b in bounds]
        if Opaque not in fixed:
            cut = slice(*fixed)
            if isinstance(alt, Hostile) and alt.kind != "file":
                alt = self.written(alt)
            if isinstance(alt, Known) and isinstance(alt.value, (str, bytes, tuple)):
                return known(alt.value[cut], _part(alt.dirt))
            if isinstance(alt, Ref) and isinstance(content := self.cell(alt, st), ListCell) and content.rest is None:
                return self.new(ListCell(content.items[cut], None, content.kind), st)
        return (alt,) if isinstance(alt, (Known, Ref)) else (Unknown("", dirt_of(alt)),)

    def _item(self: "Walker", alt: Any, key: Any, st: State) -> Value:
        if isinstance(alt, Known):
            if not isinstance(key, Known):
                return known(alt.value, _part(alt.dirt)) if isinstance(alt.value, (str, bytes)) else (Unknown("", alt.dirt),)
            if self.free and alt.dirt is not None:
                return known(alt.value, _part(alt.dirt)) if isinstance(alt.value, (str, bytes)) else (Unknown("", alt.dirt),)
            try:
                return self.lift(alt.value[key.value], _part(alt.dirt), st)
            except (IndexError, KeyError, TypeError) as error:
                self.blame(alt.dirt, "falta")
                raise Stop from error
        if isinstance(alt, Ref):
            return self._item_of(alt, key, st)
        if isinstance(alt, Hostile):
            return self.inside(alt, slot(key))
        if isinstance(alt, Unknown) and alt.name in lib.REQUESTS:
            return self.typed(self.outside("web", "request").at(slot(key)))
        self.maybe(st)
        return (Unknown("" if alt.__class__ is not Unknown or not alt.name else f"{alt.name}[]", dirt_of(alt)),)

    def _item_of(self: "Walker", ref: Ref, key: Any, st: State) -> Value:
        content = self.cell(ref, st)
        if isinstance(content, ListCell):
            if isinstance(key, Known) and isinstance(key.value, int):
                if -len(content.items) <= key.value < len(content.items) and content.rest is None:
                    return content.items[key.value]
                if content.rest is None and not (self.free and first_dirt(content.items)):
                    self.blame(first_dirt(content.items), "falta")      # `"abcd".split("/")[2]` no existe; con otro texto, sí
                    raise Stop
                if content.rest and not self.free and len(content.rest) == 1 and isinstance(content.rest[0], Known) and content.rest[0].dirt:
                    return self.typed(content.rest[0].dirt.at(slot(key)))       # `sys.argv[1]` no es `sys.argv[2]`
            return join(*content.items, content.rest) if content.items or content.rest else NOTHING
        if isinstance(content, DictCell):
            self._expect(ref, key, st)
            if isinstance(key, Known) and not (self.free and key.dirt is not None) and (
                    found := content.get(key.value)) is not None:
                return found
            if isinstance(key, Known) and content.rest is None and not (self.free and key.dirt is not None):
                self.blame(key.dirt, "falta")
                raise Stop
            values = [v for _, v in content.items]
            return join(*values, content.rest) if values or content.rest else NOTHING
        getter = content.cls.find("__getitem__") if content.cls else None
        if getter and isinstance(getter[0], Func):
            return self.invoke(replace(getter[0], bound=ref), [(key,)], {}, st)
        return (Unknown(f"{content.name}[]" if content.name else ""),)

    # ── Atributos ─────────────────────────────────────────────────────────────────────────────────────

    def ev_Attribute(self: "Walker", node: ast.Attribute, st: State) -> Value:
        owner = self.ev(node.value, st)
        return join(*(self.attribute(alt, node.attr, st) for alt in owner))

    def attribute(self: "Walker", alt: Any, attr: str, st: State) -> Value:
        if isinstance(alt, Module):
            if attr in alt.env:
                return alt.env[attr]
            inner = self.project.load(f"{alt.name}.{attr}", alt)
            return (inner,) if inner else (Unknown(f"{alt.name}.{attr}"),)
        if isinstance(alt, Ref):
            return self._attribute_of(alt, attr, st)
        if isinstance(alt, Class):
            found = alt.find(attr)
            if found and isinstance(found[0], Func) and _is(found[0], "classmethod"):
                return (replace(found[0], bound=alt),)
            return found or (Unknown(f"{alt.name}.{attr}"),)
        if isinstance(alt, Hostile):
            if alt.kind == "file":
                return self.typed(alt.dirt) if attr in ("filename", "content_type", "name") else (Bound(alt, attr),)
            return (Bound(alt, attr),) if attr in _OBJECT_METHODS or attr in lib.TEXT_METHODS else self.inside(alt, f".{attr}")
        if isinstance(alt, Known):
            return self._attribute_known(alt, attr, st)
        if isinstance(alt, Unknown):
            return self._attribute_outside(alt, attr)
        return NOTHING

    def _attribute_of(self: "Walker", ref: Ref, attr: str, st: State) -> Value:
        content = self.cell(ref, st)
        if not isinstance(content, ObjCell):
            return (Bound(ref, attr),)
        if (value := content.get(attr)) is not None:
            return value
        found = content.cls.find(attr) if content.cls else None
        if found is None:
            return (Bound(ref, attr),) if content.name else (Unknown(f"?.{attr}"),)
        out: list[Any] = []
        for each in found:
            if not isinstance(each, Func) or _is(each, "staticmethod"):
                out.append(each)
            elif _is(each, "property") or _is(each, "functools.cached_property"):
                out.extend(self.invoke(replace(each, bound=ref), [], {}, st))
            else:
                out.append(replace(each, bound=content.cls if _is(each, "classmethod") else ref))
        return tuple(out)

    def _attribute_known(self: "Walker", alt: Known, attr: str, st: State) -> Value:
        value = alt.value
        if isinstance(value, PurePosixPath) and attr in lib.PATH_ATTRS or attr in lib.URL_ATTRS and hasattr(value, "netloc"):
            try:
                found = getattr(value, attr)
            except ValueError as error:         # un puerto que no es número
                raise Stop from error
            return self.lift(tuple(found) if attr == "parents" else found, _part(alt.dirt), st)
        if value is None:
            if self.free:
                return NOTHING
            raise Stop
        return (Bound(alt, attr),)

    def _attribute_outside(self: "Walker", alt: Unknown, attr: str) -> Value:
        name = f"{alt.name or '?'}.{attr}"
        if alt.name in lib.REQUESTS:
            label = f"request.{attr}()" if attr.startswith(("get_", "build_")) else f"request.{attr}"
            if attr in ("path", "path_info"):
                return self.path_text()
            if attr in lib.REQUEST_MAPS:
                return (Hostile(self.outside("web", label), "map"),)
            if attr in lib.REQUEST_JSON:
                return (Hostile(self.outside("web", label)),)
            if attr in lib.REQUEST_TEXTS:
                return self.typed(self.outside("web", label))
            if attr in lib.REQUEST_BYTES:
                said = self.says(self.outside("web", label))
                return known(said.value.encode(), said.dirt)
            if attr == "stream":
                return (Unknown(name, self.outside("web", label)),)
        if name in lib.CONSTANTS:
            return known(lib.CONSTANTS[name])
        if name in lib.LOCAL_LISTS:
            return self.local_list(name)
        return (Unknown(name, alt.dirt),)

    def local_list(self: "Walker", name: str) -> Value:
        """`sys.argv`: lo que escribe quien corre el programa."""
        dirt = self.outside("local", name)
        first = (known("programa"),) if name == "sys.argv" else ()
        ref = next(self._cells)
        self.project.cells[ref] = ListCell(first, self.typed(dirt))
        return (Ref(ref),)


_OBJECT_METHODS = {"get", "getlist", "get_all", "getall", "keys", "values", "items", "to_dict", "pop", "copy", "decode", "read",
                   "update", "setdefault", "append", "extend", "dict", "model_dump", "json"}


_HOST = re.compile(r"[\w-]+(\.[\w-]+)+")


def _as_sent(word: str) -> tuple[str, ...]:
    """Lo que hay que mandar para que el código vea esa palabra. Si parece un servidor, quizá la saca de una dirección:
    `urlsplit(destino).hostname == "tienda.example"`."""
    return (word, f"https://{word}") if _HOST.fullmatch(word) else (word,)


def _part(dirt: Optional[Dirt]) -> Optional[Dirt]:
    """Tras una cuenta, el texto ya no es exactamente el que escribió quien está afuera."""
    return replace(dirt, free=False) if dirt is not None and dirt.free else dirt


def _is_text(alt: Any) -> bool:
    return isinstance(alt, Known) and isinstance(alt.value, (str, bytes)) or isinstance(alt, Hostile)


def _is(func: Func, decorator: str) -> bool:
    return any(name == decorator for name, _ in func.decorators)
