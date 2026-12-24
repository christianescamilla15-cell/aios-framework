"""Qué pasa al llamar algo: una función del propio código se recorre por dentro; una de biblioteca se calcula, se
reconoce como origen o destino, o se deja como desconocida."""

from __future__ import annotations

import ast
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Optional

from . import library as lib
from .samples import example
from .values import (CONDITION, NONE, NOTHING, NUMBER, PLACE, Bound, Class, DictCell, Dirt, Func, Hostile, Known, ListCell, Module,
                     ObjCell, Ref, State, Stop, Unknown, Value, alike, dirt_of, first_dirt, hashable, join, join_states,
                     known, slot, strongest)

if TYPE_CHECKING:
    from .walker import Walker

Kwargs = dict[str, Value]

# Funciones que consultan, guardan o avisan: lo que devuelven no es el texto que recibieron.
_LOOKUPS = re.compile(r"(?i)^_*(get|find|query|filter|fetch|load|select|exist|check|valid|verif|is_|is[A-Z]|has|count|create|"
                      r"save|insert|update|delete|remove|send|log|info|debug|warn|error|exception|critical|print|write|exec|"
                      r"commit|add|put|post|patch|set|append|register|connect|run|call|start|stop|open|close|read|search|"
                      r"lookup|auth|login|notify|publish|enqueue|render|json|dump|first|all|one|scalar|flash|url_for)")
_JUDGES = re.compile(r"(?i)^_*(check|valid|verif|is_|is[A-Z]|has_|allow|permit|safe|ensure|assert)")
_COMPARED = {"startswith", "endswith", "find", "index", "rfind", "rindex", "partition", "rpartition", "count",
             "removeprefix", "removesuffix"}
_CONFIGS = {f"configparser.{c}" for c in ("ConfigParser", "RawConfigParser", "SafeConfigParser")}
_BUFFERS = {"io.StringIO", "io.BytesIO", "StringIO.StringIO"}
_PARSER_MAKERS = {"xml.sax.make_parser", "lxml.etree.XMLParser", "xml.sax.expatreader.create_parser"}
_MODELS = _CONFIGS | _BUFFERS | _PARSER_MAKERS | {"string.Template"}
_XML_READERS = {f"{m}.{f}" for m, fs in {
    "xml.dom.minidom": ("parse", "parseString"), "xml.sax": ("parse", "parseString"),
    "xml.dom.pulldom": ("parse", "parseString"), "xml.etree.ElementTree": ("parse", "fromstring", "XML", "iterparse"),
    "lxml.etree": ("parse", "fromstring", "XML", "iterparse")}.items() for f in fs}


class Calls:
    """Se mezcla con `Walker`."""

    def ev_Call(self: "Walker", node: ast.Call, st: State) -> Value:
        callee = self.ev(node.func, st)
        args, kwargs = self.arguments(node, st)
        self.line = node.lineno
        out = []
        for alt in callee:
            try:
                out.append(self.call(alt, args, kwargs, node, st))
            except Stop:
                self.maybe(st)
        if not out:
            raise Stop
        return join(*out)

    def arguments(self: "Walker", node: ast.Call, st: State) -> tuple[list[Value], Kwargs]:
        args: list[Value] = []
        for each in node.args:
            if isinstance(each, ast.Starred):
                items, _ = self.elements(self.ev(each.value, st), st)
                args += items
            else:
                args.append(self.ev(each, st))
        kwargs: Kwargs = {}
        for pair in node.keywords:
            value = self.ev(pair.value, st)
            if pair.arg is not None:
                self.secret(pair.arg, value)
                kwargs[pair.arg] = value
                continue
            for alt in value:
                content = self.cell(alt, st) if isinstance(alt, Ref) else None
                if isinstance(content, DictCell):
                    kwargs |= {k: v for k, v in content.items if isinstance(k, str)}
                    kwargs |= {"**": join(kwargs.get("**"), content.rest)} if content.rest else {}
                else:
                    kwargs["**"] = join(kwargs.get("**"), (alt,))
        return args, kwargs

    def call(self: "Walker", alt: Any, args: list[Value], kwargs: Kwargs, node: ast.Call, st: State) -> Value:
        if isinstance(alt, Func):
            return self.invoke(alt, args, kwargs, st)
        if isinstance(alt, Class):
            return self.create(alt, args, kwargs, st)
        if isinstance(alt, Bound):
            return self._method(alt.owner, alt.attr, args, kwargs, node, st)
        if isinstance(alt, Unknown):
            return self.external(alt, args, kwargs, node, st)
        return (alt,) if dirt_of(alt) is not None else NOTHING

    # ── Código propio ─────────────────────────────────────────────────────────────────────────────────

    def invoke(self: "Walker", func: Func, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        from .walker import MAX_DEPTH, TIRED, Frame

        dirt = first_dirt([*args, *kwargs.values()])
        nested = sum(f.func is not None and f.func.node is func.node for f in self.frames)
        if len(self.frames) > MAX_DEPTH or nested > (0 if self.steps > 4 * TIRED else 2):
            return (Unknown("", dirt),)
        same = (id(func.node), *(tuple(map(alike, v)) for v in args), *((k, *map(alike, v)) for k, v in kwargs.items()))
        if self.steps > TIRED:                  # lo ya recorrido se reutiliza en vez de volver a entrar
            again = self.walked.get(same) or (self.project.inert.get(id(func.node)) if dirt is None else None)
            if again is not None:
                for cell, content in again[1].items():
                    st.heap.setdefault(cell, content)
                return again[0]
        before, held = (self.sources, len(self.hits)), dict(st.heap)
        frame = Frame(func, func.module)
        line, trys, loops = self.line, self.trys, self.loops
        self.frames.append(frame)
        self.trys, self.loops = [], []
        try:
            inner = State(self.bind(func, args, kwargs, st), st.heap)
            if isinstance(func.node, ast.Lambda):
                return self.ev(func.node.body, inner)
            end = self.block(func.node.body, inner)
        finally:
            self.frames.pop()
            self.line, self.trys, self.loops = line, trys, loops
        if frame.raised:
            self.maybe(st)
        ends = [(value, state) for value, state, _ in frame.returns] + ([(NONE, end)] if end is not None else [])
        if not ends:
            raise Stop
        after = join_states(*(State({}, state.heap) for _, state in ends))
        st.heap = after.heap if after is not None else st.heap
        out = self.new(ListCell((), join(*frame.yields)), st) if frame.yields else join(*(value for value, _ in ends))
        given = self._leave(func, out, held, dirt is None and before == (self.sources, len(self.hits)), st)
        self.walked[same] = (out, given)
        return out

    def _leave(self: "Walker", func: Func, out: Value, held: dict[int, Any], quiet: bool, st: State) -> dict[int, Any]:
        """Al salir de una función se olvida lo que sólo existía adentro, y si no leyó ni alcanzó nada, se recuerda."""
        given = self.reachable([out], st)
        if len(st.heap) - len(held) > 40:
            changed = [c for k, c in st.heap.items() if k in held and held[k] is not c]
            kept = self.reachable(changed, st) | given
            st.heap = {k: c for k, c in st.heap.items() if k in held or k in kept}
        if quiet and len(given) < 200 and first_dirt([out]) is None and not any(
                self._dirty_inside(Ref(cell), st) for cell in given):
            self.project.inert.setdefault(id(func.node), (out, given))
        return given

    def bind(self: "Walker", func: Func, args: list[Value], kwargs: Kwargs, st: State) -> dict[str, Value]:
        spec = func.node.args
        given = [(func.bound,), *args] if func.bound is not None else list(args)
        names = [a.arg for a in (*spec.posonlyargs, *spec.args)]
        env: dict[str, Value] = {}
        line = getattr(func.node, "lineno", self.line)
        loose = kwargs.get("**")
        for name, value in zip(names, given):
            env[name] = self.mark(value, line)
        for name in [*names[len(given):], *(a.arg for a in spec.kwonlyargs)]:
            value = kwargs.get(name) or func.defaults.get(name)
            if loose is not None:
                value = join(value, tuple(a for alt in loose for a in self.typed_from(alt, name)))
            env[name] = self.mark(value, line) if value else NOTHING
        if spec.vararg:
            env[spec.vararg.arg] = self.new(ListCell(tuple(given[len(names):]), None, "tuple"), st)
        if spec.kwarg:
            known_names = {*names, *(a.arg for a in spec.kwonlyargs), "**"}
            env[spec.kwarg.arg] = self.new(
                DictCell(tuple((k, v) for k, v in kwargs.items() if k not in known_names), loose), st)
        return env

    def typed_from(self: "Walker", alt: Any, name: str) -> Value:
        dirt = dirt_of(alt)
        return self.typed(dirt.at(f".{name}")) if dirt is not None and dirt.sent else (alt,)

    def create(self: "Walker", cls: Class, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        if any("Enum" in name for name in cls.external_bases()):
            return self._enum(cls, args)
        value = self.new(ObjCell(cls), st)
        ref = value[0]
        init = cls.find("__init__")
        if init and isinstance(init[0], Func):
            self.invoke(replace(init[0], bound=ref), args, kwargs, st)
            return value
        content = ObjCell(cls)                  # dataclass, NamedTuple o modelo: los campos llegan en orden o por nombre
        for i, (name, annotation) in enumerate(cls.fields):
            given = args[i] if i < len(args) else kwargs.get(name) or cls.env.get(name)
            if given is None and kwargs.get("**"):
                given = tuple(a for alt in kwargs["**"] for a in self.typed_from(alt, name))
            if given is not None:
                content = content.with_field(name, NOTHING if _closed_type(annotation) else given)
        st.heap[ref.cell] = content
        return value

    def _enum(self, cls: Class, args: list[Value]) -> Value:
        """`Color(texto)` sólo acepta valores que ya existen: lo que sale es del programa."""
        members = [a.value for v in cls.env.values() for a in v if isinstance(a, Known)]
        if args and all(isinstance(a, Known) and a.value not in members for a in args[0]) and members:
            raise Stop
        return NOTHING

    # ── Métodos ───────────────────────────────────────────────────────────────────────────────────────

    def method(self: "Walker", value: Value, attr: str, args: list[Value], kwargs: Kwargs, node: Any, st: State) -> Value:
        return join(*(self._method(alt, attr, args, kwargs, node, st) for alt in value))

    def _method(self: "Walker", owner: Any, attr: str, args: list[Value], kwargs: Kwargs, node: Any, st: State) -> Value:
        if isinstance(owner, Known):
            if isinstance(owner.value, (str, bytes)):
                return self._text_method(owner, attr, args, kwargs, node, st)
            return self._known_method(owner, attr, args, kwargs, st)
        if isinstance(owner, Hostile):
            return self._hostile_method(owner, attr, args, kwargs, node, st)
        if isinstance(owner, Ref):
            content = self.cell(owner, st)
            if isinstance(content, ListCell):
                return self._list_method(owner, content, attr, [self.mark(a) for a in args], st)
            if isinstance(content, DictCell):
                return self._dict_method(owner, content, attr, [self.mark(a) for a in args], kwargs, st)
            return self._model_method(owner, content, attr, args, kwargs, node, st)
        return NOTHING

    def _text_method(self: "Walker", owner: Known, attr: str, args: list[Value], kwargs: Kwargs, node: Any,
                     st: State) -> Value:
        dirt = first_dirt([(owner,), *args, *kwargs.values()])
        if attr in _COMPARED:
            for value in args:
                for alt in value:
                    parts = self.elements((alt,), st)[0] if isinstance(alt, Ref) else [(alt,)]
                    for part in parts:
                        self.learn(owner, part[0])
        if attr == "join" and args:
            return join(*(self._join_text(owner, (alt,), st) for alt in args[0]))
        if attr in ("format", "format_map"):
            return self._format_text(owner, args, kwargs, st)
        if attr in lib.SAME_SQL:
            return (owner,)
        if attr not in lib.TEXT_METHODS and attr not in lib.BYTES_METHODS:
            return self.external(Unknown(f"?.{attr}"), args, kwargs, node, st)      # no era texto, era un objeto
        if attr in lib.WIDE and any(isinstance(a, Known) and isinstance(a.value, int) and a.value > 1000
                                    for v in args for a in v):
            return (Unknown("", dirt),)
        return self.compute(lambda text, *a, **k: getattr(text, attr)(*a, **k), [(owner,), *args], kwargs, st,
                            keep_free=attr in ("encode", "decode", "strip", "lstrip", "rstrip"))

    def _join_text(self: "Walker", glue: Known, parts: Value, st: State) -> Value:
        items, exact = self.elements(parts, st)
        out: Value = known(type(glue.value)())
        for i, item in enumerate(items if exact else items * 2):
            if i:
                out = self.binary(ast.Add(), out, (glue,), st)
            texts = tuple(alt for alt in item if not (isinstance(alt, Known) and not isinstance(alt.value, (str, bytes))))
            if not texts:
                raise Stop                      # `"".join([1])` falla en Python también
            out = self.binary(ast.Add(), out, texts, st)
        return out

    def _format_text(self: "Walker", template: Known, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        dirts: list[Dirt] = [template.dirt] if template.dirt else []

        def simple(value: Value) -> Any:
            alt = self.pick(value, st)
            if isinstance(alt, Ref) and isinstance(content := self.cell(alt, st), DictCell):
                return {k: simple(v) for k, v in content.items}
            if isinstance(alt, Ref) and isinstance(content := self.cell(alt, st), ListCell):
                return [simple(v) for v in content.items]
            if (dirt := dirt_of(alt)) is not None:
                dirts.append(dirt)
            return alt.value if isinstance(alt, Known) else self.text(alt, st).value

        if not isinstance(template.value, str) or re.search(r"\{[^}]*(\d{4,}|\.__)", template.value):
            return (Unknown("", dirts[0] if dirts else first_dirt([*args, *kwargs.values()])),)
        named = {k: simple(v) for k, v in kwargs.items() if k != "**"}
        try:
            text = template.value.format(*(simple(a) for a in args), **named)
        except (IndexError, KeyError, ValueError, TypeError, AttributeError) as error:
            if "**" in kwargs:
                return (Unknown("", first_dirt(kwargs.values())),)
            raise Stop from error
        dirt = strongest(dirts)
        return known(text, replace(dirt, free=False) if dirt else None)

    def _known_method(self: "Walker", owner: Known, attr: str, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        value = owner.value
        dirt = first_dirt([(owner,), *args])
        if value is None:
            if self.free:
                return NOTHING
            raise Stop
        if isinstance(value, PurePosixPath):
            if attr in ("resolve", "absolute", "expanduser"):
                return self.compute(lib._absolute, [(owner,)], {}, st)
            if attr in ("is_relative_to", "relative_to") and args and dirt is not None:
                self.ask(dirt, *(f"{self.text(folder, st).value}/abcd" for folder in args[0]))
            if attr in lib.PATH_METHODS:
                return self.compute(lambda p, *a: getattr(p, attr)(*a), [(owner,), *args], {}, st)
            if attr in lib.PATH_READS:
                self.visit("FLOW-PATH")
                if owner.dirt is not None and owner.dirt.kind == "outside" and (attr in lib.FOLDER_SINKS or _is_file(str(value))):
                    self.record("FLOW-PATH", str(value), owner.dirt)
                self.maybe(st)
                return (Unknown(f"open().{attr}()" if attr != "open" else "open()"),)
            return NOTHING
        if isinstance(value, re.Pattern):
            return self._regex(attr, [(owner,), *args], kwargs, st) if attr in lib.PATTERN_METHODS else NOTHING
        if isinstance(value, re.Match) and attr in lib.MATCH_METHODS or attr in lib.NUMBER_METHODS or attr == "geturl":
            return self.compute(lambda v, *a: getattr(v, attr)(*a), [(owner,), *args], {}, st)
        return (Unknown("", dirt),)

    def _regex(self: "Walker", fn: str, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        """Las expresiones regulares se ejecutan, salvo las que podrían no terminar."""
        dirt = first_dirt([*args, *kwargs.values()])
        if any(isinstance(a, Known) and lib.runs_long(a.value) for a in args[0]) if args else True:
            return (Unknown("", dirt),)
        if dirt is not None and fn in ("match", "fullmatch", "search"):
            for word in ("abcd", "1", "1234"):  # lo que un ataque pondría delante para pasar una revisión floja
                self.words.setdefault(word)
            self.ask(dirt, *(example(a.value) for a in args[0] if isinstance(a, Known)))
        return self.compute(getattr(re, fn), args, kwargs, st)

    def _hostile_method(self: "Walker", owner: Hostile, attr: str, args: list[Value], kwargs: Kwargs, node: Any,
                        st: State) -> Value:
        one: Value = (owner,)
        if owner.kind == "file":
            if attr == "save" and args:
                self.sink("FLOW-PATH", (0, "dst"), args, kwargs, st)
            said = self.says(owner.dirt.at(".read()"))
            return known(said.value.encode(), said.dirt) if attr == "read" else one
        if attr in ("get", "pop", "setdefault"):
            return join(*(self.inside(owner, slot(k)) for k in args[0])) if args else self.inside(owner, "[]")
        if attr in ("getlist", "getall", "get_all"):
            text = self.typed(owner.dirt.at(slot(args[0][0]) if args else "[]"))
            return self.new(ListCell((text,), text), st)
        if attr in ("keys", "values", "items"):
            text = self.typed(owner.dirt.at(".keys()")) if attr != "values" else ()
            value = self.inside(owner, "[]") if attr != "keys" else ()
            each = text or value if attr != "items" else self.new(ListCell((text, value), None, "tuple"), st)
            return self.new(ListCell((each,), each), st)
        if attr in ("to_dict", "copy", "dict", "model_dump", "json", "update"):
            return one
        return self._text_method(self.written(owner), attr, args, kwargs, node, st)

    def _list_method(self: "Walker", ref: Ref, content: ListCell, attr: str, args: list[Value], st: State) -> Value:
        items, rest = list(content.items), content.rest
        out: Value = NONE
        fixed = args[0][0].value if args and len(args[0]) == 1 and isinstance(args[0][0], Known) else None
        if attr in ("append", "add", "appendleft") and args:
            items = [args[0], *items] if attr == "appendleft" else [*items, args[0]]
        elif attr in ("extend", "update") and args:
            more, exact = self.elements(args[0], st)
            if exact:
                items += more
            else:
                rest = join(rest, *more)
        elif attr == "insert" and len(args) == 2:
            items.insert(fixed if isinstance(fixed, int) else len(items), args[1])
        elif attr in ("pop", "popleft"):
            at = 0 if attr == "popleft" else fixed if isinstance(fixed, int) else -1
            if not items and rest is None:
                raise Stop
            if rest is None and -len(items) <= at < len(items):
                out = items.pop(at)
            else:
                out = join(*items, rest)
        elif attr in ("remove", "discard"):
            items = [v for v in items if not (len(v) == 1 and isinstance(v[0], Known) and v[0].value == fixed)]
        elif attr == "clear":
            items, rest = [], None
        elif attr == "reverse":
            items.reverse()
        elif attr in ("copy", "union", "intersection", "difference"):
            return self.new(content, st)
        elif attr in ("index", "count"):
            return NOTHING
        st.heap[ref.cell] = ListCell(tuple(items), rest, content.kind)
        return out

    def _dict_method(self: "Walker", ref: Ref, content: DictCell, attr: str, args: list[Value], kwargs: Kwargs,
                     st: State) -> Value:
        if attr in ("get", "pop", "setdefault") and args:
            default = args[1] if len(args) > 1 else NONE
            out: list[Optional[Value]] = []
            for key in args[0]:
                self._expect(ref, key, st)
                if isinstance(key, Known) and hashable(key.value) and not (self.free and key.dirt is not None):
                    found = content.get(key.value)
                    out.append(found if found is not None else join(content.rest, default) if content.rest else default)
                else:
                    out.append(join(*(v for _, v in content.items), content.rest, default))
            if attr == "setdefault" and len(args[0]) == 1 and isinstance(args[0][0], Known):
                st.heap[ref.cell] = content.with_item(args[0][0].value, join(*out))
            return join(*out)
        if attr == "update":
            for alt in args[0] if args else ():
                other = self.cell(alt, st) if isinstance(alt, Ref) else None
                if isinstance(other, DictCell):
                    for k, v in other.items:
                        content = content.with_item(k, v)
                else:
                    content = replace(content, rest=join(content.rest, (alt,)))
            for name, value in kwargs.items():
                content = content.with_item(name, value)
            st.heap[ref.cell] = content
            return NONE
        rest = content.rest
        if attr == "keys":
            return self.new(ListCell(tuple(known(k) for k, _ in content.items), NOTHING if rest else None), st)
        if attr == "values":
            return self.new(ListCell(tuple(v for _, v in content.items), rest), st)
        if attr == "items":
            pairs = tuple(self.new(ListCell((known(k), v), None, "tuple"), st) for k, v in content.items)
            more = self.new(ListCell((NOTHING, rest), None, "tuple"), st) if rest else None
            return self.new(ListCell(pairs, more), st)
        if attr == "clear":
            st.heap[ref.cell] = DictCell()
            return NONE
        return self.new(content, st) if attr == "copy" else NOTHING

    def _model_method(self: "Walker", ref: Ref, content: ObjCell, attr: str, args: list[Value], kwargs: Kwargs, node: Any,
                      st: State) -> Value:
        kind = content.name.removesuffix("()")
        if kind in _BUFFERS:
            held = content.get("text") or known("" if kind != "io.BytesIO" else b"")
            if attr == "write" and args:
                st.heap[ref.cell] = content.with_field("text", self.binary(ast.Add(), held, self.mark(args[0]), st))
            return held if attr in ("getvalue", "read", "readline") else NONE
        if kind in _CONFIGS:
            return self._config_method(ref, content, attr, args, kwargs, st)
        if kind in _PARSER_MAKERS:
            if attr == "setFeature" and len(args) == 2 and self.truth(args[1], st) is not False and any(
                    isinstance(a, Known) and "external" in str(a.value) for a in args[0]):
                st.heap[ref.cell] = content.with_field("external", known(True))
            if attr == "parse" and content.get("external"):
                self.sink("FLOW-XXE", (0,), args, kwargs, st)
            return NONE
        if kind == "string.Template" and attr in ("substitute", "safe_substitute"):
            template = content.get("text") or NOTHING
            as_format = tuple(replace(a, value=re.sub(r"\$\{?(\w+)\}?", r"{\1}", a.value.replace("{", "{{").replace("}", "}}")))
                              if isinstance(a, Known) and isinstance(a.value, str) else a for a in template)
            for alt in args[0] if args else ():
                inner = self.cell(alt, st) if isinstance(alt, Ref) else None
                kwargs = {**kwargs, **({k: v for k, v in inner.items} if isinstance(inner, DictCell) else {"**": (alt,)})}
            return self.method(as_format, "format", [], kwargs, node, st)
        owner = f"{kind}()" if kind else "?"
        return self.external(Unknown(f"{owner}.{attr}"), args, kwargs, node, st)

    def _config_method(self: "Walker", ref: Ref, content: ObjCell, attr: str, args: list[Value], kwargs: Kwargs,
                       st: State) -> Value:
        names = [a[0].value if len(a) == 1 and isinstance(a[0], Known) else None for a in args[:2]]
        if attr == "set" and len(args) == 3:
            st.heap[ref.cell] = content.with_field(f"{names[0]}/{names[1]}", self.mark(args[2]))
            return NONE
        if attr == "get" and len(args) >= 2:
            found = content.get(f"{names[0]}/{names[1]}")
            return found if found is not None else join(kwargs.get("fallback"), NOTHING)
        return NOTHING if attr != "add_section" else NONE

    # ── Bibliotecas ───────────────────────────────────────────────────────────────────────────────────

    def external(self: "Walker", callee: Unknown, args: list[Value], kwargs: Kwargs, node: ast.Call, st: State) -> Value:
        name = callee.name.replace("random.Random()", "random")
        if name in lib.NEVER_RETURN:
            raise Stop
        if callee.dirt is not None:
            return (Unknown(f"{name}()", callee.dirt),)
        special = _SPECIAL.get(name)
        if special is not None:
            return special(self, args, kwargs, st)
        self._look_for_sinks(name, args, kwargs, node, st)
        self.maybe(st)
        last = name.rsplit(".", 1)[-1]
        if name in lib.SQL_PIECES and args:
            return self._sql_piece(args[0], st)
        if name.startswith("str.") and args:    # `str.isalnum` usado como función
            return self.method(args[0], last, args[1:], kwargs, node, st)
        source = self._source(name, args, st)
        if source is not None:
            return source
        if name in _MODELS:
            return self._model(name, args, kwargs, st)
        if name in lib.IDENTITY:
            return args[0] if args else NOTHING
        if name in lib.PARSERS and args and (dirt := first_dirt([args[0]])) is not None and (self.free or dirt.free):
            self.decoders.add(name)
            if dirt.input != self.aim:          # quien ataca arma el JSON completo; si ya lo tocaron, se lee de verdad
                self.parsed.add(dirt.input)
                return (Hostile(dirt),)
            if name not in lib.PURE:            # un YAML sin llaves es ese mismo texto
                return args[0]
        if name.startswith("re.") and last in lib.PATTERN_METHODS:
            return self._regex(last, args, kwargs, st)
        if name in lib.DECODERS and args and first_dirt([args[0]]) is not None:
            self.decoders.add(name)
            if self.free:
                return self._chosen(name, args[0])
        if name in lib.PURE:
            return self._pure(name, args, kwargs, st)
        return self._unknown_result(name, args, kwargs)

    def _chosen(self: "Walker", name: str, value: Value) -> Value:
        """Quien ataca manda el texto ya codificado para que, al decodificarse, dé justo lo que quiere. En la primera
        pasada basta con saber que se puede; después se manda codificado y se decodifica de verdad."""
        wants_bytes = name.startswith(("base64.", "binascii.", "bytes.", "zlib.", "gzip."))
        out = []
        for alt in (a for a in value if dirt_of(a) is not None):
            text = alt.value if isinstance(alt, Known) else self.says(dirt_of(alt)).value
            if wants_bytes and isinstance(text, str):
                text = text.encode()
            elif not wants_bytes and isinstance(text, bytes):
                text = text.decode("latin-1")
            out.append(Known(text, dirt_of(alt)))
        return tuple(out)

    def _pure(self: "Walker", name: str, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        if name in ("str", "pathlib.Path", "pathlib.PurePath") or name.startswith("os.path.") or "safe_join" in name:
            args = [tuple(self.text(a, st) if not (isinstance(a, Known) and isinstance(a.value, (bytes, PurePosixPath, int)))
                          and not isinstance(a, Ref) or name == "str" and not isinstance(a, Known) else a for a in v)
                    for v in args]
        if name in ("range", "bytes", "bytearray") and any(
                isinstance(a, Known) and isinstance(a.value, int) and a.value > lib.MAX_TEXT for v in args for a in v):
            return NOTHING
        if name in ("pow",) or name == "int" and any(isinstance(a, Known) and isinstance(a.value, str) and len(a.value) > 300
                                                     for v in args for a in v):
            return (Unknown("", first_dirt(args)),)
        out = self.compute(lib.PURE[name], args, {k: v for k, v in kwargs.items() if k != "**"}, st,
                           keep_free=name in ("str", "bytes"))
        return NUMBER if name in lib.COUNTS and out == NOTHING else out

    def _unknown_result(self: "Walker", name: str, args: list[Value], kwargs: Kwargs) -> Value:
        """De una función que no se conoce se supone lo peor: que devuelve lo que recibió. Salvo si por su nombre consulta o
        guarda, porque entonces lo que devuelve es otra cosa."""
        last = name.rsplit(".", 1)[-1]
        if name in lib.SINKS and lib.SINKS[name][0] in ("FLOW-XSS", "FLOW-REDIRECT"):
            return (Unknown(f"{name}()"),)      # una respuesta: lo que traía ya se juzgó al armarla
        if name.startswith("sqlalchemy.") and last != "from_statement":
            return (Unknown(f"{name}()"),)      # los valores van aparte; lo que se pega ya se juzgó
        dirty = next((a for v in (*args, *kwargs.values()) for a in v
                      if (d := dirt_of(a)) is not None and d.kind == "outside" and _carries_text(a)), None)
        if last in lib.COLUMN_TESTS:
            return (Unknown(CONDITION, dirty.dirt if dirty is not None else None),)
        if dirty is None or _LOOKUPS.match(last):
            asked = dirty is not None and _JUDGES.match(last)
            return (Unknown(f"{name}()", replace(dirty.dirt, kind="about") if asked else None),)
        return (replace(dirty, dirt=replace(dirty.dirt, free=False, guess=dirty.dirt.guess or f"{name.lstrip('?.')}()")),)

    def _sql_piece(self: "Walker", value: Value, st: State) -> Value:
        """`text(…)`: una consulta completa se juzga al ejecutarla. Un pedazo, aquí, porque luego se pierde dentro de otra."""
        whole = tuple(a for a in value if not isinstance(a, Known) or not isinstance(a.value, str)
                      or lib.SQL_STATEMENT.match(a.value))
        pieces = tuple(a for a in value if a not in whole)
        if pieces:
            self.sink("FLOW-SQL", (0,), [pieces], {}, st)
        return join(whole, NOTHING if pieces else None)

    def _source(self: "Walker", name: str, args: list[Value], st: State) -> Optional[Value]:
        owner, _, last = name.rpartition(".")
        if owner in lib.REQUESTS:               # `request.get_json()`, `await request.form()`
            found = self._attribute_outside(Unknown(owner), last)
            return found if first_dirt([found]) is not None else None
        if name in lib.LOCAL_TEXTS:
            return self.typed(self.outside("local", f"{last}()").at(f" (línea {self.line})" if last != "read" else ""))
        if name in lib.LOCAL_LISTS:
            return self.local_list(name)
        if name in lib.LOCAL_OBJECTS:
            return (Hostile(self.outside("local", "args"), "map"),)
        if lib.MODEL_CALLS.search(name):
            return (Hostile(self.outside("model", name)),)
        if name in lib.GUESSABLE:
            return known(lib.GUESSABLE[name], Dirt("guessable", "random", name, ((self.file, self.line),), False))
        if name in lib.GUESSABLE_PICKS and args:
            items, _ = self.elements(args[0], st)
            dirt = Dirt("guessable", "random", name, ((self.file, self.line),), False)
            picked = known(next((a.value for v in items for a in v if isinstance(a, Known)), "a"), dirt)
            return picked if last == "choice" else self.new(ListCell((picked,), picked), st)
        return None

    def _model(self: "Walker", name: str, args: list[Value], kwargs: Kwargs, st: State) -> Value:
        content = ObjCell(None, f"{name}()")
        if name in _BUFFERS or name == "string.Template":
            content = content.with_field("text", args[0]) if args else content
        elif name == "lxml.etree.XMLParser":
            opened = any(k in kwargs and self.truth(kwargs[k], st) is True for k in ("resolve_entities", "load_dtd"))
            content = content.with_field("external", known(True)) if opened else content
        return self.new(content, st)

    # ── Destinos ──────────────────────────────────────────────────────────────────────────────────────

    def _look_for_sinks(self: "Walker", name: str, args: list[Value], kwargs: Kwargs, node: ast.Call, st: State) -> None:
        owner, _, last = name.rpartition(".")
        if name in lib.RUNNERS:
            self._command(args, kwargs, st)
        elif name in lib.SINKS:
            rule, where = lib.SINKS[name]
            if rule == "FLOW-XSS" and not self._is_page(kwargs):
                return
            opens = rule == "FLOW-PATH" and name not in lib.FOLDER_SINKS
            self.sink(rule, where, args, kwargs, st, _is_file if opens else None)
        elif last in lib.METHOD_SINKS:
            rule, where = lib.METHOD_SINKS[last]
            receiver = f"{owner} {ast.unparse(node.func.value) if isinstance(node.func, ast.Attribute) else ''}"
            self.sink(rule, where, args, kwargs, st, lambda text: _plausible(rule, last, receiver, text))
        elif name in _XML_READERS:
            if any(isinstance(a, Ref) and isinstance(c := self.cell(a, st), ObjCell) and c.get("external")
                   for v in (*args[1:], *kwargs.values()) for a in v):
                self.sink("FLOW-XXE", (0,), args, kwargs, st)
        elif name.startswith("sqlalchemy.") and last in lib.SQL_PIECE_METHODS:
            self.sink("FLOW-SQL", (0, 1), args, kwargs, st)
        elif last == "set_cookie":
            self._cookie(args, kwargs, st)
        self._look_for_loads(name, args, kwargs, st)
        self._look_for_hashes(name, last, args, kwargs, node, st)

    def sink(self: "Walker", rule: str, where: tuple[Any, ...], args: list[Value], kwargs: Kwargs, st: State,
             plausible: Optional[Callable[[str], bool]] = None) -> None:
        self.visit(rule)
        for spot in where:
            value = (args[spot] if spot < len(args) else ()) if isinstance(spot, int) else kwargs.get(spot, ())
            for alt in value:
                if isinstance(alt, Ref):
                    content = self.cell(alt, st)
                    if isinstance(content, ListCell) and content.kind == "tuple" and content.items and rule == "FLOW-XSS":
                        alt = self.pick(content.items[0], st)       # (cuerpo, estado, encabezados)
                    elif not (isinstance(content, ObjCell) and content.name):
                        continue
                shown = self.text(alt, st, as_bytes=True)
                text = shown.value.decode("latin-1") if isinstance(shown.value, bytes) else shown.value
                if shown.dirt is not None and shown.dirt.kind == "outside" and (plausible is None or plausible(text)):
                    self.record(rule, text, shown.dirt)
                elif shown.dirt is None and PLACE in text and rule in lib.UNTRACED and (
                        rule != "FLOW-SQL" or lib.LOOKS_SQL.search(text)):
                    self.record(lib.UNTRACED[rule], text.replace(PLACE, "…"), None)

    def _is_page(self, kwargs: Kwargs) -> bool:
        for name in ("mimetype", "content_type", "media_type"):
            for alt in kwargs.get(name, ()):
                if isinstance(alt, Known) and "html" not in str(alt.value) and "xml" not in str(alt.value):
                    return False
        return True

    def _command(self: "Walker", args: list[Value], kwargs: Kwargs, st: State) -> None:
        value = args[0] if args else kwargs.get("args", ())
        shell = self.truth(kwargs["shell"], st) if "shell" in kwargs else False
        for alt in value:
            if not isinstance(alt, Ref):        # un texto sin shell=True es el nombre de un programa, no un comando
                self.sink("FLOW-PROGRAM" if shell is False else "FLOW-COMMAND", (0,), [(alt,)], {}, st)
                continue
            items, _ = self.elements((alt,), st)
            if not items:
                continue
            program = {str(a.value).rsplit("/", 1)[-1] for a in items[0] if isinstance(a, Known) and a.dirt is None}
            flags = {a.value for a in items[1] if isinstance(a, Known)} if len(items) > 1 else set()
            through_shell = bool(program & lib.SHELLS) and bool(flags & lib.SHELL_FLAGS)
            for each in items[2:] if through_shell else items[:1]:
                self.sink("FLOW-COMMAND" if through_shell or shell is not False else "FLOW-PROGRAM", (0,), [each], {}, st)
            if shell is not False and not through_shell:
                for each in items[1:]:
                    self.sink("FLOW-COMMAND", (0,), [each], {}, st)

    def _cookie(self: "Walker", args: list[Value], kwargs: Kwargs, st: State) -> None:
        if len(args) < 2 and not {"value", "key"} & kwargs.keys():
            return                              # `CookieJar.set_cookie(cookie)` guarda una que ya llegó
        for value in args[1:2] or [kwargs.get("value", ())]:
            self.secret("cookie", value)
        if "**" in kwargs:
            return
        secure = kwargs.get("secure") or known(False)
        if self.truth(secure, st) is False:
            name = self.text(self.pick(args[0], st), st).value if args else "cookie"
            self.record("CALL-COOKIE", str(name), None)

    def _look_for_loads(self: "Walker", name: str, args: list[Value], kwargs: Kwargs, st: State) -> None:
        if name in ("yaml.load", "yaml.load_all"):
            loader = args[1] if len(args) > 1 else kwargs.get("Loader")
            if loader is None or any(isinstance(a, Unknown) and a.name in lib.UNSAFE_LOADERS for a in loader):
                self.sink("FLOW-DESERIALIZE", (0, "stream"), args, kwargs, st)
        elif name == "torch.load" and self.truth(kwargs.get("weights_only", known(False)), st) is not True:
            self.sink("FLOW-DESERIALIZE", (0, "f"), args, kwargs, st)
        elif name == "numpy.load" and self.truth(kwargs.get("allow_pickle", known(False)), st) is True:
            self.sink("FLOW-DESERIALIZE", (0, "file"), args, kwargs, st)

    def _look_for_hashes(self: "Walker", name: str, last: str, args: list[Value], kwargs: Kwargs, node: ast.Call,
                         st: State) -> None:
        used = kwargs.get("usedforsecurity")
        if used is not None and self.truth(used, st) is False:
            return
        if name.startswith("hashlib."):
            names = [str(a.value) for a in args[0] if isinstance(a, Known)] if last == "new" and args else [last]
        elif name.startswith(("Crypto.Hash.", "Cryptodome.Hash.")) and last == "new":
            names = [name.split(".")[2]]
        elif name.startswith("cryptography.hazmat.primitives.hashes."):
            names = [last]
        else:
            return
        for weak in names:
            if weak.lower() in lib.WEAK_HASHES:
                rule = "CALL-WEAK-HASH-SECRET" if lib.PASSWORD.search(self._hashed(node)) else "CALL-WEAK-HASH"
                self.record(rule, weak.lower(), None)

    def _hashed(self: "Walker", node: ast.Call) -> str:
        """Los nombres que dicen qué se está resumiendo: la función, los argumentos y lo que se agrega con `update`."""
        func = self.frame.func
        inside = ast.walk(func.node) if func is not None else ()
        more = [a for n in inside if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "update"
                for a in n.args]
        return " ".join([func.name if func is not None else "", *map(ast.unparse, [*node.args, *more])])


def _is_file(path: str) -> bool:
    return path.rstrip("/").rsplit("/", 1)[-1] != ".."


def _plausible(rule: str, method: str, receiver: str, text: str) -> bool:
    if rule == "FLOW-SQL":
        return bool(lib.LOOKS_SQL.search(text)) or method != "raw" and bool(lib.LOOKS_DB.search(receiver))
    if rule == "FLOW-LDAP":
        return bool(lib.LOOKS_LDAP.search(text))
    return method not in ("find", "findall", "iterfind", "findtext") or bool(lib.LOOKS_XML.search(receiver))


def _carries_text(alt: Any) -> bool:
    """Un sí, un número o el resultado de comparar no llevan el texto de quien ataca, aunque dependan de él."""
    if isinstance(alt, Unknown):
        return alt.name != CONDITION
    return not isinstance(alt, Known) or not isinstance(alt.value, (bool, int, float))


def _closed_type(annotation: Optional[ast.expr]) -> bool:
    """Tipos que un texto cualquiera no puede tener: un número, una fecha, una opción de una lista."""
    if annotation is None:
        return False
    names = {n.id for n in ast.walk(annotation) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(annotation) if isinstance(n, ast.Attribute)}
    open_names = {"str", "bytes", "Any", "object", "dict", "Dict", "list", "List", "SecretStr"}
    closed = {"int", "float", "bool", "UUID", "date", "datetime", "Decimal", "Literal", "Enum", "UUID4", "time",
              "PositiveInt", "NonNegativeInt", "IPvAnyAddress"}
    return bool(names & closed) and not names & open_names


# ── Funciones que necesitan un trato propio ──────────────────────────────────────────────────────────────


def _getattr(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    if len(args) < 2:
        return NOTHING
    out: list[Value] = [args[2]] if len(args) > 2 else []
    for name in args[1]:
        for alt in args[0]:
            if isinstance(name, Known) and isinstance(name.value, str):
                if isinstance(alt, Module) and name.value not in alt.env:
                    continue
                out.append(self.attribute(alt, name.value, st))
    return join(*out) if out else NOTHING


def _isinstance(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    if len(args) < 2:
        return NOTHING
    types, exact = self.elements(args[1], st) if any(isinstance(a, Ref) for a in args[1]) else ([args[1]], True)
    names = {(a.name if isinstance(a, (Unknown, Class)) else "?").rsplit(".", 1)[-1] for t in types for a in t}
    out = []
    for alt in args[0]:
        if isinstance(alt, Known):
            out.append(known(bool(names & {c.__name__ for c in type(alt.value).__mro__})) if "?" not in names else NOTHING)
        elif isinstance(alt, Ref) and not isinstance(content := self.cell(alt, st), ObjCell):
            own = "dict" if isinstance(content, DictCell) else content.kind
            out.append(known(bool(names & {own, "object", "Iterable", "Sequence", "Mapping"})))
        elif isinstance(alt, Ref) and content.cls is not None:
            own_names = {content.cls.name, *(b.name for b in content.cls.bases if hasattr(b, "name"))}
            out.append(known(True) if names & own_names else NOTHING)
        else:
            out.append(NOTHING)
    return join(*out) if exact else NOTHING


def _len(self: "Walker", args: list[Value], kwargs: Kwargs, st: State) -> Value:
    out = []
    for alt in args[0] if args else ():
        content = self.cell(alt, st) if isinstance(alt, Ref) else None
        if isinstance(content, (ListCell, DictCell)):
            out.append(known(len(content.items)) if content.rest is None else NOTHING)
        elif isinstance(alt, (Known, Hostile)):
            out.append(self.compute(len, [(alt,)], kwargs, st))
        else:
            out.append((Unknown("", dirt_of(alt)),))
    return join(*out) if out else NOTHING


def _collect(kind: str) -> Callable[..., Value]:
    def build(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
        if not args:
            return self.new(ListCell((), None, kind), st)
        items, exact = self.elements(args[0], st)
        if kind == "reversed":
            items = items[::-1]
        return self.new(ListCell(tuple(items), None, "list" if kind == "reversed" else kind) if exact
                        else ListCell((), join(*items) if items else None, kind), st)
    return build


def _dict(self: "Walker", args: list[Value], kwargs: Kwargs, st: State) -> Value:
    if args and isinstance(args[0][0], Hostile):
        return args[0]
    value = self.new(DictCell(), st)
    if args:
        source = args[0][0]
        content = self.cell(source, st) if isinstance(source, Ref) else None
        if isinstance(content, ListCell):       # dict([("a", 1), …])
            built = DictCell()
            for item in content.items:
                pair, exact = self.elements(item, st)
                if exact and len(pair) == 2 and isinstance(pair[0][0], Known) and hashable(pair[0][0].value):
                    built = built.with_item(pair[0][0].value, pair[1])
                else:
                    built = replace(built, rest=join(built.rest, *pair))
            st.heap[value[0].cell] = replace(built, rest=join(built.rest, content.rest) if content.rest else built.rest)
        else:
            self.method(value, "update", args[:1], {}, None, st)
    self.method(value, "update", [], {k: v for k, v in kwargs.items() if k != "**"}, None, st)
    return value


def _enumerate(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    items, exact = self.elements(args[0], st) if args else ([], True)
    pairs = tuple(self.new(ListCell((known(i) if exact else NOTHING, v), None, "tuple"), st) for i, v in enumerate(items))
    return self.new(ListCell(pairs, None) if exact else ListCell((), join(*pairs) if pairs else None), st)


def _zip(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    columns = [self.elements(a, st) for a in args]
    exact = all(known_items for _, known_items in columns)
    rows = tuple(self.new(ListCell(row, None, "tuple"), st) for row in zip(*(items for items, _ in columns)))
    return self.new(ListCell(rows, None) if exact else ListCell((), join(*rows) if rows else None), st)


def _map(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    if len(args) < 2:
        return NOTHING
    items, exact = self.elements(args[1], st)
    fake = ast.Call(ast.Name("f"), [], [])
    out = tuple(join(*(self.call(fn, [item], {}, fake, st) for fn in args[0])) for item in items)
    return self.new(ListCell(out, None) if exact else ListCell((), join(*out) if out else None), st)


def _filter(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    if len(args) < 2:
        return NOTHING
    items, exact = self.elements(args[1], st)
    fake = ast.Call(ast.Name("f"), [], [])
    kept = []
    for item in items:
        test = item if isinstance(args[0][0], Known) else join(*(self.call(fn, [item], {}, fake, st) for fn in args[0]))
        truth = self.truth(test, st)
        exact = exact and truth is not None
        kept += [item] if truth is not False else []
    return self.new(ListCell(tuple(kept), None) if exact else ListCell((), join(*kept) if kept else None), st)


def _any_all(stops_on: bool) -> Callable[..., Value]:
    def build(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
        items, exact = self.elements(args[0], st) if args else ([], True)
        truths = [self.truth(item, st) for item in items]
        if stops_on in truths:
            return known(stops_on)
        # Si ninguno de los que puede haber cumple, da igual cuántos sean.
        return known(not stops_on, None if exact else first_dirt(items)) if None not in truths else (
            Unknown("", first_dirt(items)),)
    return build


def _next(self: "Walker", args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    items, exact = self.elements(args[0], st) if args else ([], True)
    if exact and items:
        return items[0]
    if exact and len(args) < 2:
        raise Stop
    return join(*items, args[1] if len(args) > 1 else None)


def _super(self: "Walker", _args: list[Value], _kwargs: Kwargs, st: State) -> Value:
    func = self.frame.func
    if func is None or func.owner is None or not func.node.args.args:
        return (Unknown("super()"),)
    me = st.env.get(func.node.args.args[0].arg, NOTHING)[0]
    parents = [b for b in func.owner.bases if isinstance(b, Class)]
    if not parents:
        return (Unknown("super()"),)
    env = {k: tuple(replace(a, bound=me) if isinstance(a, Func) else a for a in v)
           for p in reversed(parents) for k, v in _all_members(p).items()}
    return (Class(parents[0].name, parents[0].module, env),)


def _all_members(cls: Class) -> dict[str, Value]:
    out: dict[str, Value] = {}
    for base in reversed(cls.bases):
        out |= _all_members(base) if isinstance(base, Class) else {}
    return out | cls.env


def _partial(_self: "Walker", args: list[Value], _kwargs: Kwargs, _st: State) -> Value:
    return args[0] if args else NOTHING


def _nothing(_self: "Walker", _args: list[Value], _kwargs: Kwargs, _st: State) -> Value:
    return NONE


_SPECIAL: dict[str, Callable[..., Value]] = {
    "getattr": _getattr, "isinstance": _isinstance, "len": _len, "list": _collect("list"), "tuple": _collect("tuple"),
    "set": _collect("set"), "frozenset": _collect("set"), "sorted": _collect("list"), "reversed": _collect("reversed"),
    "collections.deque": _collect("list"), "dict": _dict, "collections.OrderedDict": _dict, "enumerate": _enumerate,
    "zip": _zip, "map": _map, "filter": _filter, "any": _any_all(True), "all": _any_all(False), "next": _next,
    "super": _super, "functools.partial": _partial, "print": _nothing, "setattr": _nothing,
}
