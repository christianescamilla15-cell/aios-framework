"""Qué funciones pueden tocar algo de fuera. Las demás no hace falta recorrerlas.

Es un mapa por nombre, sin precisión a propósito: si dos funciones se llaman igual cuentan como una. Puede hacer que se
recorra de más, nunca que se deje fuera una función que sí lee datos ajenos.
"""

from __future__ import annotations

import ast
from collections import defaultdict

from . import library as lib


def _last_words() -> set[str]:
    named = (*lib.REQUESTS, *lib.LOCAL_TEXTS, *lib.LOCAL_LISTS, *lib.LOCAL_OBJECTS, *lib.GUESSABLE, *lib.GUESSABLE_PICKS)
    return {name.rsplit(".", 1)[-1] for name in named if not name.startswith("sys.stdin")}


# Palabras que delatan una entrada de datos.
WORDS = frozenset(_last_words() | {"req", "event", "stdin", "messages", "completions", "responses", "generate_content",
                                   "completion", "acompletion", "chat", "generate"})
# Llamadas que se juzgan donde están escritas: a quien llama a esa función no le agregan nada.
CALLED = frozenset({"set_cookie", "hashlib", "Hash", "hashes", "MD5", "SHA1", "sha1", "md5"})

_DEFINES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


class _Uses:
    """Las palabras de un trozo de código y las variables que él mismo crea, que no apuntan a nada de afuera."""

    __slots__ = ("names", "words", "own")

    def __init__(self, names: tuple[str, ...]):
        self.names = names
        self.words: set[str] = set()
        self.own: set[str] = set()

    def outer(self) -> set[str]:
        return {w for w in self.words if w not in self.own or w in WORDS} | (self.own & WORDS)


class Names:
    def __init__(self) -> None:
        self.users: dict[str, set[str]] = defaultdict(set)      # palabra → nombres cuyo código la usa
        self.uses: dict[int, set[str]] = {}                     # función → palabras que toma de afuera
        self.live = set(WORDS)

    def learn(self, tree: ast.Module) -> None:
        for uses in self._gather(tree):
            self._link(uses.names, uses.outer())

    def _gather(self, tree: ast.Module) -> list[_Uses]:
        """Una sola pasada: cada palabra se anota en todas las definiciones que la contienen."""
        out: list[_Uses] = []
        defined: list[tuple[int, _Uses]] = []
        todo: list[tuple[ast.AST, tuple[_Uses, ...]]] = [(tree, ())]
        while todo:
            node, inside = todo.pop()
            if isinstance(node, ast.Name):
                for each in inside:
                    (each.own if isinstance(node.ctx, ast.Store) else each.words).add(node.id)
                continue
            if isinstance(node, ast.Attribute):
                for each in inside:
                    each.words.add(node.attr)
            elif isinstance(node, ast.arg):
                for each in inside:
                    each.own.add(node.arg)
            elif isinstance(node, ast.Constant):
                if isinstance(node.value, str) and node.value.isidentifier():
                    for each in inside:
                        each.words.add(node.value)              # getattr(objeto, "nombre")
                continue
            elif isinstance(node, ast.alias):
                parts = node.name.split(".")
                for each in inside:
                    each.words.update(parts)
                if node.asname:
                    self._link((node.asname,), set(parts))
                continue
            elif isinstance(node, _DEFINES):
                mine = _Uses((node.name,))
                out.append(mine)
                inside = (*inside, mine)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                kept = tuple(n.attr if isinstance(n, ast.Attribute) else n.id for t in targets for n in ast.walk(t)
                             if isinstance(n, ast.Attribute) or isinstance(n, ast.Name) and not inside)
                if kept:                        # variables del archivo y `self.peticion = request`
                    mine = _Uses(kept)
                    out.append(mine)
                    todo.append((node.value, (*inside, mine)))
                    todo += [(t, inside) for t in targets]
                    continue
            todo += [(child, inside) for child in ast.iter_child_nodes(node)]
            if isinstance(node, _DEFINES):
                defined.append((id(node), inside[-1]))
        for key, uses in defined:
            self.uses[key] = uses.outer()
        return out

    def _link(self, names: tuple[str, ...], words: set[str]) -> None:
        for word in words:
            self.users[word].update(names)
        if not words.isdisjoint(self.live):
            pending = list(names)
            while pending:
                name = pending.pop()
                if name not in self.live:
                    self.live.add(name)
                    pending += self.users.get(name, ())

    def pastes(self, node: ast.AST) -> bool:
        """Tiene una consulta, un comando o algo que no debería armarse pegando texto."""
        return not self.uses.get(id(node), set()).isdisjoint(lib.PASTES)

    def matter(self, node: ast.AST) -> bool:
        words = self.uses.get(id(node))
        return words is None or not words.isdisjoint(self.live) or not words.isdisjoint(CALLED)
