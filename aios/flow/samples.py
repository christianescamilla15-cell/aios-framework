"""Textos inofensivos que cumplen lo que el código pide, para poder llegar hasta donde está la falla."""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

try:
    from re import _parser as parser            # type: ignore[attr-defined]
except ImportError:                             # pragma: no cover
    import sre_parse as parser

# De todo un poco: un número, una fecha, un correo, una dirección, un archivo, un identificador. Vacío, porque una entrada
# también puede faltar.
COMMON = ("1234", "abcd", "", "1", "a", "2026-01-01", "abcd@example.com", "https://example.com/a", "abcd.txt", "Abcd1234",
          "0b0a1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d", "true", "12:30")
_CATEGORIES = {"DIGIT": "1", "NOT_DIGIT": "a", "WORD": "a", "NOT_WORD": "-", "SPACE": " ", "NOT_SPACE": "a"}


def example(pattern: Any) -> Optional[str]:
    """Un texto que cumple esa expresión regular: para `[A-Z]{3}\\d{4}`, `AAA1111`. None si no se le ocurre."""
    source = getattr(pattern, "pattern", pattern)
    if not isinstance(source, str) or len(source) > 300:
        return None
    try:
        text = _write(parser.parse(source))
        return text if re.search(source, text) else None
    except (re.error, ValueError, OverflowError, RecursionError):
        return None


def _write(tree: Iterable[Any]) -> str:
    out = []
    for op, arg in tree:
        kind = str(op)
        if kind == "LITERAL":
            out.append(chr(arg))
        elif kind == "NOT_LITERAL":
            out.append("a" if arg != ord("a") else "b")
        elif kind == "ANY":
            out.append("a")
        elif kind == "IN":
            out.append(_pick(arg))
        elif kind in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            least, most, inner = arg
            out.append(_write(inner) * min(max(least, 1), most, 80))
        elif kind in ("SUBPATTERN", "ATOMIC_GROUP"):
            out.append(_write(arg[-1] if kind == "SUBPATTERN" else arg))
        elif kind == "BRANCH":
            out.append(_write(arg[1][0]))
        elif kind != "AT":                      # condiciones hacia adelante, referencias…
            raise ValueError(kind)
    return "".join(out)


def _pick(options: list[Any]) -> str:
    """Una letra del conjunto `[a-z\\d_]`."""
    if str(options[0][0]) == "NEGATE":
        banned = {chr(arg) for op, arg in options[1:] if str(op) == "LITERAL"}
        return next(c for c in "a1-~Z " if c not in banned)
    op, arg = options[0]
    if str(op) == "CATEGORY":
        return _CATEGORIES[str(arg).removeprefix("CATEGORY_")]
    return chr(arg[0] if str(op) == "RANGE" else arg)
