"""Las frases que `dowser` dice en dos idiomas. El programa piensa en español; `--en` las cambia al salir."""

from __future__ import annotations

from typing import Any, SupportsIndex


class Phrase(str):
    """Una frase ya armada, que recuerda de qué se armó para poder decirla en el otro idioma."""

    template: str
    values: dict[str, Any]

    def __new__(cls, template: str, **values: Any) -> Phrase:
        said = super().__new__(cls, _fill(template, values))
        said.template, said.values = template, values
        return said

    def __reduce_ex__(self, protocol: SupportsIndex) -> tuple:
        return _again, (self.template, self.values)


def _again(template: str, values: dict[str, Any]) -> Phrase:
    return Phrase(template, **values)


def _fill(template: str, values: dict[str, Any]) -> str:
    return template.format(**values) if values else template


class Language:
    """El idioma en que se contesta."""

    def __init__(self, english: bool = False) -> None:
        self.english = english

    def __call__(self, template: str, **values: Any) -> str:
        """`say("no existe {path}", path=p)`: una frase escrita aquí."""
        if self.english:
            from aios.english import PHRASES
            template = PHRASES.get(template, template)
        return _fill(template, values)

    def tell(self, text: str) -> str:
        """Algo que llegó de otra parte: se traduce si es una frase del programa, y se deja igual si es un dato."""
        return self(text.template, **text.values) if isinstance(text, Phrase) else text


SPANISH = Language()
