"""Lo que se va a guardar en el próximo commit, que no siempre es lo que hay en el disco.

Quien agrega un archivo con `git add` y lo sigue editando guarda la versión que agregó. Revisar el disco aprobaría una
falla que sí entra al commit, así que se revisa una copia del área de preparación.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from aios.words import Phrase

# Sin --no-renames, un archivo renombrado y editado cuenta como «renombrado» y el filtro lo deja fuera. Con -z, git no les
# pone comillas a los nombres con acentos.
CHANGED = ("diff", "--cached", "--name-only", "--no-renames", "--diff-filter=ACM")


class NoRepository(RuntimeError):
    """No hay un repositorio de git, o git no pudo leer el área de preparación."""


def _git(folder: Path, *args: str) -> bytes:
    try:
        return subprocess.run(["git", *args], cwd=folder, capture_output=True, check=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise NoRepository(Phrase("git no pudo leer lo que está por guardarse; ¿es un repositorio?")) from error


@contextmanager
def staged_copy(root: Path) -> Iterator[tuple[Path, list[str]]]:
    """Una copia temporal del proyecto como quedaría en el commit, y los archivos que cambian (rutas dentro de ella).

    La copia es completa para poder seguir los datos hasta los archivos que no cambiaron.
    """
    top = Path(os.fsdecode(_git(root, "rev-parse", "--show-toplevel")).rstrip("\n"))
    changed = [os.fsdecode(name) for name in _git(root, *CHANGED, "--relative", "-z").split(b"\0") if name]
    with tempfile.TemporaryDirectory(prefix="dowser-") as folder:
        if changed:
            _git(top, "checkout-index", "--all", f"--prefix={folder}/")
        copy = Path(folder).resolve() / root.resolve().relative_to(top.resolve())
        copy.mkdir(parents=True, exist_ok=True)
        yield copy, changed
