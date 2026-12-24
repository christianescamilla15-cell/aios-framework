"""La documentación que actúa como compuerta no puede apuntar a pruebas que no existen."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from aios.cli.dowser import main

RAIZ = Path(__file__).resolve().parents[1]


def test_reglas_md_only_references_existing_tests():
    texto = (RAIZ / "docs" / "reglas.md").read_text(encoding="utf-8")
    refs = re.findall(r"`(tests/[\w/]+\.py)(?:::(\w+))?`", texto)
    assert len(refs) >= 50
    faltan = []
    for archivo, funcion in refs:
        ruta = RAIZ / archivo
        if not ruta.exists():
            faltan.append(archivo)
        elif funcion and not re.search(rf"^def {funcion}\(", ruta.read_text(encoding="utf-8"), re.M):
            faltan.append(f"{archivo}::{funcion}")
    assert faltan == []


def test_adrs_declare_state_context_decision_and_consequences():
    for adr in sorted((RAIZ / "docs" / "adr").glob("0*.md")):
        texto = adr.read_text(encoding="utf-8")
        for seccion in ("Estado:", "## Contexto", "## Decisión", "## Consecuencias"):
            assert seccion in texto, f"{adr.name}: falta {seccion}"


@pytest.mark.parametrize("readme, arguments", [("README.md", []), ("README.en.md", ["--en"])])
def test_the_example_in_the_readme_is_what_it_really_says(readme, arguments, tmp_path, monkeypatch, capsys):
    texto = (RAIZ / readme).read_text(encoding="utf-8")
    programa = re.search(r"```python\n(.*?)```", texto, re.S)[1]
    dicho = re.search(r"```text\n(.*?)```", texto, re.S)[1]
    (tmp_path / "app.py").write_text(programa, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(arguments) == 1
    assert capsys.readouterr().out == dicho
    # Y la receta sirve: con ese texto, lo que hace el programa termina fuera de la carpeta.
    receta = re.search(r"^    (?:mandando|sending) +(.+)$", dicho, re.M)[1]
    assert Path(f"/srv/files/{receta.replace('../', '')}").resolve() == Path("/etc/passwd").resolve()


def test_every_link_inside_the_repository_leads_somewhere():
    rotas = []
    for documento in [*RAIZ.glob("*.md"), *(RAIZ / "docs").rglob("*.md")]:
        for destino in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", documento.read_text(encoding="utf-8")):
            if "://" not in destino and not destino.startswith("mailto:") and not (documento.parent / destino).exists():
                rotas.append(f"{documento.relative_to(RAIZ)} → {destino}")
    assert rotas == []
