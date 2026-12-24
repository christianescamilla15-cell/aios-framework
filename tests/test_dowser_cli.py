"""El comando `dowser`: lo que dice, con qué código sale, y qué revisa cuando se le pide lo que está por guardarse."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from aios.cli.dowser import main
from aios.core import security_gate
from aios.core.hooks import install_git_hook
from aios.core.security_gate import review
from tests.ejemplos import PICKLE, SHELL, SQL, SQL_LINE

CLEAN = "def add(a, b):\n    return a + b\n"


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path


# ── Lo que se lee en la terminal ─────────────────────────────────────────────────────────────────────────


def test_it_says_where_it_enters_what_to_send_and_how_to_fix_it(project, capsys):
    (project / "app.py").write_text(SQL)
    assert main([]) == 1
    out = capsys.readouterr().out
    assert f"app.py:{SQL_LINE}" in out
    assert 'request.args["id"]' in out
    for label in ("entra por", "mandando", "arreglo", "regla"):
        assert re.search(rf"^    {label} ", out, re.M), label
    assert "FLOW-SQL · CWE-89" in out
    assert "1 hallazgo (1 " in out


def test_nothing_to_fix(project, capsys):
    (project / "app.py").write_text(CLEAN)
    assert main([]) == 0
    assert capsys.readouterr().out == "Nada que corregir en 1 archivo\n"


@pytest.mark.parametrize("arguments, reason", [
    (["missing"], "no existe"), (["/etc/hostname"], "fuera de esta carpeta"), (["--staged", "app.py"], "no le pases archivos"),
    (["--staged"], "repositorio"), ([], "no hay archivos"),
])
def test_what_could_not_be_reviewed_is_not_a_yes(project, capsys, arguments, reason):
    if "app.py" in arguments:
        (project / "app.py").write_text(CLEAN)
    assert main(arguments) == 2
    said = capsys.readouterr()
    assert reason in said.err and "Nada que corregir" not in said.out


def test_only_the_files_it_was_given(project, capsys):
    (project / "a.py").write_text(SQL)
    (project / "b.py").write_text(PICKLE)
    assert main(["b.py"]) == 1
    out = capsys.readouterr().out
    assert "b.py" in out and "a.py" not in out


def test_minor_things_are_counted_and_shown_only_if_asked(project, capsys):
    (project / "app.py").write_text("try:\n    go()\nexcept Exception:\n    pass\n")
    assert main([]) == 0
    assert "agrega --todo" in capsys.readouterr().out
    main(["--todo"])
    assert "BARE-EXCEPT-HANDLER-PY" in capsys.readouterr().out


def test_the_whole_result_for_another_program(project, capsys):
    (project / "app.py").write_text(SQL)
    assert main(["--json"]) == 1
    told = json.loads(capsys.readouterr().out)
    finding = next(f for f in told["findings"] if f["rule_id"] == "FLOW-SQL")
    assert (finding["file"], finding["line"], finding["works"]) == ("app.py", SQL_LINE, True)
    assert finding["attack"] in finding["result"]
    assert told["not_reviewed"] == []


def test_the_result_github_reads(project, capsys):
    (project / "app.py").write_text(SQL)
    main(["--sarif", "out.sarif"])
    run = json.loads(Path("out.sarif").read_text())["runs"][0]
    result = next(r for r in run["results"] if r["ruleId"] == "FLOW-SQL")
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == SQL_LINE
    assert result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert {r["ruleId"] for r in run["results"]} == {r["id"] for r in run["tool"]["driver"]["rules"]}


def test_what_python_says_about_the_program_does_not_get_in_the_way(project):
    """En otro proceso, porque pytest se queda con los avisos de Python."""
    (project / "app.py").write_text(
        'from flask import request\nPATTERN = "\\d+"\n\n@app.get("/x")\ndef x():\n'
        '    return str(eval("1" + request.args["q"].replace("(", "\\\\(")))\n')
    run = subprocess.run([sys.executable, "-m", "aios.cli.dowser"], capture_output=True, text=True, timeout=60)
    assert "FLOW-" in run.stdout and run.stderr == ""


def test_an_exception_someone_approved_is_said_out_loud(project, capsys):
    (project / "app.py").write_text(PICKLE)
    found = next(f for f in review(project).findings if f.rule_id == "FLOW-DESERIALIZE")
    (project / "aios-suppressions.json").write_text(json.dumps({"suppressions": [
        {"rule_id": found.rule_id, "file": found.file, "line": found.line, "reason": "sólo lo usa la red interna"}]}))
    main([])
    out = capsys.readouterr().out
    assert "FLOW-DESERIALIZE" not in out and "1 con excepción aprobada" in out


# ── Lo que no se revisa se dice ──────────────────────────────────────────────────────────────────────────


def test_generated_folders_are_skipped_and_own_code_is_not(tmp_path):
    for folder in ("bin", "web/dist", "lib/other", "node_modules/x"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "app.py").write_text(SQL)
    (tmp_path / "web/package.json").write_text("{}")   # dist/ la escribió una herramienta
    (tmp_path / "lib/other/.git").mkdir()              # otro repositorio
    result = review(tmp_path)
    assert {f.file for f in result.findings} == {"bin/app.py"}   # ahí no hay ningún proyecto de .NET que la genere
    assert result.skipped == ["lib/other", "web/dist"]


def test_a_link_out_of_the_project_is_not_followed(tmp_path):
    (tmp_path / "outside.py").write_text(SQL)
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").symlink_to(tmp_path / "outside.py")
    assert review(project).files == 0


def test_a_file_too_big_or_that_cannot_be_read_is_said(tmp_path):
    (tmp_path / "big.py").write_text(CLEAN + "#" * 200)
    (tmp_path / "broken.py").write_text("def f(:\n")
    result = review(tmp_path, {**security_gate.DEFAULT_CONFIG, "max_file_size_bytes": 100})
    assert (result.too_big, result.unread) == (["big.py"], ["broken.py"])
    assert result.gaps == ["1 archivo demasiado grande", "1 archivo de Python que no se pudo leer"]


@pytest.mark.skipif(sys.platform == "win32", reason="el reloj que corta la regla no existe en Windows")
def test_a_rule_that_takes_forever_is_cut_and_said(tmp_path, monkeypatch):
    never_ends = ("CWE-0", re.compile(r"(a+)+$"), "SLOW", "HIGH", "", None)
    monkeypatch.setattr(security_gate, "_DETECTORS", [never_ends])
    monkeypatch.setattr(security_gate, "_REGEX_TIMEOUT_SECONDS", 1)
    (tmp_path / "long.js").write_text("a" * 60 + "!")
    result = review(tmp_path)
    assert result.slow == ["long.js"]
    assert result.gaps == ["1 archivo donde una regla tardó demasiado"]


# ── Lo que está por guardarse ────────────────────────────────────────────────────────────────────────────


def git(folder: Path, *arguments: str) -> subprocess.CompletedProcess:
    """git sin la configuración de quien corre las pruebas, y con `aios` y `dowser` en la ruta, que usa el gancho."""
    environment = {**os.environ, "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_AUTHOR_NAME": "x", "GIT_AUTHOR_EMAIL": "x@example.com",
                   "GIT_COMMITTER_NAME": "x", "GIT_COMMITTER_EMAIL": "x@example.com"}
    return subprocess.run(["git", *arguments], cwd=folder, env=environment, capture_output=True, text=True, timeout=120)


@pytest.fixture
def repository(project):
    git(project, "init", "-q")
    (project / "app.py").write_text(CLEAN)
    git(project, "add", ".")
    assert git(project, "commit", "-q", "-m", "first").returncode == 0
    return project


def test_it_reviews_what_was_added_and_not_what_is_on_disk(repository):
    (repository / "app.py").write_text(SQL)
    assert main(["--staged"]) == 0                 # todavía no se agrega
    git(repository, "add", ".")
    (repository / "app.py").write_text(CLEAN)      # se arregló en el disco, pero no en lo agregado
    assert main(["--staged"]) == 1
    git(repository, "add", ".")
    assert main(["--staged"]) == 0


@pytest.mark.parametrize("name", ["año nuevo.py", "sub/dir/ñ.py", "[a].py"])
def test_names_that_git_writes_in_quotes(repository, name):
    path = repository / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(SQL)
    git(repository, "add", ".")
    assert main(["--staged"]) == 1


def test_a_file_that_was_renamed_and_edited(repository, capsys):
    (repository / "long.py").write_text(CLEAN * 40)
    git(repository, "add", ".")
    git(repository, "commit", "-q", "-m", "long")
    git(repository, "mv", "long.py", "moved.py")
    (repository / "moved.py").write_text(CLEAN * 40 + SHELL)
    git(repository, "add", ".")
    assert main(["--staged"]) == 1
    assert "moved.py" in capsys.readouterr().out


def test_the_data_reaches_a_file_that_did_not_change(repository, capsys):
    (repository / "store.py").write_text("import sqlite3\n\n\ndef find(n):\n    sqlite3.connect('a').execute('SELECT ' + n)\n")
    git(repository, "add", ".")
    git(repository, "commit", "-q", "-m", "store")
    (repository / "web.py").write_text("from flask import request\nimport store\n\nstore.find(request.args['n'])\n")
    git(repository, "add", ".")
    assert main(["--staged"]) == 1
    assert "store.py:5" in capsys.readouterr().out


def test_from_a_folder_inside_the_repository(repository, monkeypatch):
    (repository / "part").mkdir()
    (repository / "part" / "app.py").write_text(SQL)
    git(repository, "add", ".")
    monkeypatch.chdir(repository / "part")
    assert main(["--staged"]) == 1


def test_a_commit_that_only_changes_documents(repository):
    (repository / "notes.md").write_text("hola\n")
    git(repository, "add", ".")
    assert main(["--staged"]) == 0


@pytest.mark.skipif(sys.platform == "win32", reason="el gancho es de sh")
def test_the_hook_stops_a_real_commit(repository):
    assert install_git_hook(repository, "security")
    (repository / "load.py").write_text(PICKLE)
    git(repository, "add", ".")
    (repository / "load.py").write_text(CLEAN)     # el disco ya está bien; lo que se va a guardar, no
    refused = git(repository, "commit", "-m", "bad")
    assert refused.returncode != 0 and "commit DETENIDO" in refused.stdout + refused.stderr
    git(repository, "add", ".")
    accepted = git(repository, "commit", "-m", "good")
    assert accepted.returncode == 0, accepted.stdout + accepted.stderr
    assert git(repository, "log", "--format=%s").stdout.split() == ["good", "first"]
