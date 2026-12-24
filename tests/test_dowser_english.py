"""`dowser --en`: dice lo mismo que en español, y no se le escapa ninguna frase sin traducir."""

from __future__ import annotations

import ast
import json
import pickle
import re
import string
from pathlib import Path

import pytest

from aios.cli import dowser
from aios.cli.dowser import as_sarif, main
from aios.core.security_gate import _DETECTORS, Review, explain, review
from aios.english import PHRASES, RULES, SHAPES
from aios.flow.rules import RULES as SPANISH_RULES
from aios.words import Language, Phrase
from tests.ejemplos import SQL

ENGLISH = Language(english=True)
HOME = Path(dowser.__file__).resolve().parents[1]
SOURCES = ("cli/dowser.py", "core/security_gate.py", "core/staged.py", "core/boundaries.py", "flow/scan.py")

# Un hallazgo con todo: ruta, otra entrada, algo que se supone, algo que no se pudo seguir y algo leve.
PROGRAM = '''import subprocess
from flask import Flask, request
from other import allowed
app = Flask(__name__)

@app.route("/users/<name>/logs")
def logs(name):
    if request.args.get("kind") != "full" or not allowed(name):
        return "no"
    subprocess.run(f"tail /var/log/{name}.log", shell=True)
    return "ok"

def total(db, where):
    return db.execute("SELECT * FROM t WHERE " + where)
'''


def _written() -> tuple[set[str], set[str]]:
    """Las frases que se dicen con `say("…")` o `Phrase("…")`, y todos los textos que hay en esos archivos."""
    said, every = set(), set()
    for name in SOURCES:
        for node in ast.walk(ast.parse((HOME / name).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                every.add(node.value)
            if isinstance(node, ast.Call) and node.args and isinstance(node.func, ast.Name) and node.func.id in ("say", "Phrase"):
                first = node.args[0]
                for option in (first.body, first.orelse) if isinstance(first, ast.IfExp) else (first,):
                    if isinstance(option, ast.Constant):
                        said.add(option.value)
    return said, every


def _fields(template: str) -> list[str]:
    return sorted(name for _, name, _, _ in string.Formatter().parse(template) if name)


def test_every_phrase_has_its_pair_and_none_is_left_over():
    said, every = _written()
    assert len(said) > 40
    assert said - set(PHRASES) == set()
    assert set(PHRASES) - every == set()
    assert set(dowser.NAMES.values()) | set(dowser.ORIGINS.values()) <= set(PHRASES)
    for spanish, english in PHRASES.items():
        assert _fields(spanish) == _fields(english), spanish


def test_every_rule_has_its_pair_and_none_is_left_over():
    assert set(RULES) == set(SPANISH_RULES)
    assert set(SHAPES) == {rule for _, _, rule, _, _, _ in _DETECTORS} - set(RULES)
    for rule_id, spanish in SPANISH_RULES.items():
        assert RULES[rule_id].title and RULES[rule_id].fix and RULES[rule_id].title != spanish.title, rule_id
        assert not re.search(r"[áéíóúñ¿¡]", " ".join(RULES[rule_id])), rule_id
    assert not [rule_id for rule_id, text in SHAPES.items() if not text or re.search(r"[áéíóúñ¿¡]", text)]


@pytest.mark.parametrize("many", [1, 2])
def test_what_could_not_be_reviewed(many):
    names = ["a"] * many
    gaps = Review(too_big=names, unread=names, unfinished=names, unreached=names, broken=[("a", "e")] * many, slow=names).gaps
    assert len(gaps) == 6
    assert all(gap.template in PHRASES and ENGLISH.tell(gap).startswith(f"{many} ") for gap in gaps)


def test_the_same_result_in_both_languages(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    Path("app.py").write_text(PROGRAM)
    said = {}
    for language, arguments in {"es": ["--todo"], "en": ["--en", "--all"]}.items():
        assert main(arguments) == 1
        said[language] = capsys.readouterr().out
    places = re.compile(r"app\.py:\d+|[A-Z]+-[A-Z-]+ · CWE-\d+")
    assert places.findall(said["es"]) == places.findall(said["en"])
    for part in ("enters by ", "sending ", "and also ", "it runs ", "assuming    that “allowed(name)” is true", "fix ", "rule "):
        assert part in said["en"]
    left = [text for text in PHRASES if "{" not in text and len(text) > 4 and re.search(rf"\b{re.escape(text)}\b", said["en"])]
    assert left == []
    assert not re.search(r"[áéíóúñ¿¡]", said["en"])


def test_data_that_looks_like_a_phrase_is_left_alone():
    assert ENGLISH.tell("ALTA") == "ALTA"
    assert ENGLISH.tell(Phrase("ALTA")) == "HIGH"
    assert ENGLISH.tell(Phrase("{name} vacío", name="{x} ALTA")) == "{x} ALTA empty"


def test_a_phrase_survives_being_copied():
    again = pickle.loads(pickle.dumps(Phrase("{name} vacío", name="{x}")))
    assert again == "{x} vacío" and ENGLISH.tell(again) == "{x} empty"


def test_for_another_program_and_for_github(tmp_path, capsys):
    (tmp_path / "app.py").write_text(SQL)
    main(["--en", "--json", str(tmp_path)])
    first = json.loads(capsys.readouterr().out)["findings"][0]
    assert first["title"] == RULES[first["rule_id"]].title and first["fix"] == RULES[first["rule_id"]].fix
    message = as_sarif(review(tmp_path).findings, ENGLISH)["runs"][0]["results"][0]["message"]["text"]
    assert message.startswith(RULES["FLOW-SQL"].title) and " Sending " in message and "Mandando" not in message
    assert explain("FORBIDDEN-LITERAL-acme", ENGLISH).title == "Text this project does not allow"


@pytest.mark.parametrize("arguments, reason", [
    (["missing"], "does not exist"), (["/etc/hostname"], "outside this folder"), (["--staged", "app.py"], "do not give it files"),
    (["--staged"], "repository"), ([], "no files to review"),
])
def test_what_went_wrong(tmp_path, monkeypatch, capsys, arguments, reason):
    monkeypatch.chdir(tmp_path)
    if "app.py" in arguments:
        Path("app.py").write_text("x = 1\n")
    assert main(["--en", *arguments]) == 2
    assert reason in capsys.readouterr().err


def test_the_help(capsys):
    with pytest.raises(SystemExit):
        main(["--en", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "It exits with 1 if there is something serious" in out and "carpeta" not in out
