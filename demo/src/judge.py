"""Las dos mitades de la demo, en el Python que corre dentro del navegador.

`examine` es Dowser: lee el programa y dice con qué texto se entra. `visit` corre el programa de verdad, con Flask, y le hace
esa petición. La segunda no sabe nada de la primera, así que puede desmentirla.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import sqlite3
import sys
import types
from pathlib import Path
from typing import Any
from urllib.parse import quote

from aios.english import RULES as ENGLISH
from aios.flow import scan_text
from aios.flow.rules import RULES as SPANISH
from aios.words import Language

FILE = "app.py"
RANK = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def furnish() -> None:
    """Lo que hay en el disco de este servidor, que es de mentira y vive en la memoria de la página."""
    if sys.platform != "emscripten":
        raise RuntimeError("sólo en el navegador: aquí escribiría en el disco de verdad")
    for path, text in {
        "/srv/menu/today.txt": "Pumpkin soup, 95 pesos\n",
        "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nana:x:1000:1000:Ana:/home/ana:/bin/sh\nshop:x:1001:1001::/srv:/bin/false\n",
    }.items():
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)
    Path("/srv/shop.db").unlink(missing_ok=True)
    with contextlib.closing(sqlite3.connect("/srv/shop.db")) as db:
        db.execute("CREATE TABLE orders (id INTEGER, customer TEXT, total INTEGER)")
        db.executemany("INSERT INTO orders VALUES (?, ?, ?)", [(1, "Ana", 420), (2, "Beto", 95), (3, "Carla", 1310), (4, "Diego", 780)])
        db.commit()


def examine(source: str, english: bool) -> str:
    say = Language(english)
    try:
        compile(source, FILE, "exec")
    except (SyntaxError, ValueError) as error:
        return json.dumps({"broken": f"{type(error).__name__}: {error}"})
    report = scan_text(source, FILE)
    rules = ENGLISH if english else SPANISH
    found = sorted(report.findings, key=lambda f: (RANK.index(f.severity), not f.works, f.line))
    return json.dumps({
        "findings": [{
            "rule": f.rule, "line": f.line, "title": rules[f.rule].title, "fix": rules[f.rule].fix, "shows": rules[f.rule].shows,
            "origin": f.origin, "trail": [line for _, line in f.trail], "attack": f.attack, "result": f.result, "works": f.works,
            "others": [[name, say.tell(text)] for name, text in f.others], "assumes": [say.tell(text) for text in f.assumes],
        } for f in found],
        "resisted": [[rule, line] for rule, _, line in report.resisted],
        "missed": len(report.unreached) + len(report.unfinished) + len(report.broken),
    })


# ── Correrlo ─────────────────────────────────────────────────────────────────────────────────────────────

_opened: list[str] | None = None


def _watch(event: str, details: tuple) -> None:
    if event == "open" and _opened is not None and isinstance(details[0], str) and not details[0].endswith((".py", ".pyc", ".zip")):
        _opened.append(details[0])                      # y no lo que abre Python para importar sus módulos


sys.addaudithook(_watch)

_INPUT = re.compile(r"""(?:\w+\.)?(args|form|values|cookies|headers|json)(?:\(\))?\[["'](.+?)["']\]""")
_IN_ROUTE = re.compile(r"(\w+) \((/.*)\)")


def _ask(app: Any, view: Any, sent: dict[str, str]) -> Any:
    """La petición que pone cada texto en su entrada: `request.args["name"]`, o `name (/users/<name>)` si va en la ruta."""
    path, method, asked = view.rule, "GET" if "GET" in view.methods else sorted(view.methods - {"OPTIONS", "HEAD"})[0], {}
    for place, text in sent.items():
        if inside := _INPUT.fullmatch(place):
            asked.setdefault(inside[1], {})[inside[2]] = text
        elif named := _IN_ROUTE.fullmatch(place):
            path = re.sub(rf"<(?:\w+:)?{named[1]}>", quote(text), path)
        else:
            raise LookupError(place)
    options: dict[str, Any] = {"method": method, "headers": asked.get("headers"), "query_string": {**asked.get("args", {}), **asked.get("values", {})}}
    if "form" in asked:
        options["data"] = asked["form"]
    if "json" in asked:
        options["json"] = asked["json"]
    client = app.test_client()
    for name, text in asked.get("cookies", {}).items():
        client.set_cookie(name, text)
    return client.open(path, **options)


def _view(app: Any, line: int) -> Any:
    """La ruta en la que está ese renglón: la última función que empieza antes."""
    begins = [(app.view_functions[rule.endpoint].__code__.co_firstlineno, rule) for rule in app.url_map.iter_rules()
              if rule.endpoint != "static"]
    if not begins:
        raise LookupError("@app.get")
    return max([pair for pair in begins if pair[0] <= line] or begins, key=lambda pair: pair[0])[1]


def visit(source: str, line: int, sent: str) -> str:
    """Arranca el programa y le hace la petición. Lo que conteste, lo que abra o el error con que termine."""
    global _opened
    import flask

    module = types.ModuleType("app")
    sys.modules["app"] = module
    out: dict[str, Any] = {}
    printed = io.StringIO()
    try:
        with contextlib.redirect_stdout(printed):
            # Es el programa del visitante y corre en su propio navegador: `furnish` no deja usar esto en ningún otro lado.
            # nosemgrep: python.lang.security.audit.exec-detected.exec-detected
            exec(compile(source, FILE, "exec"), module.__dict__)  # noqa: S102
            app = next(value for value in vars(module).values() if isinstance(value, flask.Flask))
            app.config["PROPAGATE_EXCEPTIONS"] = True
            _opened = []
            answer = _ask(app, _view(app, line), json.loads(sent))
        out = {"status": answer.status_code, "body": answer.get_data(as_text=True)[:2000], "goes": answer.headers.get("Location", ""),
               "html": "html" in (answer.content_type or "")}
    except LookupError as error:
        out = {"unable": str(error)} if not isinstance(error, (KeyError, IndexError)) else {"error": f"{type(error).__name__}: {error}"}
    except StopIteration:
        out = {"unable": "Flask"}
    except (Exception, SystemExit) as error:  # noqa: BLE001 · un `exit()` del programa también es una respuesta
        out = {"error": f"{type(error).__name__}: {error}"}
    finally:
        opened, _opened = _opened or [], None
    return json.dumps({**out, "opened": opened, "printed": printed.getvalue()[:500]})


furnish()
