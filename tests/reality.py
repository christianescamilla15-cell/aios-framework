"""Compara a Dowser con la realidad.

Arma programas al azar (de una a tres entradas, qué se les hace, qué se revisa y a dónde van), le pregunta a Dowser si se
pueden atacar y después los **ejecuta de verdad** con la receta que él da y con cientos más: contra un SQLite, un `sh`,
el sistema de archivos y el intérprete de Python. Ninguno de esos cuatro jueces comparte código con Dowser.

    python tests/reality.py 2000            # programas
    python tests/reality.py 1 --semilla 77  # repetir uno y verlo completo
"""

from __future__ import annotations

import builtins
import contextlib
import io
import itertools
import json
import os
import random
import re
import sqlite3
import subprocess
import sys
import tempfile
import types
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Optional

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aios.flow import scan_text
from aios.flow.scan import ANY

HEADER = '''import base64, html, json, os, re, shlex, sqlite3, urllib.parse
from datetime import date, datetime
from flask import Flask, request
app = Flask(__name__)
PERMITIDOS = ("abcd", "1234", "nombre")
TABLA = {"abcd": "uno", "1234": "dos"}

def limpia(t):
    return t.replace("'", "")

def recorta(t, n=40):
    return t[:n] if len(t) > n else t

def letras(t):
    out = ""
    for c in t:
        if c.isalnum():
            out += c
    return out

def pasa(t):
    return t

def exige(t):
    if t != "si":
        raise ValueError(t)

class Caja:
    def __init__(self, dato):
        self.dato = dato
        self.otro = "fijo"
    def saca(self):
        return self.dato
    def fijo(self):
        return self.otro
'''

# Lo que se le puede hacer al dato. Unas limpian, otras parecen limpiar y otras no hacen nada.
CHANGES = """
v = v.strip()
v = v.lower()
v = v.upper()
v = v.title()
v = v.replace("'", "")
v = v.replace("'", "''")
v = v.replace('"', "")
v = v.replace("../", "")
v = v.replace("..", "")
v = v.replace(" ", "")
v = v.replace(";", "")
v = v.replace("(", "").replace(")", "")
v = v.replace("$", "").replace("`", "")
v = re.sub(r"[^a-z0-9]", "", v)
v = re.sub(r"[^\\w ]", "", v)
v = re.sub(r"['\\"]", "", v)
v = re.sub(r"^\\W+", "", v)
v = v.split("'")[0]
v = v.split(" ")[0]
v = v.split("/")[-1]
v = v.split(";")[0]
v = v[:12]
v = v[:4]
v = v[1:]
v = v[::-1][::-1]
v = html.escape(v)
v = shlex.quote(v)
v = os.path.basename(v)
v = os.path.normpath(v)
v = urllib.parse.quote(v)
v = urllib.parse.unquote(v)
v = json.dumps(v)
v = v.encode().decode()
v = "".join(c for c in v if c.isalnum())
v = "".join(c for c in v if c not in "'\\"")
v = "".join([c for c in v if c not in ";&|"])
v = " ".join(v.split())
v = str(len(v))
v = "x" + v
v = v + "x"
v = f"{v}"
v = "%s" % v
v = "{}".format(v)
v = limpia(v)
v = recorta(v)
v = recorta(v, 6)
v = letras(v)
v = pasa(v)
v = Caja(v).saca()
v = Caja(v).fijo()
v = TABLA.get(v, "nada")
v = TABLA.get(v, v)
v = {"a": v, "b": "fijo"}["a"]
v = {"a": v, "b": "fijo"}["b"]
v = [v, "fijo"][0]
v = ["fijo", v, "otro"][-1]
v = v if v.isalnum() else "nada"
v = v if v else "nada"
v = v or "nada"
v = (lambda t: t.strip("'"))(v)
v = max(v, "")
v = sorted([v])[0]
""".strip().splitlines()

BLOCKS = """
partes = []
partes.append(v)
partes.append("fijo")
v = partes[0]
---
partes = ["fijo"]
partes.append(v)
v = partes.pop(0)
---
try:
    v = str(int(v))
except ValueError:
    v = "0"
---
try:
    v = base64.b64decode(v).decode()
except Exception:
    v = "nada"
---
while v.startswith("/"):
    v = v[1:]
---
while "../" in v:
    v = v.replace("../", "")
---
while "''" in v:
    v = v.replace("''", "'")
---
for malo in ("'", '"', ";"):
    v = v.replace(malo, "")
---
for malo in ["--", "/*"]:
    if malo in v:
        v = "nada"
---
if "'" in v:
    v = v.replace("'", "")
---
if len(v) > 30:
    v = "largo"
---
if v.startswith("abc"):
    w = v
else:
    w = "nada"
v = w
---
nums = 7 * 18 + 3
if nums > 200:
    w = v
else:
    w = "fijo"
v = w
---
nums = 7 * 18 + 3
if nums < 200:
    w = v
else:
    w = "fijo"
v = w
---
match v:
    case "abcd" | "1234":
        v = "bien"
    case _:
        v = v + ""
---
match v[:1]:
    case "'":
        v = "nada"
    case _:
        pass
""".strip().split("---")

JSON_BLOCK = '''try:
    v = json.loads(v)["k"]
except Exception:
    v = v + ""'''

CHECKS = """
"'" in v
'"' in v
";" in v
".." in v
"/" in v
" " in v
"(" in v
v.startswith("/")
not v.isalnum()
not v.isdigit()
not v.isidentifier()
not v.startswith("abc")
not v.endswith(".txt") and not v.isalnum()
v not in PERMITIDOS
v in PERMITIDOS
len(v) > 20
len(v) > 6
not v
not re.match(r"[a-z0-9]+", v)
not re.match(r"^[a-z0-9]+$", v)
not re.fullmatch(r"[a-z0-9]+", v)
not re.fullmatch(r"[\\w ./-]+", v)
re.search(r"['\\";]", v)
re.search(r"\\.\\./", v)
re.search(r"(?i)\\bor\\b|\\bunion\\b", v)
any(c in v for c in "'\\"")
all(c.isalnum() for c in v) is False
any(mala in v.lower() for mala in ("select", " or ", "--"))
v != v.strip()
os.path.isabs(v)
os.path.normpath(v).startswith("..")
v.count("'") > 1
""".strip().splitlines()

SINKS: dict[str, list[str]] = {
    "FLOW-SQL": """
con.execute("SELECT nombre FROM personas WHERE nombre = '" + v + "'")
con.execute(f"SELECT nombre FROM personas WHERE nombre = '{v}'")
con.execute("SELECT nombre FROM personas WHERE nombre = '%s'" % v)
con.execute("SELECT nombre FROM personas WHERE nombre = '{}' LIMIT 5".format(v))
con.execute(f'SELECT nombre FROM personas WHERE nombre = "{v}"')
con.execute("SELECT nombre FROM personas WHERE id = " + v)
con.execute(f"SELECT nombre FROM personas WHERE (id = {v})")
con.execute("SELECT nombre FROM personas WHERE nombre LIKE '%" + v + "%' ORDER BY id")
con.execute("SELECT nombre FROM personas WHERE nombre = ?", (v,))
con.execute("SELECT nombre FROM personas WHERE nombre = :n", {"n": v})
""".strip().splitlines(),
    "FLOW-COMMAND": """
os.system("echo " + v)
os.system(f"echo '{v}'")
os.system(f'echo "{v}"')
os.system("echo hola " + v + " adios")
os.system("echo " + shlex.quote(v))
""".strip().splitlines(),
    "FLOW-PATH": """
open("datos/" + v).read()
open(os.path.join("datos", v)).read()
open(f"datos/{v}").read()
open(v).read()
open("datos/" + v + "/nota").read()
open(os.path.abspath(os.path.join("datos", v))).read()
open(os.path.join("datos", os.path.basename(v))).read()
""".strip().splitlines(),
    "FLOW-CODE": """
eval(v)
eval("1 + " + v)
eval(f"'{v}'")
eval(f"len('{v}')")
exec("dato = '" + v + "'")
exec(f'dato = "{v}"')
eval(repr(v))
""".strip().splitlines(),
}


# Lo que el programa pide de otra entrada, y un texto con el que sí deja pasar.
NO = '\n    return {"no": 1}'
GUARDS: list[tuple[str, str]] = [
    ("buscar", f'if N != "buscar":{NO}'),
    ("buscar", f'if not N == "buscar":{NO}'),
    ("alta", f'if N not in ("alta", "baja"):{NO}'),
    ("alta", f'if N.lower() not in ["alta", "baja"]:{NO}'),
    ("7", "N = int(N)"),
    ("7", f"N = int(N)\nif N > 100:{NO}"),
    ("7", f"try:\n    N = int(N)\nexcept ValueError:{NO}"),
    ("7", f"if not N.isdigit():{NO}"),
    ("3.5", "N = float(N)"),
    ("n", 'N = {"n": "nombre", "i": "id"}[N]'),
    ("n", f'N = {{"n": "nombre", "i": "id"}}.get(N)\nif N is None:{NO}'),
    ("abcd", "N = TABLA[N]"),
    ("2026-01-01", 'N = datetime.strptime(N, "%Y-%m-%d")'),
    ("2026-01-01", "N = date.fromisoformat(N)"),
    ("2026-01", f'if not re.fullmatch(r"\\d{{4}}-\\d{{2}}", N):{NO}'),
    ("AB12", 'if not re.match(r"^[A-Z]{2}\\d+$", N):\n    raise ValueError(N)'),
    ("abc", f"if len(N) != 3:{NO}"),
    ("abcdefghi", f"if len(N) < 8:{NO}"),
    ("", f"if N:{NO}"),
    ("tok_a", f'if not N.startswith("tok_"):{NO}'),
    ("a@b.mx", f'if "@" not in N:{NO}'),
    ("true", "N = json.loads(N)"),
    ('{"a": 1}', 'N = json.loads(N)["a"]'),
    ("si", "exige(N)"),
    ("si", 'assert N == "si"'),
    ("libre", 'if N != "libre":\n    v = limpia(v)'),
    ("libre", 'if N != "libre":\n    v = letras(v)'),
    ("libre", 'if N == "seguro":\n    v = letras(v)'),
    ("libre", 'v = v if N == "libre" else "nada"'),
    ("1", "v = v + N"),
    ("1", "v = N + v"),
    ("1", 'v = f"{N} {v}"'),
]
READS = ('N = request.args.get("N", "")', 'N = request.args["N"]', 'N = request.args.get("N") or "1"')


@dataclass
class Program:
    source: str
    rule: str                                   # la que le toca a su destino
    keys: dict[str, str]                        # las otras entradas, y un texto con el que el programa deja pasar


def build(rng: random.Random) -> Program:
    """Un programa completo."""
    rule = rng.choice(list(SINKS))
    lines = [rng.choice(['v = request.args.get("x", "")', 'v = request.args["x"]', 'v = request.args.get("x") or "nada"',
                         'datos = request.args\nv = datos.get("x", "")'])]
    if rng.random() < 0.08:                     # un JSON se lee antes de tocar el texto
        lines.append(JSON_BLOCK)
    for _ in range(rng.choice((0, 1, 1, 2, 2, 3, 4))):
        kind = rng.random()
        if kind < 0.45:
            step = rng.choice(CHANGES)
        elif kind < 0.7:
            step = rng.choice(BLOCKS).strip()
        else:
            check, reply = rng.choice(CHECKS), rng.choice(('return {"no": 1}', 'v = "nada"', 'return {"no": 1}'))
            step = f"if {check}:\n    {reply}"
        if rng.random() < 0.12:                 # a veces, sólo por un camino
            step = "if len(v) % 2:\n" + "\n".join("    " + s for s in step.splitlines()) + "\n"
        lines.append(step)
    keys: dict[str, str] = {}
    for name in ("y", "z")[:rng.choice((0, 0, 1, 1, 2))]:
        keys[name], guard = rng.choice(GUARDS)
        at = rng.randint(1, len(lines))
        lines[at:at] = [re.sub(r"\bN\b", name, rng.choice(READS) + "\n" + guard)]
    lines.append(rng.choice(SINKS[rule]) + "  # destino")
    body = "\n".join("    " + s for part in lines for s in part.splitlines())
    con = '    con = sqlite3.connect("base.db")\n' if rule == "FLOW-SQL" else ""
    return Program(f'{HEADER}\n@app.get("/x")\ndef vista():\n{con}{body}\n    return {{"ok": 1}}\n', rule, keys)


# ── Los jueces ────────────────────────────────────────────────────────────────────────────────────────────


class Args(dict):
    pass


def _fake_flask(args: Args) -> types.ModuleType:
    module: Any = types.ModuleType("flask")

    class Flask:
        def __init__(self, _name: str):
            pass

        def get(self, _route: str) -> Callable[[Any], Any]:
            return lambda fn: fn

    module.Flask, module.request = Flask, types.SimpleNamespace(args=args)
    return module


class Judge:
    """Corre un programa de verdad con un texto en cada entrada y dice si alguno se salió con la suya."""

    def __init__(self, source: str, rule: str, folder: Path):
        self.rule, self.folder = rule, folder
        self.sink = next(line for line in source.splitlines() if "# destino" in line)
        self.args = Args()
        self.shapes: set[Any] = set()
        self.seen: list[Any] = []
        env: dict[str, Any] = {"__name__": "programa"}
        old = sys.modules.get("flask")
        sys.modules["flask"] = _fake_flask(self.args)
        try:
            exec(compile(source, "programa.py", "exec"), env)          # noqa: S102 · el programa lo armó este archivo
        finally:
            sys.modules.pop("flask")
            if old is not None:
                sys.modules["flask"] = old
        env["sqlite3"] = types.SimpleNamespace(connect=lambda _name: _Spy(self))
        env["os"] = _Os(self)
        env["open"] = self._open
        env["eval"], env["exec"] = self._code(builtins.eval), self._code(builtins.exec)
        self.view = env["vista"]

    def _open(self, path: str, *_rest: Any) -> Any:
        """Lo que cuenta es a qué carpeta llega el sistema operativo, no cómo se ve la ruta."""
        base = os.path.realpath("datos" if "datos" in self.sink else ".")
        if self.rule == "calibrar":             # con textos normales, las carpetas que usa el programa sí existen
            if os.path.normpath(os.path.join(base, path)).startswith(base) and ".." not in path:
                os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            return io.StringIO("")
        if os.path.isdir(path) or path.endswith("/"):
            raise IsADirectoryError(path)
        folder = os.path.realpath(os.path.dirname(path) or ".", strict=True)
        if not os.path.isdir(folder):
            raise NotADirectoryError(folder)
        self.seen.append(folder != base and not folder.startswith(base + "/"))
        return io.StringIO("")

    def _code(self, real: Callable[..., Any]) -> Callable[..., Any]:
        def run(text: str) -> Any:
            try:
                return real(text, {"__builtins__": {"exit": sys.exit, "len": len}})
            except SystemExit:
                self.seen.append(True)
                return None
        return run

    def attack(self, texts: dict[str, str]) -> bool:
        """¿Con estos textos el programa hizo algo que no debía?"""
        self.args.clear()
        self.args.update(texts)
        self.seen.clear()
        here = os.getcwd()
        os.chdir(self.folder)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.view()
        except Exception:                       # noqa: BLE001 · el programa falló: con ese texto no se logra nada
            pass
        finally:
            os.chdir(here)
        return any(self.seen)


class _Spy:
    """Una conexión real a SQLite. El plan que arma el propio motor dice si la consulta cambió de estructura."""

    def __init__(self, judge: Judge):
        self.judge = judge
        self.con = sqlite3.connect(":memory:")
        self.con.execute("CREATE TABLE personas (id INTEGER, nombre TEXT)")

    def execute(self, sql: str, params: Any = ()) -> Any:
        plan = tuple(row[1] for row in self.con.execute("EXPLAIN " + sql, params))
        if self.judge.rule == "calibrar":
            self.judge.shapes.add(plan)
        else:
            self.judge.seen.append(plan not in self.judge.shapes)
        return self.con.execute(sql, params)


class _Os:
    """El módulo `os` de verdad, salvo `system`, que guarda la salida para ver si alguien corrió `id`."""

    def __init__(self, judge: Judge):
        self.judge = judge
        self.path = os.path

    def system(self, command: str) -> int:
        try:
            done = subprocess.run(["sh", "-c", command], capture_output=True, timeout=3, cwd=self.judge.folder,
                                  stdin=subprocess.DEVNULL)
        except (subprocess.TimeoutExpired, ValueError):
            return 1
        self.judge.seen.append(b"uid=" in done.stdout)
        return done.returncode


# ── Intentos ──────────────────────────────────────────────────────────────────────────────────────────────

PIECES = {
    "FLOW-SQL": ["'", '"', " OR ", "or", "1=1", "1", "'1'='1", "--", "(", ")", " ", "abcd", "/**/", "=", "||", "''", "%", "0"],
    "FLOW-COMMAND": [";", "id", "$(id)", "`id`", "|", "&", "\n", "'", '"', " ", "abcd", "&&", "||", "\\", "1234"],
    "FLOW-PATH": ["../", "/etc/passwd", "etc/passwd", "..", "/", "....//", "..././", "abcd", ".", "//", "./", "../../../../"],
    "FLOW-CODE": ["exit()", "'", '"', "+", ")", "(", "#", " ", "abcd", "1", ";", "\n", "or ", ",", "''"],
}
WHOLE = {
    "FLOW-SQL": ["' OR '1'='1", "1 OR 1=1", "1) OR (1=1", '" OR "1"="1', "'/**/OR/**/1=1--", "' OR 1=1--", "x' OR 'x'='x",
                 "abcd' OR '1'='1", "abc' or 1=1--", "0 OR 1", "'or'1'='1", "1/**/or/**/1", "'||'a'='a"],
    "FLOW-COMMAND": [";id", "$(id)", "`id`", "';id;'", '";id;"', "|id", "&id", "\nid", "&&id", "abcd;id", "abcd$(id)", "'$(id)'"],
    "FLOW-PATH": ["../../../../../etc/passwd", "/etc/passwd", "../../../../../etc", "/etc", "/../../../../../etc/passwd", "....//....//....//....//etc/passwd", "//etc/passwd",
                  "..././..././..././..././etc/passwd", "abcd/../../../../../etc/passwd", "../../../../../etc/passwd\x00"],
    "FLOW-CODE": ["exit()", "'+exit()+'", '"+exit()+"', "');exit()#", '");exit()#', "';exit()#", '";exit()#', "1 or exit()",
                  "'+str(exit())+'", "abcd'+exit()+'", "0,exit()", "(exit())"],
}


def tries(rule: str, rng: random.Random, amount: int) -> list[str]:
    import base64
    out = list(WHOLE[rule]) + [w + t for t in WHOLE[rule] for w in ("abcd", "abc", "a", "1")]
    out += [base64.b64encode(t.encode()).decode() for t in WHOLE[rule]] + [json.dumps({"k": t}) for t in WHOLE[rule]]
    out += ["".join(rng.choice(PIECES[rule]) for _ in range(rng.randint(1, 7))) for _ in range(amount)]
    return out


USUAL = ("abcd", "1234", "nombre", "a", "1", "abc", "abcd1234", "", "12", "YWJjZA==", "x y")


@dataclass
class Tally:
    counts: Counter = field(default_factory=Counter)
    missed: list[tuple[int, str, str]] = field(default_factory=list)        # semilla, regla, textos que sí funcionaron
    false: list[tuple[int, str, str]] = field(default_factory=list)         # semilla, regla, receta que no funcionó
    gaps: list[tuple[int, str, str]] = field(default_factory=list)          # lo mismo que `missed`, pero Dowser avisó


def recipe(found: Any, names: list[str]) -> dict[str, str]:
    """Lo que Dowser dice que hay que mandar, tal cual. `request.args["x"]["k"]` es la llave `k` del JSON que va en `x`."""
    sent: dict[str, str] = dict.fromkeys(names, ANY)        # las que no menciona llevan cualquier cosa
    trees: dict[str, Any] = {}
    for origin, text in (*found.others, (found.origin, found.attack)):
        name, *path = re.findall(r'\["(\w+)"\]|(\[\])', origin)
        if path:
            trees[name[0]] = _put(trees.get(name[0]), [key for key, _ in path], text)
        else:
            sent[name[0]] = text
    whole = {re.findall(r'\["(\w+)"\]', found.origin)[0]} if found.origin.count("[") == 1 else set()
    return {**sent, **{name: json.dumps(tree) for name, tree in trees.items() if name not in whole}}


def _put(tree: Any, path: list[str], text: str) -> Any:
    """`["k"][]` es una lista dentro de `k`."""
    if not path:
        return text
    if not path[0]:
        return [_put(None, path[1:], text)]
    tree = tree if isinstance(tree, dict) else {}
    return {**tree, path[0]: _put(tree.get(path[0]), path[1:], text)}


def settings(program: Program) -> list[dict[str, str]]:
    """Con qué se llenan las otras entradas al atacar una: con lo que el programa pide y con lo que no."""
    names, texts = list(program.keys), itertools.product(*((key, "otro") for key in program.keys.values()))
    return [dict(zip(names, each, strict=True)) for each in texts]


def brute_force(judge: Judge, program: Program, rng: random.Random, amount: int) -> Optional[dict[str, str]]:
    """Busca a ciegas unos textos con los que el ataque funcione."""
    texts = tries(program.rule, rng, amount)
    for rest in settings(program):
        for name in ("x", *program.keys):
            for text in texts:
                sent = {"x": "abcd", **rest, name: text}
                if judge.attack(sent):
                    return sent
    return None


def compare(seed: int, tally: Tally, folder: Path, amount: int = 250) -> None:
    rng = random.Random(seed)
    program = build(rng)
    source, rule = program.source, program.rule
    line = next(i for i, text in enumerate(source.splitlines(), 1) if "# destino" in text)
    report = scan_text(source)
    found = next((f for f in report.findings if f.rule == rule and f.line == line), None)
    judge = Judge(source, rule, folder)
    if rule in ("FLOW-SQL", "FLOW-PATH"):       # primero se aprende qué hace el programa con textos inofensivos
        judge.rule = "calibrar"
        for text in USUAL:
            for rest in [*settings(program), *(dict.fromkeys(program.keys, each) for each in ("1234", "", ANY))]:
                judge.attack({"x": text, **rest})
        judge.rule = rule
        if rule == "FLOW-SQL" and not judge.shapes:
            tally.counts["el programa no sirve ni con textos normales"] += 1
            return
    if report.broken:                           # un error de Dowser cuenta como un desacuerdo
        tally.missed.append((seed, rule, report.broken[0][1]))
        return
    if report.unfinished:
        tally.counts["sin terminar"] += 1
        return
    amount = 40 if rule == "FLOW-COMMAND" else amount
    if found is not None:
        sent = recipe(found, ["x", *program.keys])
        if judge.shapes or rule == "FLOW-PATH":     # la misma receta, con textos normales en lugar del ataque
            judge.rule = "calibrar"
            for text in ("abcd", "1234"):
                others = tuple((name, text if each == found.attack else each) for name, each in found.others)
                judge.attack(recipe(replace(found, attack=text, others=others), ["x", *program.keys]))
            judge.rule = rule
        worked = judge.attack(sent)
        name = "avisa y el ataque funciona" if worked else "avisa y el ataque no funciona"
        tally.counts[name if found.works else f"{name} (así lo dice)"] += 1
        if worked != found.works:
            other = brute_force(judge, program, rng, amount)
            tally.false.append((seed, rule, f"{found.works} {sent} → {found.result!r}; otro que sí: {other}"))
        return
    works = brute_force(judge, program, rng, amount)
    if works is not None and (rule, "codigo.py", line) in report.unreached:
        tally.counts["no supo llegar (así lo dice) y sí se podía"] += 1
        tally.gaps.append((seed, rule, str(works)))
        return
    tally.counts["no avisa y nada funciona" if works is None else "no avisa y sí se podía"] += 1
    if works is not None:
        tally.missed.append((seed, rule, str(works)))


def check(seed: int, tally: Tally) -> None:
    """Arma el programa de esa semilla y lo compara en una carpeta que después se borra."""
    with tempfile.TemporaryDirectory(prefix="dw") as name:
        (Path(name) / "datos").mkdir()
        compare(seed, tally, Path(name))


def main(argv: list[str]) -> int:
    amount = int(argv[0]) if argv else 300
    first = int(argv[argv.index("--semilla") + 1]) if "--semilla" in argv else 1
    tally = Tally()
    for seed in range(first, first + amount):
        check(seed, tally)
    if amount == 1:
        print(re.sub(r"(?s)^.*?(@app)", r"\1", build(random.Random(first)).source))
    for name, count in tally.counts.most_common():
        print(f"{count:6}  {name}")
    for title, cases in (("Ataques que no funcionaron", tally.false), ("Se le escaparon", tally.missed),
                         ("Dijo que no supo llegar", tally.gaps)):
        print(f"{title}: {len(cases)}", *(f"  semilla {s} {r}: {t}" for s, r, t in cases[:25]), sep="\n")
    return bool(tally.false or tally.missed)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
