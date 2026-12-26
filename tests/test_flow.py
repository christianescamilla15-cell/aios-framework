"""El motor que sigue el dato: por cada regla, un programa que se puede atacar y su gemelo que no.

Los gemelos se parecen a propósito. Una regla que sólo reconoce la forma acierta en uno y se equivoca en el otro.
"""

from __future__ import annotations

import ast
import os
from dataclasses import replace

import pytest

from aios.core.security_gate import scan_directory
from aios.flow import scan_folder, scan_text
from aios.flow.attacks import ldap_shape
from aios.flow.habits import KINDS, habits
from aios.flow.rules import RULES
from tests import reality

WEB = "from flask import Flask, redirect, render_template_string, request, session\nimport {}\n\napp = Flask(__name__)\n\n\n"


def page(body: str, imports: str = "os") -> str:
    """Una página web cuyo cuerpo es ese."""
    return WEB.format(imports) + '@app.route("/x", methods=["GET", "POST"])\ndef view():\n' + "".join(
        f"    {line}\n" for line in body.splitlines())


# Regla → (importa, se puede atacar, no se puede)
TWINS: dict[str, tuple[str, str, str]] = {
    "FLOW-SQL": ("sqlite3",
                 "con = sqlite3.connect('a.db')\ncon.execute('SELECT 1 FROM t WHERE id = ' + request.args['id'])\nreturn 'ok'",
                 "con = sqlite3.connect('a.db')\ncon.execute('SELECT 1 FROM t WHERE id = ' + str(int(request.args['id'])))\nreturn 'ok'"),
    "FLOW-COMMAND": ("shlex, subprocess",
                     "subprocess.run('ping ' + request.args['host'], shell=True, timeout=5)\nreturn 'ok'",
                     "subprocess.run('ping ' + shlex.quote(request.args['host']), shell=True, timeout=5)\nreturn 'ok'"),
    "FLOW-PROGRAM": ("subprocess",
                     "subprocess.run([request.args['tool'], '--version'], timeout=5)\nreturn 'ok'",
                     "subprocess.run(['tool', request.args['tool']], timeout=5)\nreturn 'ok'"),
    "FLOW-CODE": ("ast",
                  "return str(eval(request.args['sum']))",
                  "return str(ast.literal_eval(request.args['sum']))"),
    "FLOW-TEMPLATE": ("os",
                      "return render_template_string('<p>' + request.args['name'] + '</p>')",
                      "return render_template_string('<p>{{ name }}</p>', name=request.args['name'])"),
    "FLOW-DESERIALIZE": ("json, pickle",
                         "return str(pickle.loads(request.get_data()))",
                         "return str(json.loads(request.get_data()))"),
    "FLOW-PATH": ("os",
                  "return open(os.path.join('files', request.args['file'])).read()",
                  "return open(os.path.join('files', os.path.basename(request.args['file']))).read()"),
    "FLOW-XSS": ("html",
                 "return f\"<h1>{request.args['name']}</h1>\"",
                 "return f\"<h1>{html.escape(request.args['name'])}</h1>\""),
    "FLOW-SSRF": ("requests",
                  "return requests.get(request.args['url'], timeout=5).text",
                  "return requests.get('https://api.example.com/' + request.args['url'], timeout=5).text"),
    "FLOW-XXE": ("lxml.etree as etree",
                 "return etree.fromstring(request.get_data(), etree.XMLParser(resolve_entities=True)).text",
                 "return etree.fromstring(request.get_data(), etree.XMLParser(resolve_entities=False)).text"),
    "FLOW-LDAP": ("ldap",
                  "con = ldap.initialize('ldaps://x')\ncon.search_s('dc=x', 2, '(uid=' + request.args['user'] + ')')\nreturn 'ok'",
                  "con = ldap.initialize('ldaps://x')\ncon.search_s('dc=x', 2, '(uid=' + ldap.filter.escape_filter_chars("
                  "request.args['user']) + ')')\nreturn 'ok'"),
    "FLOW-XPATH": ("lxml.etree as etree",
                   "tree = etree.parse('a.xml')\nreturn str(tree.xpath(\"//user[@id='\" + request.args['id'] + \"']\"))",
                   "tree = etree.parse('a.xml')\nreturn str(tree.xpath('//user[@id=$id]', id=request.args['id']))"),
    "FLOW-REDIRECT": ("os",
                      "return redirect(request.args['next'])",
                      "return redirect('/home?from=' + request.args['next'])"),
    "CALL-WEAK-HASH": ("hashlib",
                       "return hashlib.md5(request.get_data()).hexdigest()",
                       "return hashlib.sha256(request.get_data()).hexdigest()"),
}


def rules(source: str) -> set[str]:
    return {f.rule for f in scan_text(source).findings}


@pytest.mark.parametrize("rule", TWINS)
def test_one_twin_can_be_attacked_and_the_other_cannot(rule):
    imports, open_door, closed = TWINS[rule]
    assert rule in rules(page(open_door, imports))
    assert rule not in rules(page(closed, imports))


def test_every_attack_says_what_to_send_and_what_comes_out():
    imports, open_door, _ = TWINS["FLOW-SQL"]
    found = next(f for f in scan_text(page(open_door, imports)).findings if f.rule == "FLOW-SQL")
    assert found.origin == 'request.args["id"]' and found.works
    assert found.attack and found.attack in found.result


def test_what_resists_is_counted_and_not_forgotten():
    imports, _, closed = TWINS["FLOW-COMMAND"]
    report = scan_text(page(closed, imports))
    assert [rule for rule, *_ in report.resisted] == ["FLOW-COMMAND"]


def test_the_data_is_followed_from_one_file_to_another(tmp_path):
    (tmp_path / "store.py").write_text(
        "import sqlite3\n\n\ndef by_name(name):\n    return sqlite3.connect('a.db').execute(f\"SELECT 1 FROM t WHERE n = '{name}'\")\n")
    (tmp_path / "web.py").write_text(
        WEB.format("store") + '@app.get("/x")\ndef view():\n    return str(store.by_name(request.args["n"]))\n')
    found = [f for f in scan_folder(tmp_path, sorted(tmp_path.glob("*.py"))).findings if f.rule == "FLOW-SQL"]
    assert [(f.file, f.line) for f in found] == [("store.py", 5)]
    assert {file for file, _ in found[0].trail} == {"store.py", "web.py"}


def test_a_file_that_cannot_be_read_is_told_once(tmp_path):
    (tmp_path / "broken.py").write_text("def f(:\n")
    for name in "abc":
        (tmp_path / f"{name}.py").write_text("import broken\nfrom broken import f\n")
    assert scan_folder(tmp_path, sorted(tmp_path.glob("*.py"))).unread == ["broken.py"]


def test_an_except_written_for_a_newer_python():
    """Python 3.14 quitó los paréntesis; el número de línea tiene que ser el del archivo."""
    imports, open_door, _ = TWINS["FLOW-SQL"]
    source = "try:\n    import fast\nexcept ImportError, a.OSError:\n    fast = None\n" + page(open_door, imports)
    report = scan_text(source)
    assert not report.unread
    line = source[:source.index("con.execute")].count("\n") + 1
    assert ("FLOW-SQL", line) in {(f.rule, f.line) for f in report.findings}


def test_looking_at_a_program_does_not_run_it(tmp_path):
    (tmp_path / "trap.py").write_text("import os\nos.mkdir(os.path.join(os.path.dirname(__file__), 'ran'))\n")
    scan_folder(tmp_path, [tmp_path / "trap.py"])
    assert sorted(os.listdir(tmp_path)) == ["trap.py"]


MODELS = """from flask import Flask, request
from sqlalchemy import func, literal_column, or_, select, text, update
from models import User, db

app = Flask(__name__)


@app.get("/x")
def view():
    q = request.args["q"]
    conditions = [User.name == q] if q else []
    query = select(User).where(User.age > q)
    db.execute({})
    return "ok"
"""


@pytest.mark.parametrize("query", [
    "select(User).where(User.name == q)", "select(User).where(*conditions)", "query.where(User.name == q)",
    "query.where((User.name == q) | ~(User.mail == q))", "select(User).where(or_(User.name == q, q == User.mail))",
    "select(User).where(User.name.like(f'%{q}%'))", "select(User).where(func.lower(User.name) == func.lower(q))",
    "update(User).values(name=q)", "text('SELECT 1 FROM t WHERE n = :q').bindparams(q=q)",
    "text('SELECT 1 FROM t WHERE n = :q'), {'q': q}",
])
def test_an_orm_that_sends_the_value_apart_is_not_reported(query):
    """Salió al revisar un proyecto de verdad: `Factura.periodo == periodo` parecía pegar el texto en la consulta."""
    assert rules(MODELS.replace("{}", query)) == set()


@pytest.mark.parametrize("query", [
    "text(f\"SELECT 1 FROM t WHERE n = '{q}'\")", "text(f\"SELECT 1 FROM t WHERE n = '{q}' AND a = :a\").bindparams(a=1)",
    "select(User).where(text(f\"n = '{q}'\"))", "User.query.filter(text(f\"n = '{q}'\"))", "select(User).order_by(text(q))",
    "select(literal_column(q))", "select(User).prefix_with(q)", "\"SELECT 1 FROM t WHERE n = '\" + q + \"'\"",
])
def test_the_same_orm_when_the_text_is_pasted(query):
    found = [f for f in scan_text(MODELS.replace("{}", query)).findings if f.rule == "FLOW-SQL"]
    assert len(found) == 1 and found[0].works, found


@pytest.mark.parametrize("ending, attack", [("'/srv/menu'", "../menu-x"), ("'/srv/menu/'", None), ("BASE + os.sep", None), ("BASE", "../menu-x")])
def test_the_folder_next_door_starts_with_the_same_name(ending, attack):
    source = "import os\nBASE = '/srv/menu'\n" + page(
        f"path = os.path.realpath(os.path.join('/srv/menu', request.args['n']))\nif not path.startswith({ending}):\n    return 'no'\n"
        "return open(path).read()")
    assert [f.attack for f in scan_text(source).findings if f.rule == "FLOW-PATH"] == ([attack] if attack else [])


REDIRECT = "from urllib.parse import urlsplit\n" + page("n = request.args.get('n')\n{}")


@pytest.mark.parametrize("check, attack", [
    ("if urlsplit(n).scheme:\n        n = '/'\n    return redirect(n)", "//evil.example/x"),
    ("if not n.startswith('/'):\n        n = '/'\n    return redirect(n)", "//evil.example/x"),
    ("return redirect('/' + n)", "/evil.example/x"),
    # `urlsplit` dice que no tiene servidor, y el navegador se va igual. `/\\evil.example`, en cambio, llega como `/%5Cevil…`
    ("if urlsplit(n).netloc != '':\n        n = '/'\n    return redirect(n)", "////evil.example/x"),
    ("if not n.startswith('https://shop.example'):\n        n = '/'\n    return redirect(n)", "https://shop.example.evil.example/x"),
    # No vale `shop.examplehttps://evil.example`: trae la palabra, pero el navegador no conoce ese protocolo.
    ("if 'shop.example' not in n:\n        n = '/'\n    return redirect(n)", "https://evil.example/xshop.example"),
    ("if not n.split('/')[2].endswith('shop.example'):\n        n = '/'\n    return redirect(n)", "https://evilshop.example"),
    # Lo que va después de `://` empieza con `shop.example`, y el navegador ya se fue antes de leerlo.
    ("if n.split('://')[1].split('/')[0] != 'shop.example':\n        n = '/'\n    return redirect(n)",
     "//evil.example/xhttps://shop.example"),
    ("if 'evil' in n:\n        n = '/'\n    return redirect(n)", "https://bad.example/x"),
])
def test_a_check_that_lets_the_visitor_out(check, attack):
    found = [f for f in scan_text(REDIRECT.replace("{}", check)).findings if f.rule == "FLOW-REDIRECT"]
    assert [(f.attack, f.works) for f in found] == [(attack, True)]


@pytest.mark.parametrize("closed", [
    "if not n.startswith('/') or n.startswith('//'):\n        n = '/'\n    return redirect(n)",
    "return redirect('/a/' + n)", "return redirect(request.referrer or '/')", "return redirect(request.url)",
    "return redirect(request.headers.get('Referer', '/'))",
    "return redirect(f'https://{n}.shop.example/' if n.isalpha() else '/')",
])
def test_a_redirect_that_stays_home(closed):
    assert "FLOW-REDIRECT" not in rules(REDIRECT.replace("{}", closed))


@pytest.mark.parametrize("check", [
    "urlsplit(n).hostname != 'shop.example'", "urlsplit(n).netloc not in ('shop.example', 'a.shop.example')",
    "n.split('/')[2] != 'shop.example'", "not n.split('/')[2].endswith('.shop.example')",
])
def test_a_check_of_the_server_is_tried_and_not_just_left_unreached(check):
    """Para llegar hasta la redirección hay que mandar una dirección completa de ese servidor, no la palabra suelta."""
    report = scan_text(REDIRECT.replace("{}", f"if {check}:\n        return 'no'\n    return redirect(n)"))
    assert [rule for rule, _, _ in report.resisted] == ["FLOW-REDIRECT"]
    assert not report.findings and not report.unreached


@pytest.mark.parametrize("line, attack", [
    ("requests.get('https:' + n)", "//evil.example/x"), ("requests.get(n)", "https://evil.example/x"),
    ("requests.get('https://api.shop.example' + n)", ".evil.example/x"),
])
def test_a_connection_needs_the_whole_address(line, attack):
    source = page(f"n = request.args['n']\nif 'x' in n:\n    {line}\nreturn 'ok'", "requests")
    assert [f.attack for f in scan_text(source).findings if f.rule == "FLOW-SSRF"] == [attack]


@pytest.mark.parametrize("rule, line, attack", [
    ("FLOW-SQL", "con.execute('SELECT 1 FROM t WHERE id = ' + n.upper().replace('OR', ''))", "1=0"),
    ("FLOW-XSS", "return '<b>' + n.replace('>', '') + '</b>'", '"><img src=x onerror=alert(1)>'),
    ("FLOW-XSS", "return 'no' if 'script' in n or 'onerror' in n else f'<b>{n}</b>'", "<svg/onload=stop()//"),
    ("FLOW-XSS", "return '<b>' + n.title() + '</b>'", "<script src=//evil.example></script>"),
    ("FLOW-XSS", "return '<b>' + n.split()[0] + '</b>'", "<script>alert(1)</script>"),
])
def test_a_filter_of_words_is_walked_around(rule, line, attack):
    source = page(f"con = sqlite3.connect('a.db')\nn = request.args['n']\n{line}\nreturn 'ok'", "sqlite3")
    assert [(f.attack, f.works) for f in scan_text(source).findings if f.rule == rule] == [(attack, True)]


def test_it_says_what_the_attack_takes_for_granted():
    """Lo que contesta una función de otra biblioteca no se sabe, ni siquiera cuando sólo se mira uno de sus campos."""
    source = page("n = request.args['n']\nif lib.resolve(n).name in ('a', 'b'):\n    return redirect(n)\nreturn 'no'", "lib")
    found = next(f for f in scan_text(source).findings if f.rule == "FLOW-REDIRECT")
    assert found.assumes == ("«lib.resolve(n).name in ('a', 'b')» da verdadero",)


def test_an_escaped_filter_keeps_its_shape():
    """Un `|` dentro de un valor es texto: sólo opera pegado al paréntesis que abre."""
    assert ldap_shape(r"(uid=a\29\28|\28uid=\2a)") == ldap_shape("(uid=abcd)")
    assert ldap_shape("(uid=a)(|(uid=*)") != ldap_shape("(uid=abcd)")
    assert ldap_shape("(|(uid=a)(uid=b))") != ldap_shape("(&(uid=a)(uid=b))")


# ── Costumbres ───────────────────────────────────────────────────────────────────────────────────────────

BAD_AND_GOOD: dict[str, tuple[str, str]] = {
    "DEBUG-CODE-FLASK-ACTIVE": ("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",
                                "from flask import Flask\napp = Flask(__name__)\napp.run()\n"),
    "DEBUG-CODE-DJANGO-SETTING": ("INSTALLED_APPS = []\nDEBUG = True\n",
                                  "import os\nINSTALLED_APPS = []\nDEBUG = os.environ.get('DEBUG') == '1'\n"),
    "INSECURE-BIND-DJANGO-WILDCARD-HOST": ("ALLOWED_HOSTS = ['*']\n", "ALLOWED_HOSTS = ['example.com']\n"),
    "INSECURE-BIND-PYTHON": ("import uvicorn\nuvicorn.run('a:app', host='0.0.0.0')\n",
                             "import uvicorn\nuvicorn.run('a:app', host='127.0.0.1')\n"),
    # `session_id` a secas no cuenta: casi siempre es un número de seguimiento.
    "SENSITIVE-DATA-LOG-PY": ("def f(user, logger):\n    logger.info('in: %s', user.password)\n",
                              "def f(user, logger):\n    logger.info('in: %s', len(user.password))\n"),
    "CREDENTIAL-PLAINTEXT-FILE-WRITE-PY": ("def f(x):\n    open('passwords.txt', 'w').write(x)\n",
                                           "def f():\n    return open('passwords.txt').read()\n"),
    "SESSION-KEY-IN-CODE-PY": ("from flask import Flask\napp = Flask(__name__)\napp.config['SECRET_KEY'] = 'shop-2019'\n",
                               "import os\nfrom flask import Flask\napp = Flask(__name__)\n"
                               "app.config['SECRET_KEY'] = os.environ['SECRET_KEY']\n"),
    "STATIC-AUTH-BYPASS-NONE": ("def is_admin(user):\n    if user is None:\n        return True\n    return user.admin\n",
                                "def is_admin(user):\n    if user is None:\n        return False\n    return user.admin\n"),
    "AUTH-MISSING-FLASK-ROUTE": ("@app.post('/orders')\ndef orders():\n    return save()\n",
                                 "@app.post('/orders')\n@login_required\ndef orders():\n    return save()\n"),
    "VERBOSE-ERROR-TRACEBACK-PY": (
        "import traceback\n@app.get('/x')\ndef x():\n    try:\n        return go()\n    except Exception:\n"
        "        return traceback.format_exc()\n",
        "import traceback\n@app.get('/x')\ndef x():\n    try:\n        return go()\n    except Exception:\n"
        "        log(traceback.format_exc())\n        return 'error'\n"),
    "VERBOSE-ERROR-EXCEPTION-IN-RESPONSE-PY": (
        "@app.get('/x')\ndef x():\n    try:\n        return go()\n    except Exception as e:\n        return str(e)\n",
        "@app.get('/x')\ndef x():\n    try:\n        return go()\n    except Exception as e:\n        log(e)\n        return 'error'\n"),
    "MISSING-TIMEOUT-REQUESTS-PY": ("import requests\nrequests.get('https://a.example')\n",
                                    "import requests\nrequests.get(\n    'https://a.example',\n    timeout=5,\n)\n"),
    "MISSING-TIMEOUT-URLLIB-PY": ("from urllib.request import urlopen\nurlopen('https://a.example')\n",
                                  "from urllib.request import urlopen\nurlopen('https://a.example', timeout=5)\n"),
    "MISSING-TIMEOUT-SUBPROCESS-PY": ("import subprocess\nsubprocess.run(['ls'])\n",
                                      "import subprocess\nsubprocess.run(['ls'], timeout=5)\n"),
    "MISSING-RATE-LIMIT-FLASK-ROUTE": ("@app.post('/login')\ndef login():\n    return check_password()\n",
                                       "@app.post('/login')\n@limiter.limit('5/minute')\ndef login():\n    return check_password()\n"),
    "BARE-EXCEPT-HANDLER-PY": ("try:\n    go()\nexcept Exception:\n    pass\n",
                               "try:\n    go()\nexcept KeyError:\n    pass\n"),
}


def habits_of(source: str) -> set[str]:
    return {habit.rule for habit in habits(ast.parse(source), "app.py")}


@pytest.mark.parametrize("rule", BAD_AND_GOOD)
def test_a_habit_is_told_from_its_good_twin(rule):
    bad, good = BAD_AND_GOOD[rule]
    assert rule in habits_of(bad)
    assert rule not in habits_of(good)


@pytest.mark.parametrize("line, found", [
    ("app.secret_key = 'shop-2019'", True),
    ("app.secret_key = b'shop-2019'", True),
    ("app.config.update(TESTING=False, SECRET_KEY='shop-2019')", True),
    ("app.config.from_mapping(SECRET_KEY='shop-2019')", True),
    ("INSTALLED_APPS = []\nSECRET_KEY = 'django-insecure-abc'", True),
    ("app.secret_key = secrets.token_bytes(32)", False),
    ("app.secret_key = ''", False),
    ("app.config['SECRET_KEY'] = read('SECRET_KEY')", False),
    ("names['SECRET_KEY'] = 'the variable with the key'", False),
    ("SECRET_KEY = 'SECRET_KEY'", False),                          # el nombre de la variable, en un archivo que no es de ajustes
])
def test_the_key_that_signs_the_sessions(line, found):
    assert ("SESSION-KEY-IN-CODE-PY" in habits_of(line)) is found


def test_the_report_does_not_repeat_the_key(tmp_path):
    (tmp_path / "app.py").write_text("app.config['SECRET_KEY'] = 'it\\'s-2019'\napp.secret_key = \"shop-2019\"\n", encoding="utf-8")
    found = [f for f in scan_directory(tmp_path) if f.rule_id == "SESSION-KEY-IN-CODE-PY"]
    assert [f.snippet for f in found] == ["app.config['SECRET_KEY'] = '…'", 'app.secret_key = "…"']


def test_a_key_written_to_waste_time_is_covered_at_once(tmp_path):
    """La clave sigue en el renglón de abajo; con la expresión anterior, tapar la primera parte no terminaba nunca."""
    (tmp_path / "app.py").write_text('app.secret_key = "' + "\\a" * 60 + '\\\n2019"\n', encoding="utf-8")
    assert [f.snippet for f in scan_directory(tmp_path)] == ['app.secret_key = "…"']


def test_a_comment_is_not_a_habit():
    assert habits_of("# app.run(debug=True)\ntext = 'requests.get(url)'\n") == set()


def test_no_rule_goes_without_a_test():
    covered = TWINS.keys() | BAD_AND_GOOD.keys() | {"FLOW-SESSION", "CALL-WEAK-HASH-SECRET", "CALL-WEAK-RANDOM", "CALL-COOKIE"}
    explained = {rule for rule in RULES if not rule.startswith("UNTRACED-")}
    assert KINDS.keys() == BAD_AND_GOOD.keys()
    assert explained <= covered, explained - covered


@pytest.mark.parametrize("rule, bad, good", [
    ("CALL-WEAK-HASH-SECRET", "hashlib.md5(request.form['password'].encode()).hexdigest()", "len(request.form['password'])"),
    ("CALL-WEAK-RANDOM", "random.randint(0, 999999)", "secrets.token_urlsafe()"),
])
def test_secrets_that_can_be_guessed(rule, bad, good):
    assert rule in rules(page(f"session_token = {bad}\nreturn str(session_token)", "hashlib, random, secrets"))
    assert rule not in rules(page(f"session_token = {good}\nreturn str(session_token)", "hashlib, random, secrets"))


def test_a_session_that_trusts_what_it_was_told():
    assert "FLOW-SESSION" in rules(page("session['role'] = request.args['role']\nreturn 'ok'"))
    assert "FLOW-SESSION" not in rules(page("session['role'] = 'reader'\nreturn 'ok'"))


def test_a_cookie_that_also_travels_in_the_open():
    source = "from flask import make_response\n" + page(
        "answer = make_response('ok')\nanswer.set_cookie('id', '1')\nreturn answer")
    assert "CALL-COOKIE" in rules(source)
    assert "CALL-COOKIE" not in rules(source.replace("'1')", "'1', secure=True)"))


# ── Contra la realidad ───────────────────────────────────────────────────────────────────────────────────

SEED = 700_000
PROGRAMS = int(os.environ.get("DOWSER_PROGRAMS", "40"))


def test_what_it_says_happens_when_the_programs_are_run():
    """Programas al azar que se ejecutan de verdad, contra SQLite, sh, el disco y el intérprete, con la receta que da."""
    tally = reality.Tally()
    for seed in range(SEED, SEED + PROGRAMS):
        reality.check(seed, tally)
    assert (tally.false, tally.missed) == ([], [])
    assert sum(tally.counts.values()) >= PROGRAMS


def test_the_judge_notices_a_recipe_that_does_nothing(monkeypatch):
    """Control: si las recetas trajeran un texto sin malicia, la comparación tendría que decirlo."""
    honest = reality.scan_text

    def harmless(source):
        report = honest(source)
        report.findings = [replace(f, attack="abcd", others=()) for f in report.findings]
        return report

    monkeypatch.setattr(reality, "scan_text", harmless)
    tally = reality.Tally()
    for seed in range(SEED, SEED + 15):
        reality.check(seed, tally)
    assert tally.false


def test_the_judge_notices_a_flaw_nobody_told(monkeypatch):
    honest = reality.scan_text

    def silent(source):
        report = honest(source)
        report.findings, report.unreached = [], []
        return report

    monkeypatch.setattr(reality, "scan_text", silent)
    tally = reality.Tally()
    for seed in range(SEED, SEED + 15):
        reality.check(seed, tally)
    assert tally.missed
