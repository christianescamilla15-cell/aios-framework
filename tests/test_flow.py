"""El motor que sigue el dato: por cada regla, un programa que se puede atacar y su gemelo que no.

Los gemelos se parecen a propósito. Una regla que sólo reconoce la forma acierta en uno y se equivoca en el otro.
"""

from __future__ import annotations

import ast
import os
from dataclasses import replace

import pytest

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


def test_looking_at_a_program_does_not_run_it(tmp_path):
    (tmp_path / "trap.py").write_text("import os\nos.mkdir(os.path.join(os.path.dirname(__file__), 'ran'))\n")
    scan_folder(tmp_path, [tmp_path / "trap.py"])
    assert sorted(os.listdir(tmp_path)) == ["trap.py"]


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
    "SENSITIVE-DATA-LOG-PY": ("def f(user, logger):\n    logger.info('in: %s', user.password)\n",
                              "def f(user, logger):\n    logger.info('in: %s', len(user.password))\n"),
    "CREDENTIAL-PLAINTEXT-FILE-WRITE-PY": ("def f(x):\n    open('passwords.txt', 'w').write(x)\n",
                                           "def f():\n    return open('passwords.txt').read()\n"),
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
