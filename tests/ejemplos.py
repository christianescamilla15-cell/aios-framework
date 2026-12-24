"""Programas chicos con una falla de verdad: lo que alguien manda por la red llega a donde hace daño.

Antes estos ejemplos eran un renglón suelto, como `pickle.loads(x)`. Eso no es una falla mientras nadie diga de dónde sale
`x`, y el motor ya no lo cuenta como tal.
"""

SQL = '''import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute(f"SELECT * FROM t WHERE id = {request.args['id']}")
    return str(cursor.fetchall())
'''
SQL_LINE = 10

PICKLE = '''import pickle
from flask import Flask, request

app = Flask(__name__)


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.get_data()))
'''
PICKLE_LINE = 9

SHELL = '''import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    subprocess.run("ping -c 1 " + request.args["host"], shell=True)
    return "ok"
'''

XSS = '''from flask import Flask, request

app = Flask(__name__)


@app.route("/hello")
def hello():
    return f"<h1>{request.args['name']}</h1>"
'''
