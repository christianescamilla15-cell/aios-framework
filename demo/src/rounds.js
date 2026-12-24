/** Four programs that try to defend themselves and fall short. `wrong` and `right` are fixes the tests play for the visitor. */
export const ROUNDS = [
  {
    id: 'files',
    normal: { 'request.args["name"]': 'today.txt' },
    good: 'Pumpkin',
    source: `from flask import Flask, request

app = Flask(__name__)


@app.get("/menu")
def menu():
    name = request.args["name"].replace("../", "")
    return open(f"/srv/menu/{name}").read()
`,
    wrong: ['replace("../", "")', 'replace("../", "").replace("....", "")'],
    right: ['.replace("../", "")', '.replace("..", "")'],
  },
  {
    id: 'database',
    normal: { 'request.args["id"]': '2' },
    good: 'Beto',
    bad: 'Carla',
    source: `import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.get("/order")
def order():
    number = request.args["id"].replace("'", "")
    db = sqlite3.connect("/srv/shop.db")
    rows = db.execute(f"SELECT * FROM orders WHERE id = {number}")
    return str(rows.fetchall())
`,
    wrong: [`replace("'", "")`, 'replace(" ", "")'],
    right: [`request.args["id"].replace("'", "")`, 'int(request.args["id"])'],
  },
  {
    id: 'redirect',
    normal: { 'request.args["next"]': 'https://shop.example/cart' },
    good: 'shop.example',
    source: `from flask import Flask, redirect, request

app = Flask(__name__)


@app.get("/login")
def login():
    page = request.args["next"]
    if not page.startswith("https://shop.example"):
        return "Not our site", 400
    return redirect(page)
`,
    wrong: ['not page.startswith("https://shop.example")', '"shop.example" not in page'],
    right: ['startswith("https://shop.example")', 'startswith("https://shop.example/")'],
  },
  {
    id: 'page',
    normal: { 'request.args["name"]': 'Ana' },
    good: 'Ana',
    source: `from flask import Flask, request

app = Flask(__name__)


@app.get("/hello")
def hello():
    name = request.args["name"].replace("<script>", "")
    return f"<h1>Hello, {name}!</h1>"
`,
    wrong: ['replace("<script>", "")', 'replace("script", "")'],
    right: ['replace("<script>", "")', 'replace("<", "&lt;")'],
  },
];
