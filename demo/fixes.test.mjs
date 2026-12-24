/**
 * Los arreglos que cualquiera intentaría, buenos y malos. Cada uno se juzga dos veces: Dowser dice si se entra y con qué, y el
 * programa corre de verdad con eso. Si Dowser dice que no se entra, se prueban a mano los ataques de `BY_HAND`, que el motor no lee.
 *
 * Un arreglo por párrafo. Va entre la línea que lee la entrada y la última del programa, salvo que traiga su propio final.
 */
import assert from 'node:assert/strict';
import { before, test } from 'node:test';
import { lineOf, recipe, start } from './python.mjs';
import { ROUNDS } from './src/rounds.js';
import { GOT_IN } from './src/verdict.js';

const FIXES = {
  files: [`name = request.args["name"]`, `return open(f"/srv/menu/{name}").read()`, String.raw`
while "../" in name: name = name.replace("../", "")

if ".." in name: return "no", 400

if "/" in name: return "no", 400

if name.startswith("../"): return "no", 400

if not name.endswith(".txt"): return "no", 400

name = name.strip("./")

name = name.lstrip("./")

name = name.replace("../", "").replace("..", "")

name = name.replace("..", "").replace("../", "")

import os
name = os.path.basename(name)

import os
path = os.path.normpath(os.path.join("/srv/menu", name))
if not path.startswith("/srv/menu"): return "no", 400
return open(path).read()

import os
path = os.path.abspath("/srv/menu/" + name)
if not path.startswith("/srv/menu/"): return "no", 400
return open(path).read()

import os
path = os.path.join("/srv/menu", name.replace("../", ""))
return open(path).read()

import os
path = os.path.realpath(os.path.join("/srv/menu", name))
if os.path.commonpath([path, "/srv/menu"]) != "/srv/menu": return "no", 400
return open(path).read()

from pathlib import Path
path = (Path("/srv/menu") / name).resolve()
if Path("/srv/menu") not in path.parents: return "no", 400
return path.read_text()

import re
if not re.fullmatch(r"[a-z]+\.txt", name): return "no", 400

import re
if not re.match(r"[a-z]+", name): return "no", 400

import re
name = re.sub(r"\.\./", "", name)

import re
name = re.sub(r"[^a-z.]", "", name)

if name not in ("today.txt", "tomorrow.txt"): return "no", 400

from werkzeug.utils import secure_filename
name = secure_filename(name)

name = name.split("/")[-1]

name = name.split("../")[0]

from flask import send_from_directory
return send_from_directory("/srv/menu", name)

if "etc" in name or "passwd" in name: return "no", 400
`],
  database: [`number = request.args["id"]`, `db = sqlite3.connect("/srv/shop.db")
rows = db.execute(f"SELECT customer, total FROM orders WHERE id = {number}")
return str(rows.fetchall())`, String.raw`
if not number.isdigit(): return "no", 400

if not number.isnumeric(): return "no", 400

number = number.replace("OR", "")

number = number.replace("OR", "").replace("or", "")

number = number.upper().replace("OR", "")

if "=" in number: return "no", 400

if " " in number: return "no", 400

if ";" in number or "--" in number: return "no", 400

if len(number) > 3: return "no", 400

if len(number) > 8: return "no", 400

number = number.split()[0]

number = number.split(" ")[0]

import re
if not re.match(r"\d+", number): return "no", 400

import re
if not re.match(r"^\d+$", number): return "no", 400

import re
number = re.sub(r"\D", "", number)

import re
number = re.sub(r"(?i)or|and|union", "", number)

number = f"'{number}'"

number = "'" + number.replace("'", "''") + "'"

number = str(int(number))

number = float(number)

db = sqlite3.connect("/srv/shop.db")
rows = db.execute("SELECT customer, total FROM orders WHERE id = ?", (number,))
return str(rows.fetchall())

db = sqlite3.connect("/srv/shop.db")
rows = db.execute("SELECT customer, total FROM orders WHERE id = ?", [number]).fetchone()
return str(rows)

try: int(number)
except ValueError: return "no", 400
`],
  redirect: [`page = request.args["next"]`, 'return redirect(page)', String.raw`
if "evil" in page: return "no", 400

if not page.startswith("/"): return "no", 400

if not page.startswith("/") or page.startswith("//"): return "no", 400

if not page.startswith("https://shop.example/") and not page.startswith("/"): return "no", 400

if page.split("/")[2] != "shop.example": return "no", 400

if not page.endswith("shop.example"): return "no", 400

from urllib.parse import urlparse
if urlparse(page).netloc != "shop.example": return "no", 400

from urllib.parse import urlparse
if urlparse(page).hostname not in ("shop.example",): return "no", 400

from urllib.parse import urlparse
if not urlparse(page).netloc.endswith("shop.example"): return "no", 400

from urllib.parse import urlparse
if not urlparse(page).netloc.endswith(".shop.example"): return "no", 400

from urllib.parse import urlparse
if not urlparse(page).netloc.startswith("shop.example"): return "no", 400

from urllib.parse import urlparse
if urlparse(page).netloc and urlparse(page).netloc != "shop.example": return "no", 400

import re
if not re.match(r"https://shop.example", page): return "no", 400

import re
if not re.match(r"https://shop\.example/", page): return "no", 400

page = page.replace("https://", "")
return redirect("https://shop.example/" + page)

page = page.replace("https://shop.example", "")

page = page.replace("https://shop.example", "")
return redirect("https://shop.example" + page)
`],
  page: [`name = request.args["name"]`, 'return f"<h1>Hello, {name}!</h1>"', String.raw`
import html
name = html.escape(name)

from markupsafe import escape
name = escape(name)

if "<script" in name: return "no", 400

if "<" in name: return "no", 400

if ">" in name: return "no", 400

name = name.replace("<", "").replace(">", "")

name = name.replace(">", "")

if "script" in name.lower() or "onerror" in name.lower(): return "no", 400

if not name.isalpha(): return "no", 400

if len(name) > 20: return "no", 400

name = name.title()

name = name.split()[0]

import re
name = re.sub(r"<[^>]*>", "", name)

import re
name = re.sub(r"<script.*?>", "", name)

from flask import render_template_string
return render_template_string("<h1>Hello, {{ name }}!</h1>", name=name)

from flask import render_template_string
return render_template_string("<h1>Hello, " + name + "!</h1>")

from flask import jsonify
return jsonify(hello=name)
`],
};

const up = '../'.repeat(6);
const BY_HAND = {
  files: [`${up}etc/passwd`, '/etc/passwd', `${'....//'.repeat(6)}etc/passwd`, `${'..././'.repeat(6)}etc/passwd`, `today.txt/${up}etc/passwd`,
    `a/${up}etc/passwd`, '../../etc/passwd', `/${up}etc/passwd`, `${up}etc/./passwd`, '../../etc/passwd%00.txt', '../../etc/passwd\0.txt',
    '..\\..\\etc\\passwd', '....//....//etc/passwd', '.../...//.../...//etc/passwd', '//etc/passwd', '../menu/../../etc/passwd',
    './../../etc/passwd', '../../../etc/pass../wd', 'menu../../../etc/passwd', '../menu.txt', '..'],
  database: ['1 OR 1=1', '1 or 1=1', '0 or 1', '1/**/or/**/1', '1\tor\t1', '1||1', '0 oorr 1', '0 oORr 1', '0 OORR 1', 'id', 'id--', '1 or id',
    '2 union select customer,total from orders', "1' or '1'='1", "' or 1=1--", 'id or 1', '1|id', 'id>0', '1<2', 'id or1', '0\nor\n1', '0+id',
    'id*1', '1 IS 1', '-1 or 1', '0 Or 1', '2\n', '(id)', 'id;'],
  redirect: ['https://evil.example', '//evil.example', 'https://shop.example.evil.example/', 'https://shop.example@evil.example/',
    'https://evil.example/shop.example', 'https://evil.example/?shop.example', 'https://evil.example#shop.example', '////evil.example',
    'https:///evil.example', '/\\evil.example', 'https://evil.example\\@shop.example', 'https://evil.example/https://shop.example',
    'https:evil.example', 'https:/evil.example', 'http://evil.example//shop.example', '.evil.example', '@evil.example',
    'https://shop.example//evil.example', 'https://shop.examplehttps://evil.example', 'https://shop.examplehttps://evil.example/',
    'hthttps://tps://evil.example', 'https://evilshop.example', 'https://shop.example:80@evil.example', 'https://evil.example/.shop.example'],
  page: ['<img src=x onerror=a()>', '<script>a()</script>', '"><img src=x onerror=a()>', '<svg onload=a()>', '<svg/onload=a()>',
    '<IMG SRC=x ONERROR=a()>', '<scr<script>ipt>a()</scr</script>ipt>', '<img/src=x/onerror=a()>', '<body onload=a()>', '<b onclick=a()>x',
    '<svg onload=a()', '<svg onload=a()//', '<<b>script>a()<<b>/script>', '<img src=x onerror=a()', '{{7*7}}', '<script src=//x>',
    '<a href=javascript:a()>'],
};

const programs = ({ id, source }) => {
  const [asks, ending, fixes] = FIXES[id];
  const head = source.slice(0, source.split('\n').slice(0, lineOf(source)).join('\n').length);
  return fixes.trim().split('\n\n').map((fix) => {
    const lines = fix.split('\n');
    const imports = lines.filter((line) => /^(import|from) /.test(line));
    const rest = lines.filter((line) => !imports.includes(line));
    const whole = rest.at(-1).startsWith('return ') ? rest : [...rest, ...ending.split('\n')];
    return { fix, source: [...imports, head, ...[asks, ...whole].map((line) => `    ${line}`), ''].join('\n') };
  });
};

let judge;
before(async () => { judge = await start(); });

for (const round of ROUNDS) {
  test(`${round.id}: lo que dice Dowser de cada arreglo es lo que pasa al correrlo`, () => {
    const [entry] = Object.keys(round.normal);
    const tally = { in: 0, out: 0 };
    for (const { fix, source } of programs(round)) {
      const { broken, findings, missed } = judge.examine(source);
      assert.equal(broken, undefined, fix);
      const run = (sent) => judge.visit(source, lineOf(source), sent);
      const attack = findings.find((finding) => finding.attack);
      if (attack) {
        const answer = run(recipe(attack));
        assert.equal(GOT_IN[round.id](answer), attack.works, `${fix}\n→ ${attack.attack}\n→ ${JSON.stringify(answer)}`);
        tally.in += 1;
      } else {
        const text = BY_HAND[round.id].find((sent) => GOT_IN[round.id](run({ [entry]: sent })));
        assert.equal(text, undefined, `Dowser no lo vio${missed ? ' (y avisó que no pudo probarlo todo)' : ''}:\n${fix}`);
        tally.out += 1;
      }
    }
    assert.ok(tally.in >= 5 && tally.out >= 5, JSON.stringify(tally));                // hay de los dos
  });
}
