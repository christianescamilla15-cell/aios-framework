# Dowser

[![ci](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/ci.yml/badge.svg)](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/ci.yml)
[![security](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/seguridad.yml/badge.svg)](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/seguridad.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Español](README.md) · [Try it in your browser](https://ch-demo-aios.vercel.app/?lang=en)

**A security scanner that shows its work.** It follows outside data through your Python code and, if there is a way in, it
tells you the exact text that gets through.

This program strips `../` from the name it receives. Is that enough?

```python
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)
FILES = Path("/srv/files")


@app.get("/read")
def read():
    name = request.args["name"].replace("../", "")
    return open(f"/srv/files/{name}").read()


@app.get("/download")
def download():
    path = (FILES / request.args["name"]).resolve()
    if not path.is_relative_to(FILES):
        return "no", 404
    return path.read_text()
```

```text
HIGH  app.py:12  Whoever sends this value can leave the folder
    enters by   request.args["name"], at app.py:11
    sending     ....//....//....//....//....//....//etc/passwd
    it opens    /srv/files/../../../../../../etc/passwd
    fix         Resolve the path and check it is still inside: (folder / value).resolve().is_relative_to(folder.resolve())
    rule        FLOW-PATH · CWE-22

1 finding (1 high) in 1 file · 1 sink takes outside data and resisted every attack
```

It is not: take `../` out of `....//` and what is left is `../`. The second route does check properly, so it does not show
up as a flaw but as a sink that resisted. (A test runs this example again and compares the output letter by letter.)

## Use it

Python 3.11 or newer. It never runs the program it reviews, and it sends your code nowhere unless you turn
on the classifier that asks a model.

```bash
pip install "git+https://github.com/christianescamilla15-cell/aios-framework.git@v5.1.0"

dowser --en                       # this folder (without --en it answers in Spanish)
dowser --en app.py                # one file
dowser --en --staged              # what is in git add, just as it will be committed
dowser --en --json                # for another program
dowser --en --sarif dowser.sarif  # for GitHub's security tab
aios hook install --name pre-commit   # review before every commit
```

It exits with 1 if there is something serious, 0 if there is not, and 2 if it could not review. It always says what it could
not get to, so zero findings is never mistaken for zero review. A flaw you accept on purpose goes in
`aios-suppressions.json`, with a reason and an expiry date.

## How it knows

It reads the program the way the interpreter would, without running it. Every value that comes from outside (a Flask,
FastAPI or Django route, the argument of a tool a language model calls, the command line) is marked and followed
through functions, classes and files. When it reaches a dangerous sink, the engine **sends real attacks down the path it
found** and looks at what the sink receives, applying every `replace`, `strip`, check and conversion the code makes. If an
attack comes through whole, that is a flaw and that is the recipe. If none does, the sink resisted.

It covers SQL, commands, code, templates, serialized objects, file paths, HTML, connections to other servers, redirects,
XML, LDAP, XPath and sessions, plus bad habits such as secrets in the log, md5 for passwords or requests with no time limit.
In C#, VB.NET, Java, PHP, JavaScript, COBOL, Terraform and CDK it does not follow the data: it recognizes dangerous shapes,
and what it finds there is a suspicion, not a proof.

## How well

| Measured against | Result |
|---|---|
| OWASP exam: 615 programs nobody read while the engine was being written | Sees 221 of 223 flaws, with no false alarm in 392 healthy programs. Bandit, on the same ones: 25 and 53 |
| A thousand random programs, actually run | No flaw left unsaid and no attack that didn't work; in 2 it said it couldn't check |
| 82 typical fixes to Flask programs, run | What it says matches what happens in all 82 |
| Five open-source projects, 1,295 files | 0 critical findings and 2 high |

Both halves of OWASP come out of the same generator, so the first row says it understands those shapes, not how it will do on
any program. That is what the other three are for.

How it was measured, and how to repeat it: [docs/mediciones.md](docs/mediciones.md) (in Spanish).

## What it does not do

- **The list of attacks is finite.** If getting in takes a shape that is not on it, the sink shows up as "resisted". It
  happened once, in 2,700 random programs.
- **It does not know what another library's function does.** When the attack depends on that, it says so under `assuming`.
- **It does not find design mistakes**: who can see what, a price that can be changed, a permission too many.
- `aios ensemble` and `aios release` run tools and tests of the project they review. Use them only on your own code;
  `dowser` runs nothing and is safe on other people's.

## AIOS is here too

Dowser was born inside AIOS, a framework for building with agents from specifications. All of it is still here: phased
specs, a release gate, governance as code, an inventory for modernizing old systems, an MCP server and a VS Code extension.

```bash
pip install -e ".[mcp]"      # [mcp] adds the server (aios-mcp)
aios init                                         # set it up in a project
aios task --task "Add analytics dashboard"        # write the spec
aios analyze --security                           # the same rules as Dowser
aios release                                      # gate: specs, tests and security
aios governance check --app billing --root .      # names, tiers and approvals
```

An agent connected through MCP can only read the folder the server started in, or the ones you name in `AIOS_MCP_ROOTS`; and
a project cannot ask, from its own settings, for its code to be sent anywhere. What only a person decides is in
[.env.example](.env.example).

The organization rules are **data of a made-up organization, Acme Corp**.

## Inside

```bash
pip install -e ".[mcp]" -r requirements.txt -r requirements-dev.txt
pytest -q                          # no network, no credentials
python tests/reality.py 500        # random programs, really run, to see whether Dowser was right
```

The rest of the documentation is in Spanish: [architecture](docs/arquitectura/README.md) · [decisions](docs/adr/) ·
[every rule with its test](docs/reglas.md) · [security](SECURITY.md) · [releasing](RUNBOOK.md)

[MIT](LICENSE)
