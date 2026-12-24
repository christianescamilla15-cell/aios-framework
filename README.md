# Dowser

[![ci](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/ci.yml/badge.svg)](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/ci.yml)
[![seguridad](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/seguridad.yml/badge.svg)](https://github.com/christianescamilla15-cell/aios-framework/actions/workflows/seguridad.yml)
[![licencia: MIT](https://img.shields.io/badge/licencia-MIT-blue.svg)](LICENSE)

[English](README.en.md) · [Pruébalo en el navegador](https://ch-demo-aios.vercel.app/?lang=es)

**Un escáner de seguridad que enseña su prueba.** Sigue los datos que llegan de fuera por tu código Python y, si puede
entrar, te dice con qué texto exacto.

Este programa quita `../` del nombre que le mandan. ¿Basta?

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
ALTA  app.py:12  Quien manda el dato puede salirse de la carpeta
    entra por   request.args["name"], en app.py:11
    mandando    ....//....//....//....//....//....//etc/passwd
    se abre     /srv/files/../../../../../../etc/passwd
    arreglo     Resuelve la ruta y comprueba que siga dentro: (carpeta / dato).resolve().is_relative_to(carpeta.resolve())
    regla       FLOW-PATH · CWE-22

1 hallazgo (1 alta) en 1 archivo · 1 destino recibe datos de fuera y resistió todos los ataques
```

No basta: al quitar `../` de `....//` queda `../`. La segunda ruta sí comprueba bien, y por eso no aparece como falla
sino como un destino que resistió. (Una prueba vuelve a correr este ejemplo y compara letra por letra lo que dice.)

## Úsalo

Python 3.11 o superior. No ejecuta el programa que revisa ni manda tu código a ningún lado, salvo que
tú enciendas el clasificador con un modelo.

```bash
pip install "git+https://github.com/christianescamilla15-cell/aios-framework.git@v5.0.0"

dowser                       # esta carpeta
dowser app.py                # un archivo
dowser --staged              # lo que está en git add, tal como se va a guardar
dowser --en                  # lo mismo, en inglés
dowser --json                # para otro programa
dowser --sarif dowser.sarif  # para la pestaña de seguridad de GitHub
aios hook install --name pre-commit   # que lo revise antes de cada commit
```

Sale con 1 si hay algo grave, con 0 si no, y con 2 si no pudo revisar. Lo que no alcanzó a revisar lo dice siempre: cero
hallazgos no se confunde con cero revisión. Una falla que se acepta a propósito va en `aios-suppressions.json`, con motivo
y fecha en que vence.

## Cómo lo sabe

Lee el programa como lo haría el intérprete, pero sin ejecutarlo: cada valor que viene de fuera (una ruta de Flask,
FastAPI o Django, el argumento de una herramienta que llama un modelo de lenguaje, la línea de comandos) se marca
y se sigue por funciones, clases y archivos. Cuando llega a un destino peligroso, el motor **manda ataques de verdad por el
camino que encontró** y mira qué recibe el destino: aplica los `replace`, los `strip`, las revisiones y las conversiones que
haga el código. Si un ataque pasa entero, es una falla y ésa es la receta. Si ninguno pasa, el destino resistió.

Cubre SQL, comandos, código, plantillas, objetos serializados, rutas de archivos, HTML, conexiones a otros servidores,
redirecciones, XML, LDAP, XPath y sesión; además de malos hábitos como secretos en la bitácora, md5 para contraseñas o
peticiones sin límite de tiempo. En C#, VB.NET, Java, PHP, JavaScript, COBOL, Terraform y CDK no sigue los datos: reconoce
formas peligrosas, y lo que encuentra ahí es una sospecha, no una prueba.

## Qué tan bien

| Contra qué se midió | Qué salió |
|---|---|
| Examen de OWASP: 615 programas que no se leyeron mientras se programaba | Ve 221 de 223 fallas y no da ningún aviso falso en 392 programas sanos. Bandit, en los mismos: 25 y 53 |
| Mil programas al azar, ejecutados de verdad | Ninguna falla sin avisar y ningún ataque que no funcionara; en 2 avisó que no pudo revisar |
| 82 arreglos típicos de programas de Flask, corridos | Lo que dice coincide con lo que pasa en los 82 |
| Cinco proyectos abiertos, 1,295 archivos | 0 avisos críticos y 2 altos |

Las dos mitades de OWASP salen del mismo generador, así que la primera fila dice que entiende esas formas, no cómo le irá con
cualquier programa. Para eso están las otras tres.

Cómo se midió y cómo repetirlo: [docs/mediciones.md](docs/mediciones.md).

## Lo que no hace

- **La lista de ataques es finita.** Si para entrar hace falta una forma que no está en ella, el destino aparece como
  «resistió». Pasó una vez, en 2,700 programas al azar.
- **De una función de otra biblioteca no sabe lo que hace.** Cuando el ataque depende de eso, lo dice en `suponiendo`.
- **No encuentra errores de diseño**: quién puede ver qué, un precio que se puede cambiar, un permiso de más.
- `aios ensemble` y `aios release` corren herramientas y pruebas del proyecto que revisan. Úsalos sólo con código tuyo;
  `dowser` no ejecuta nada y se puede correr sobre el de otros.

## También trae AIOS

Dowser nació dentro de AIOS, un marco para desarrollar con agentes a partir de especificaciones. Sigue aquí, completo:
especificaciones por fases, compuerta de release, gobierno como código, inventario para modernizar sistemas viejos, un
servidor MCP y una extensión de VS Code.

```bash
pip install -e ".[mcp]"      # [mcp] agrega el servidor (aios-mcp)
aios init                                         # lo prepara en un proyecto
aios task --task "Add analytics dashboard"        # crea la especificación
aios analyze --security                           # las mismas reglas de Dowser
aios release                                      # compuerta: especificaciones, pruebas y seguridad
aios governance check --app billing --root .      # nombres, niveles y firmas
```

Un agente conectado por MCP sólo puede leer la carpeta donde se arrancó el servidor o las que nombres en
`AIOS_MCP_ROOTS`; y un proyecto no puede pedir, desde su propia configuración, que su código se mande a otro lado. Lo que
sólo decide la persona está en [.env.example](.env.example).

Las reglas de organización son **datos de una organización ficticia, Acme Corp**
([ADR 0003](docs/adr/0003-reglas-de-organizacion-como-datos-de-ejemplo.md)). Guías:
[gobierno](docs/GOVERNANCE_GUIDE.md) · [inventario para modernizar](docs/DISCOVERY_GUIDE.md).

## Por dentro

```bash
pip install -e ".[mcp]" -r requirements.txt -r requirements-dev.txt
pytest -q                          # sin red ni credenciales
python tests/reality.py 500        # programas al azar, ejecutados de verdad para ver si Dowser tenía razón
```

- [Arquitectura](docs/arquitectura/README.md) y [decisiones](docs/adr/)
- [Cada regla con su prueba](docs/reglas.md): el CI falla si alguna se queda sin la suya
- [Seguridad](SECURITY.md): cómo reportar y qué revisa cada cambio
- [Cómo se publica una versión](RUNBOOK.md)

[MIT](LICENSE)
