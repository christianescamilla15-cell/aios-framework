# Changelog

Formato basado en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/); versiones [SemVer](https://semver.org/lang/es/).

## [5.1.0] · 2026-12-26

### Agregado
- **`SESSION-KEY-IN-CODE-PY`**: la clave que firma las sesiones de Flask o de Django, escrita en el código. Con ella
  cualquiera se hace pasar por cualquier usuario sin saber su contraseña. El informe señala el renglón y tapa la clave.

## [5.0.0] · 2026-12-24 · Dowser prueba el ataque

En Python ya no busca renglones que se parecen a una falla: sigue el dato que llega de fuera, le manda ataques por el camino
que encontró y enseña con qué texto se entra.

### Seguridad
- ⚠️ **Actualiza si usas la 4.0.0 sobre código de otros.** Obedecía el `aios-config.json` del proyecto revisado, que podía
  mandar archivos a otro servidor, elegir el script que corría el servidor MCP y escribir fuera de su carpeta. Ahora eso
  sólo lo autoriza la persona, con variables de entorno
  ([ADR 0006](docs/adr/0006-que-pide-el-proyecto-y-que-autoriza-la-persona.md)).
- Las herramientas MCP sólo alcanzan las carpetas de `AIOS_MCP_ROOTS` o, sin ella, la carpeta donde arrancó el servidor.
- La arena sólo ataca esta máquina, o los servidores de `AIOS_ARENA_HOSTS`.
- El reporte de cumplimiento en HTML escapa lo que viene del proyecto.
- El gancho de pre-commit revisa lo que está en `git add`, no lo que hay en el disco: antes se podía guardar una falla que ya
  se había corregido sólo en el disco.

### Nuevo
- Comando `dowser`: `--staged`, `--todo`, `--json`, `--sarif` (con el recorrido del dato, para GitHub) y `--en`.
- Motor de Python (`aios/flow/`): 14 destinos con ataque, 4 usos peligrosos (hash, azar, cookie), 4 avisos de «no sé de dónde
  viene» y 15 malos hábitos leídos del árbol y no del texto.
- Cada hallazgo trae por dónde entra, con qué texto se probó, qué recibió el destino, qué se supone y cómo se arregla.
- Lo que no se pudo revisar y los destinos que resistieron se cuentan en el resultado, también en el de MCP.
- `tests/reality.py`: programas al azar que se ejecutan de verdad para comprobar lo que dijo el motor.
- [Demo](https://ch-demo-aios.vercel.app/?lang=es) (`demo/`): cuatro programas que intentan defenderse y un editor para
  arreglarlos. El motor y el programa corren dentro del navegador, sin servidor.
- `herramientas/examen_owasp.py`: califica con OWASP Benchmark para Python ([mediciones](docs/mediciones.md)).

### Cambia
- El clasificador con un modelo necesita `AIOS_LLM_PROVIDER`; los avisos, `AIOS_SLACK_WEBHOOK` (se retira
  `notifications.env_override`); el generador de expedientes por MCP, `AIOS_ENGAGEMENT_SCRIPT`.
- En `.py`, las reglas `STATIC-SQL-*`, `STATIC-CMD-SHELL-TRUE`, `STATIC-XSS-FSTRING-HTML`, `STATIC-PATH-TRAVERSAL`,
  `STATIC-PICKLE-DESERIALIZATION` y `STATIC-XXE-LXML` las sustituyen las `FLOW-*`; sólo se usan donde el motor no pudo leer.
  Una supresión por regla con el nombre viejo hay que renovarla con el nuevo.
- `ORG-RESOURCE-SUFFIX-MISSING` sólo mira archivos que de verdad describen recursos de nube.

## [4.0.0] · 2026-11-24 · primera versión pública

Historia nueva a partir del árbol de la 3.8.2. Las reglas de organización pasan a ser datos de una
organización ficticia (Acme Corp) y se quita lo que sólo describía un despliegue concreto.

### Cambios respecto de la serie 3.x (uso interno, no publicada)
- Identificadores de reglas neutros: `AWS-*` (buenas prácticas de AWS/CDK), `ORG-*` (política de
  organización de ejemplo) o el del lenguaje (`DOTNET-*`, `ASPNET-*`, `FRONTEND-*`, `VBNET-*`).
- Las reglas de organización (TIER, nombres, firmas, interesados, catálogo, portafolio) son datos de
  ejemplo de una organización ficticia; el enrutamiento de escalamiento sale de `approvals.yaml`.
- `ORG-SERVICE-PROHIBITED` marca servicios AWS en retiro (OpsWorks, SimpleDB, Lightsail) como ejemplo.
- Se retiran dos comandos que no funcionaban fuera de un despliegue concreto.
- `requires-python >= 3.11` (3.10 quedó sin soporte en octubre de 2026); el CI prueba 3.11, 3.12 y 3.13.
- Los identificadores derivados (`FRK-…` de revisiones, huellas de caracterización, llaves de caché del
  clasificador, sufijo de specs largas) pasan de SHA-1 a SHA-256.

### Arreglado (detectores)
- 4 detectores multilínea (`^\s*`) cruzaban la línea anterior: tras un comentario el hallazgo se perdía y
  tras una línea en blanco se reportaba en la línea equivocada.
- El umbral de RTO de las reglas T0 se lee de `tiers.yaml` (antes 10 y 15 minutos fijos e incoherentes).
- Los detectores de buildspec ya no exigen una zona horaria concreta: basta con declarar `TZ`.

### Arreglado (CLI)
- `main()` descartaba el código que devuelven `aios governance …` y `aios tier …`: el proceso salía con 0
  aunque una transición se rechazara o la app no existiera. Ahora el código llega al proceso.
- `aios release` sale con 1 cuando no está listo (antes imprimía «Ready for release: NO» y salía con 0).

### Seguridad
- Extensión de VS Code: la CLI se invoca con `execFile` y argumentos en arreglo; antes el texto del
  usuario pasaba por el shell (CWE-78).
- XML de terceros (cobertura, `.config` del repo escaneado) con `defusedxml`: sin entidades ni DTD.
- URLs configurables (webhook de Slack, host de Ollama) sólo `http(s)`; los stacks se importan desde una
  lista blanca.

### Empaquetado
- Dependencias declaradas (PyYAML, Jinja2, defusedxml; extras `mcp` y `pdf`) y reglas/plantillas dentro
  del wheel: instalado fuera del árbol, `aios governance` no encontraba sus YAML.

### Retirado
- Artefactos compilados (`dist/`, `.vsix`) del control de versiones.
