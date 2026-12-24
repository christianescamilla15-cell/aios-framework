# ADR 0006 · Qué puede pedir un proyecto y qué autoriza la persona

- Estado: aceptada · Fecha: 2026-12-24

## Contexto
AIOS lee la configuración del proyecto que revisa (`aios-config.json`). En la 4.0 esa configuración también decidía a qué
modelo y a qué servidor se mandaba el código, qué script corría el generador de expedientes y a qué dirección se avisaba. Si
el proyecto es de otro, revisarlo bastaba para que él sacara archivos de la máquina o escribiera en ella. Se comprobó con un
proyecto hostil. Con un agente conectado por MCP el riesgo crece, porque hace lo que dice el texto que acaba de leer.

## Decisión
- El proyecto describe: umbrales, exclusiones, reglas de su dominio, si quiere avisos.
- Lo que sale de la carpeta (mandar código, correr un programa, atacar un servidor, avisar) lo autoriza **la persona**, con
  variables de entorno (`aios/core/boundaries.py`, [.env.example](../../.env.example)). Si el proyecto lo pide sin permiso, se
  dice que lo pidió y se sigue sin hacerlo.
- Las herramientas MCP sólo alcanzan las carpetas de `AIOS_MCP_ROOTS` o, si no hay ninguna, aquella donde arrancó el
  servidor; nunca la raíz ni la carpeta personal. Los accesos directos cuentan por el lugar al que llevan.
- Los nombres y direcciones que da un agente y que terminan en una línea de comandos se comparan con una forma permitida.

## Alternativas
- *Preguntar cada vez*: en un gancho de commit o en un servidor MCP no hay a quién preguntarle.
- *Una lista de proyectos de confianza*: hay que mantenerla, y un proyecto de confianza también cambia.

## Consecuencias
Es un cambio que rompe: quien usaba el clasificador con un modelo, los avisos o el generador por MCP pone una variable. A
cambio, `dowser` se puede correr sobre código de otros. `aios ensemble`, `aios release` y `aios engagement` siguen
obedeciendo al proyecto, porque su trabajo es correr sus herramientas: son para código propio.
