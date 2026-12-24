# ADR 0005 · En Python, seguir el dato y probar el ataque

- Estado: aceptada · Fecha: 2026-12-24 · Cambia lo decidido en el [ADR 0002](0002-detectores-por-regex-embebidos.md) para
  los archivos de Python; en los demás lenguajes sigue vigente

## Contexto
Las reglas por forma avisan cuando un renglón se parece a una falla. No saben de dónde sale el dato, así que marcan una
consulta armada con una constante y callan cuando el dato pasa antes por una función. Medido con OWASP Benchmark para
Python, la 4.0 veía 36 de 452 fallas y avisaba en falso en 24 de 778 programas sanos. Un aviso así tampoco convence: quien
lo lee tiene que investigar si alguien de verdad puede entrar.

## Decisión
- Un motor propio (`aios/flow/`) recorre el árbol del programa como lo haría el intérprete, sin ejecutarlo. Los valores de
  fuera se marcan y se siguen por funciones, clases y archivos.
- Al llegar a un destino peligroso se repite el recorrido con **ataques concretos** en la entrada. Lo que el código le haga
  al texto (quitar, cortar, convertir, comparar) se calcula con las funciones de Python de verdad.
- Es falla si el ataque llega entero y cambia lo que recibe el destino. Cada hallazgo lleva la entrada, el texto, lo que
  recibe el destino y lo que se da por hecho de funciones que no se conocen.
- Lo que resistió se cuenta y lo que no se pudo revisar se dice. Ninguna de las dos cosas se calla.
- Al motor se le contradice con la realidad: `tests/reality.py` arma programas al azar, los ejecuta de verdad contra
  SQLite, `sh`, el disco y Python, y compara. Ninguno de esos jueces comparte código con el motor.
- Una regla por forma que cubre lo mismo sólo se usa en el archivo o en los renglones que el motor no pudo leer.

## Alternativas
- *Envolver CodeQL o Semgrep*: buenos y mucho más amplios, pero contestan «llega un dato», no «con este texto se entra».
- *Ejecutar el programa con ataques*: más cierto todavía, pero hay que poder arrancarlo, y no es prudente con código ajeno.
- *Un resolvedor de restricciones (Z3)*: encuentra ataques que no están en una lista, con una dependencia pesada y tiempos
  difíciles de acotar dentro de un gancho de commit.

## Consecuencias
Menos avisos y cada uno con su prueba. A cambio, hay unas cinco mil líneas que mantener, sólo para Python, y una lista finita de
ataques: si para entrar hace falta una forma que no está en ella, el destino aparece como «resistió». Los límites y las
cifras están en [mediciones.md](../mediciones.md).
