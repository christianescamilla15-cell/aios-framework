# Mediciones

Qué tan bien ve Dowser 5.0 en Python, contra qué se midió y en qué falló. Todo se puede repetir con los comandos de cada
sección. El motor medido es el del commit `320f777`.

| Contra qué | Qué salió |
|---|---|
| **Examen de OWASP**: 615 programas que no se leyeron mientras se programaba | Ve 221 de 223 fallas, con 0 avisos falsos en 392 programas sanos |
| **Mil programas al azar**, ejecutados de verdad | Ninguna falla sin avisar y ningún ataque que no funcionara; en 2 avisó que no pudo revisar |
| **82 arreglos típicos** de cuatro programas de Flask, corridos | Lo que dice coincide con lo que pasa en los 82 |
| **Cinco proyectos abiertos**, 1,295 archivos | 0 avisos críticos y 2 altos en Python |

## El examen de OWASP

[OWASP Benchmark para Python](https://github.com/OWASP-Benchmark/BenchmarkPython) son 1,230 programas pequeños de Flask: unos
tienen una falla y otros sólo lo parecen. El puntaje es el de OWASP: la proporción de fallas vistas menos la de avisos falsos,
promediada entre catorce categorías.

Para que la calificación valga algo se partió en dos. Los casos **impares** se leyeron mientras se programaba el motor. Los
**pares** son el examen: nadie los abrió, y de ellos sólo se imprime la cuenta, nunca cuáles fallan.

| | Impares (para programar) | Pares (examen) | Puntaje del examen |
|---|---|---|---|
| Dowser 5.0, primera vez | 229 de 229 · 0 falsas en 386 | 221 de 223 · 0 falsas en 392 | +98.9 % |
| Dowser 5.0, versión final | 229 de 229 · 0 falsas en 386 | 221 de 223 · 0 falsas en 392 | +98.9 % |
| Bandit | 24 de 229 · 49 falsas en 386 | 25 de 223 · 53 falsas en 392 | −3.7 % |
| Bearer | 0 de 229 · 0 falsas en 386 | 1 de 223 · 1 falsa en 392 | +0.4 % |

Tres cosas que hay que saber para leerla bien:

- **El examen se corrió dos veces y ésas son las dos.** La primera fue al terminar el motor. La segunda, después de los
  arreglos que salieron de código abierto, de los programas al azar y de la demo. Entre una y otra no se vio qué casos
  fallaban, así que no hubo a qué ajustarse.
- **Las dos mitades salen del mismo generador.** Lo que se prueba es que el motor entiende esas formas y no que las memorizó.
  No dice cómo le irá con un programa cualquiera; para eso están las otras tres mediciones.
- Los resultados de Bandit y Bearer son los que publica el propio OWASP en ese repositorio, no una corrida nuestra. Cuando
  usan otro número de CWE para lo mismo se les cuenta como acierto. Sus versiones de hoy pueden salir distintas.

Con los 1,230 casos, Dowser 4.0 veía 36 de 452 fallas y avisaba en falso en 24 de 778.

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython && cd BenchmarkPython
git checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
python <aquí>/herramientas/examen_owasp.py . pares        # Python 3.12 o superior; tarda varios minutos
```

## Programas al azar que sí se ejecutan

`tests/reality.py` arma un programa juntando piezas: lee una entrada, le hace de cero a cuatro cosas (quitar, cortar,
convertir, comparar, codificar), a veces pide otra entrada, y termina en SQL, en una terminal, en un archivo o en `eval`.
Dowser lo lee y dice si se entra y con qué texto. Luego el programa **corre de verdad**, contra SQLite, `sh`, el disco y
Python, con ese texto. Si Dowser dice que no se entra, se intenta a la fuerza con cientos de textos que él no conoce.

De mil programas nuevos con la versión final:

| Lo que dijo Dowser | Lo que pasó al correrlos | Programas |
|---|---|---|
| Se entra, con este texto | Se entró | 527 |
| Rompe algo, pero el ataque no se completa | No se completó | 25 |
| Resiste | Nada de lo que se intentó entró | 433 |
| No supe llegar hasta el destino | Sí se podía entrar | 2 |
| *(el programa no servía ni con textos normales)* | | 13 |

Antes, en 1,700 programas más, se le escapó uno: para entrar, el texto tenía que empezar con `abc` y
además medir un número par de letras (semilla 900273). Y en otro dijo que el ataque no se completaba cuando sí (semilla
1000187). Ninguno se arregló con un caso especial; el primero es un ejemplo exacto de lo que no ve una lista finita.

```bash
python tests/reality.py 1000 --semilla 3000001
```

El CI corre 40 en cada cambio, y un solo desacuerdo lo detiene.

## Los arreglos que cualquiera intentaría

Los programas al azar no se parecen a lo que escribe una persona. Por eso `demo/fixes.test.mjs` tiene 82 arreglos típicos,
buenos y malos, para cuatro programas de Flask: quitar `../`, comparar el servidor con `endswith`, cortar el texto,
`secure_filename`, una consulta con parámetros. Cada uno se juzga dos veces, por Dowser y corriéndolo con Flask.

Aquí se aprendió más que en ningún otro lado: la primera comparación encontró más de diez errores del motor. Casi todos eran
ataques que faltaban en la lista, como `https://evilshop.example` contra `endswith("shop.example")`, o la carpeta `/srv/menu-x` contra
`startswith("/srv/menu")`. Se agregaron, y ahora la comparación corre en cada cambio.

```bash
cd demo && npm ci && npm run build && npm test
```

## Código de verdad

Cinco proyectos abiertos y conocidos de Flask, Django y FastAPI, 1,295 archivos de Python en total. Sirvieron para quitar
avisos falsos: cada aviso en Python se leyó a mano y, cuando no era cierto, se corrigió el motor. Con la
versión final quedan 98 avisos en Python: 0 críticos, 2 altos, 36 medios y 60 bajos; 42 son peticiones o procesos sin
límite de tiempo. El proyecto más lento tardó 39 segundos.

No se publica qué dijo de cada uno. Si algo de eso fuera una falla, le toca saberlo primero a quien mantiene el proyecto.

## Lo que esto no mide

- **Sólo Python.** En los demás lenguajes Dowser reconoce formas y no hay una medición como éstas.
- **Sólo lo que está en su lista de destinos.** Un `.extra(where=[…])` de Django, por ejemplo, no lo sigue.
- **Una lista finita de ataques.** Que un destino resista quiere decir que resistió ésos.
- **Nada de diseño**: permisos de más, precios que se pueden cambiar o datos que se muestran a quien no toca.
