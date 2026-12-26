"""Qué significa cada regla y cómo se corrige, dicho para quien la tiene que arreglar."""

from __future__ import annotations

from typing import NamedTuple


class Rule(NamedTuple):
    title: str                                  # qué puede hacer quien ataca
    fix: str                                    # qué cambiar
    shows: str = "queda"                        # cómo se presenta lo que recibe el destino


RULES: dict[str, Rule] = {
    "FLOW-SQL": Rule(
        "Quien manda el dato puede cambiar la consulta SQL",
        'Saca el dato del texto de la consulta: execute("… WHERE id = ?", (dato,))',
        "se ejecuta"),
    "FLOW-COMMAND": Rule(
        "Quien manda el dato puede correr comandos",
        'Quita shell=True y pasa una lista: subprocess.run(["programa", dato]). Si necesitas la terminal, shlex.quote(dato)',
        "se ejecuta"),
    "FLOW-PROGRAM": Rule(
        "Quien manda el dato elige qué programa se ejecuta",
        "Escoge el programa de una lista fija: PROGRAMAS[dato]",
        "se ejecuta"),
    "FLOW-CODE": Rule(
        "Quien manda el dato puede correr código Python",
        "No le des datos de fuera a eval ni a exec. Para leer un valor, json.loads o ast.literal_eval",
        "se ejecuta"),
    "FLOW-TEMPLATE": Rule(
        "Quien manda el dato escribe la plantilla, y una plantilla ejecuta código",
        'Deja fija la plantilla y pasa el dato como variable: render_template_string("Hola {{ n }}", n=dato)'),
    "FLOW-DESERIALIZE": Rule(
        "Con sólo leer este dato se ejecuta lo que traiga dentro",
        "Usa un formato que sólo trae datos: json.loads o yaml.safe_load"),
    "FLOW-PATH": Rule(
        "Quien manda el dato puede salirse de la carpeta",
        "Resuelve la ruta y comprueba que siga dentro: (carpeta / dato).resolve().is_relative_to(carpeta.resolve())",
        "se abre"),
    "FLOW-XSS": Rule(
        "Quien manda el dato puede meter un script en la página",
        "Escapa el dato al escribirlo, con html.escape(dato), o usa una plantilla que lo haga sola"),
    "FLOW-SSRF": Rule(
        "Quien manda el dato elige a qué servidor se conecta el programa",
        "Escoge el servidor de una lista fija y usa el dato sólo para la ruta",
        "se conecta a"),
    "FLOW-XXE": Rule(
        "Un XML de fuera puede leer archivos del servidor",
        "Lee el XML sin resolve_entities ni load_dtd"),
    "FLOW-LDAP": Rule(
        "Quien manda el dato puede cambiar el filtro LDAP",
        "Escapa el dato: ldap3.utils.conv.escape_filter_chars(dato)"),
    "FLOW-XPATH": Rule(
        "Quien manda el dato puede cambiar la consulta XPath",
        'Pasa el dato como variable: arbol.xpath("//usuario[@id=$id]", id=dato)'),
    "FLOW-REDIRECT": Rule(
        "Un enlace a tu sitio puede terminar en el sitio de otro",
        "Acepta sólo rutas de tu sitio, o escoge el destino de una lista fija",
        "lleva a"),
    "FLOW-SESSION": Rule(
        "Un dato de fuera se guarda en la sesión como si ya fuera de confianza",
        "Revísalo antes de guardarlo: la sesión se lee después sin desconfiar"),
    "CALL-WEAK-HASH": Rule(
        "md5 y sha1 se pueden falsificar",
        "Usa sha256. Si sólo es una clave de caché, dilo: usedforsecurity=False"),
    "CALL-WEAK-HASH-SECRET": Rule(
        "Una contraseña resumida con md5 o sha1 se adivina probando",
        "Guárdala con hashlib.scrypt o argon2, que tardan a propósito"),
    "CALL-WEAK-RANDOM": Rule(
        "Este valor secreto se puede predecir",
        "Usa el módulo secrets, por ejemplo secrets.token_urlsafe()"),
    "CALL-COOKIE": Rule(
        "La cookie viaja también por conexiones sin cifrar",
        "Créala con secure=True"),
    "DEBUG-CODE-FLASK-ACTIVE": Rule(
        "El modo de depuración está encendido: quien provoque un error puede llegar a una consola de Python",
        'Quítalo del código y enciéndelo sólo en tu máquina: flask run --debug'),
    "DEBUG-CODE-DJANGO-SETTING": Rule(
        "DEBUG está encendido: cada error enseña el código y los ajustes a quien visita la página",
        'Léelo del entorno y apagado por omisión: DEBUG = os.environ.get("DEBUG") == "1"'),
    "INSECURE-BIND-DJANGO-WILDCARD-HOST": Rule(
        "ALLOWED_HOSTS acepta cualquier nombre: se pueden falsificar las ligas que manda el sitio",
        "Escribe los nombres de tu sitio, sin asteriscos"),
    "INSECURE-BIND-PYTHON": Rule(
        "El servidor escucha en todas las redes de la máquina",
        "Fuera de un contenedor usa 127.0.0.1; dentro, deja pública sólo la puerta que haga falta"),
    "SENSITIVE-DATA-LOG-PY": Rule(
        "Un secreto se escribe en la bitácora, donde lo lee quien pueda leer registros",
        "Escribe a quién pertenece, no cuánto vale"),
    "CREDENTIAL-PLAINTEXT-FILE-WRITE-PY": Rule(
        "Un secreto se guarda en un archivo sin cifrar",
        "Guárdalo en el gestor de secretos o en el llavero del sistema"),
    "SESSION-KEY-IN-CODE-PY": Rule(
        "La clave que firma las sesiones está escrita en el código: quien lo lea puede entrar como cualquier usuario",
        'Léela del entorno, os.environ["SECRET_KEY"], y cámbiala: la que ya se escribió dejó de ser secreta'),
    "STATIC-AUTH-BYPASS-NONE": Rule(
        "Si no llega la credencial, la revisión da permiso",
        "Sin credencial, la respuesta es no: return False"),
    "AUTH-MISSING-FLASK-ROUTE": Rule(
        "Esta ruta cambia datos y no se ve que pregunte quién llama",
        "Pide la sesión o la llave antes de hacer el cambio; si es pública a propósito, déjalo por escrito como excepción"),
    "VERBOSE-ERROR-TRACEBACK-PY": Rule(
        "Cuando falla, la página enseña el recorrido completo del error, con rutas y código",
        "Escribe el detalle en la bitácora y contesta un mensaje general con un número para buscarlo"),
    "VERBOSE-ERROR-EXCEPTION-IN-RESPONSE-PY": Rule(
        "Cuando falla, la página contesta el texto del error, que puede traer consultas, rutas o nombres internos",
        "Escribe el detalle en la bitácora y contesta un mensaje general"),
    "MISSING-TIMEOUT-REQUESTS-PY": Rule(
        "Esta petición puede esperar para siempre: requests no trae límite de tiempo",
        "Agrega timeout=10, o lo que de verdad estés dispuesto a esperar"),
    "MISSING-TIMEOUT-URLLIB-PY": Rule(
        "Esta petición puede esperar para siempre: urlopen no trae límite de tiempo",
        "Agrega timeout=10, o lo que de verdad estés dispuesto a esperar"),
    "MISSING-TIMEOUT-SUBPROCESS-PY": Rule(
        "Si el otro programa se traba, éste se queda esperándolo",
        "Agrega timeout= con lo máximo que debería tardar"),
    "MISSING-RATE-LIMIT-FLASK-ROUTE": Rule(
        "Esta ruta se puede llamar sin parar",
        "Pon un límite por cliente, aquí o en la entrada de la aplicación"),
    "BARE-EXCEPT-HANDLER-PY": Rule(
        "Atrapa cualquier error y sigue como si nada",
        "Atrapa sólo el error que esperas, o al menos escríbelo en la bitácora"),
    "UNTRACED-SQL": Rule(
        "Esta consulta se arma pegando algo que no sé de dónde viene",
        'Saca el dato del texto: execute("… WHERE id = ?", (dato,)). Si es el nombre de una tabla, escógelo de una lista fija'),
    "UNTRACED-COMMAND": Rule(
        "Este comando se arma con algo que no sé de dónde viene",
        'Quita shell=True y pasa una lista: subprocess.run(["programa", dato])'),
    "UNTRACED-CODE": Rule(
        "Aquí se ejecuta código que no sé de dónde viene",
        "Si sólo hay que leer un valor, usa json.loads o ast.literal_eval"),
    "UNTRACED-DESERIALIZE": Rule(
        "Aquí se lee un objeto que no sé de dónde viene, y con sólo leerlo se ejecuta lo que traiga",
        "Si puede venir de fuera, usa json.loads; si no, firma el archivo y revisa la firma antes de leerlo"),
}
