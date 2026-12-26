"""Lo que dice `dowser` en inglés: las reglas del motor, las que van por forma y las frases sueltas.

Los textos en español viven junto al código que los usa, que es donde se corrigen. Aquí está su par en inglés; una prueba
revisa que no falte ninguno y que no sobre ninguno.
"""

from __future__ import annotations

from aios.flow.rules import Rule

RULES: dict[str, Rule] = {
    "FLOW-SQL": Rule(
        "Whoever sends this value can change the SQL query",
        'Take the value out of the query text: execute("… WHERE id = ?", (value,))',
        "it runs"),
    "FLOW-COMMAND": Rule(
        "Whoever sends this value can run commands",
        'Drop shell=True and pass a list: subprocess.run(["program", value]). If you do need the shell, shlex.quote(value)',
        "it runs"),
    "FLOW-PROGRAM": Rule(
        "Whoever sends this value chooses which program runs",
        "Pick the program from a fixed list: PROGRAMS[value]",
        "it runs"),
    "FLOW-CODE": Rule(
        "Whoever sends this value can run Python code",
        "Keep outside data away from eval and exec. To read a value, json.loads or ast.literal_eval",
        "it runs"),
    "FLOW-TEMPLATE": Rule(
        "Whoever sends this value writes the template, and a template runs code",
        'Keep the template fixed and pass the value as a variable: render_template_string("Hello {{ n }}", n=value)',
        "becomes"),
    "FLOW-DESERIALIZE": Rule(
        "Just reading this value runs whatever is inside it",
        "Use a format that carries only data: json.loads or yaml.safe_load",
        "becomes"),
    "FLOW-PATH": Rule(
        "Whoever sends this value can leave the folder",
        "Resolve the path and check it is still inside: (folder / value).resolve().is_relative_to(folder.resolve())",
        "it opens"),
    "FLOW-XSS": Rule(
        "Whoever sends this value can put a script in the page",
        "Escape it when you write it, with html.escape(value), or use a template that does it for you",
        "becomes"),
    "FLOW-SSRF": Rule(
        "Whoever sends this value chooses which server the program connects to",
        "Pick the server from a fixed list and use the value only for the path",
        "connects to"),
    "FLOW-XXE": Rule(
        "An XML from outside can read files on the server",
        "Read the XML without resolve_entities or load_dtd",
        "becomes"),
    "FLOW-LDAP": Rule(
        "Whoever sends this value can change the LDAP filter",
        "Escape it: ldap3.utils.conv.escape_filter_chars(value)",
        "becomes"),
    "FLOW-XPATH": Rule(
        "Whoever sends this value can change the XPath query",
        'Pass it as a variable: tree.xpath("//user[@id=$id]", id=value)',
        "becomes"),
    "FLOW-REDIRECT": Rule(
        "A link to your site can end on someone else's",
        "Accept only paths of your own site, or pick the destination from a fixed list",
        "leads to"),
    "FLOW-SESSION": Rule(
        "A value from outside is stored in the session as if it were already trusted",
        "Check it before storing it: nobody questions what comes out of the session",
        "becomes"),
    "CALL-WEAK-HASH": Rule(
        "md5 and sha1 can be forged",
        "Use sha256. If it is only a cache key, say so: usedforsecurity=False"),
    "CALL-WEAK-HASH-SECRET": Rule(
        "A password hashed with md5 or sha1 can be guessed by trying",
        "Store it with hashlib.scrypt or argon2, which are slow on purpose"),
    "CALL-WEAK-RANDOM": Rule(
        "This secret value can be predicted",
        "Use the secrets module, for example secrets.token_urlsafe()"),
    "CALL-COOKIE": Rule(
        "The cookie also travels over connections that are not encrypted",
        "Create it with secure=True"),
    "DEBUG-CODE-FLASK-ACTIVE": Rule(
        "Debug mode is on: whoever causes an error may reach a Python console",
        "Take it out of the code and turn it on only on your machine: flask run --debug"),
    "DEBUG-CODE-DJANGO-SETTING": Rule(
        "DEBUG is on: every error shows the code and the settings to whoever visits the page",
        'Read it from the environment, off by default: DEBUG = os.environ.get("DEBUG") == "1"'),
    "INSECURE-BIND-DJANGO-WILDCARD-HOST": Rule(
        "ALLOWED_HOSTS accepts any name: the links your site sends can be forged",
        "Write the names of your site, without asterisks"),
    "INSECURE-BIND-PYTHON": Rule(
        "The server listens on every network the machine is on",
        "Outside a container use 127.0.0.1; inside one, publish only the port you need"),
    "SENSITIVE-DATA-LOG-PY": Rule(
        "A secret is written to the log, where anyone who can read logs will see it",
        "Write who it belongs to, not what it says"),
    "CREDENTIAL-PLAINTEXT-FILE-WRITE-PY": Rule(
        "A secret is saved to a file without encryption",
        "Keep it in a secrets manager or in the system keyring"),
    "SESSION-KEY-IN-CODE-PY": Rule(
        "The key that signs the sessions is written in the code: whoever reads it can get in as any user",
        'Read it from the environment, os.environ["SECRET_KEY"], and change it: the one in the code is no longer a secret'),
    "STATIC-AUTH-BYPASS-NONE": Rule(
        "When the credential is missing, the check says yes",
        "With no credential, the answer is no: return False"),
    "AUTH-MISSING-FLASK-ROUTE": Rule(
        "This route changes data and nothing seems to ask who is calling",
        "Ask for the session or the key before making the change; if it is public on purpose, write it down as an exception"),
    "VERBOSE-ERROR-TRACEBACK-PY": Rule(
        "When it fails, the page shows the whole traceback, with paths and code",
        "Write the detail to the log and answer a general message with a number to look it up"),
    "VERBOSE-ERROR-EXCEPTION-IN-RESPONSE-PY": Rule(
        "When it fails, the page answers with the text of the error, which can carry queries, paths or internal names",
        "Write the detail to the log and answer a general message"),
    "MISSING-TIMEOUT-REQUESTS-PY": Rule(
        "This request can wait forever: requests has no time limit of its own",
        "Add timeout=10, or whatever you are really willing to wait"),
    "MISSING-TIMEOUT-URLLIB-PY": Rule(
        "This request can wait forever: urlopen has no time limit of its own",
        "Add timeout=10, or whatever you are really willing to wait"),
    "MISSING-TIMEOUT-SUBPROCESS-PY": Rule(
        "If the other program hangs, this one waits for it",
        "Add timeout= with the longest it should ever take"),
    "MISSING-RATE-LIMIT-FLASK-ROUTE": Rule(
        "This route can be called without end",
        "Set a limit per client, here or at the entrance of the application"),
    "BARE-EXCEPT-HANDLER-PY": Rule(
        "It catches any error and carries on as if nothing had happened",
        "Catch only the error you expect, or at least write it to the log"),
    "UNTRACED-SQL": Rule(
        "This query is built by pasting in something I cannot trace",
        'Take the value out of the text: execute("… WHERE id = ?", (value,)). If it is a table name, pick it from a fixed list',
        "becomes"),
    "UNTRACED-COMMAND": Rule(
        "This command is built with something I cannot trace",
        'Drop shell=True and pass a list: subprocess.run(["program", value])',
        "becomes"),
    "UNTRACED-CODE": Rule(
        "Code that I cannot trace runs here",
        "If all you need is to read a value, use json.loads or ast.literal_eval",
        "becomes"),
    "UNTRACED-DESERIALIZE": Rule(
        "An object I cannot trace is read here, and just reading it runs whatever it carries",
        "If it can come from outside, use json.loads; if not, sign the file and check the signature before reading it",
        "becomes"),
}

SHAPES: dict[str, str] = {
    "STATIC-SQL-FSTRING": "SQL query written as an f-string: pass the values apart from the text",
    "STATIC-SQL-CONCAT": "SQL query glued together from pieces: pass the values apart from the text",
    "STATIC-CMD-SHELL-TRUE": "Command run through the shell: pass a list and drop shell=True",
    "STATIC-XSS-FSTRING-HTML": "HTML written as an f-string without escaping: a value can bring a script",
    "STATIC-CLEARTEXT-LEGACY-IP": "Plain http to an internal address: whoever is on the network can read it; use https",
    "STATIC-PATH-TRAVERSAL": "User input reaches open() without a check: it can leave the folder",
    "STATIC-PICKLE-DESERIALIZATION": "pickle runs whatever the file carries: use json for anything that can come from outside",
    "STATIC-XXE-LXML": "XML read with external entities on: a document can read files on the server",
    "STATIC-SQL-CSHARP-CONCAT": "SQL query glued together in SqlCommand: use parameters",
    "STATIC-CMD-CSHARP-SHELL-EXECUTE": "Program started with UseShellExecute=true: set it to false and pass the arguments as a list",
    "STATIC-XSS-CSHARP-RESPONSE-WRITE": "Response.Write puts request data in the page without escaping it",
    "STATIC-DESERIALIZATION-CSHARP": "BinaryFormatter runs whatever the data carries: use System.Text.Json",
    "STATIC-XXE-CSHARP-XMLRESOLVER": "XmlDocument with a resolver: a document can read files on the server; set XmlResolver to null",
    "STATIC-PATH-TRAVERSAL-CSHARP": "Request data ends in a file path: it can leave the folder",
    "STATIC-SQL-JAVA-CONCAT": "SQL query glued together in a Statement: use PreparedStatement",
    "STATIC-CMD-JAVA-RUNTIME-EXEC": "Runtime.exec with a built command: use ProcessBuilder with a list",
    "STATIC-XSS-JAVA-WRITER": "A request parameter is printed in the page without escaping it",
    "STATIC-DESERIALIZATION-JAVA-OIS": "ObjectInputStream runs whatever the data carries: use JSON, or an ObjectInputFilter",
    "STATIC-XXE-JAVA-DBF": "DocumentBuilderFactory with its default settings: a document can read files on the server",
    "STATIC-SQL-COBOL-CONCAT": "EXEC SQL glued together with a host variable: use parameters",
    "STATIC-SQL-PHP-CONCAT": "SQL query glued together in PHP: use prepared statements",
    "STATIC-CMD-PHP-EXEC": "Command built with a variable: use escapeshellarg, or do not call the shell",
    "STATIC-XSS-PHP-ECHO-SUPERGLOBAL": "Request data is printed in the page without htmlspecialchars",
    "STATIC-DESERIALIZATION-PHP-UNSERIALIZE": "unserialize runs whatever the data carries: use json_decode",
    "STATIC-PATH-TRAVERSAL-PHP": "Request data ends in a file path or an include: it can leave the folder",
    "STATIC-XXE-PHP-LIBXML-NOENT": "XML read with external entities on: a document can read files on the server",
    "STATIC-XSS-REACT-DANGEROUSLYHTML": "dangerouslySetInnerHTML with a value that changes: it can bring a script",
    "STATIC-XSS-DOM-INNERHTML": "innerHTML with a variable: it can bring a script; use textContent",
    "STATIC-OPEN-REDIRECT-JS": "The page moves to an address held in a variable: check it is one of yours",
    "STATIC-CMD-NODE-CHILDPROCESS": "Command glued together for child_process: use execFile with a list",
    "STATIC-PATH-TRAVERSAL-NODE-FS": "Request data ends in a file path: it can leave the folder",
    "STATIC-SQL-NODE-CONCAT": "SQL query glued together in Node: use parameters",
    "DEBUG-CODE-NET-CUSTOMERRORS-OFF": "customErrors is Off: errors show the code to whoever visits the page",
    "DEBUG-CODE-NET-COMPILATION-DEBUG": "ASP.NET compiled with debug=true: slower, and it tells more than it should",
    "SENSITIVE-DATA-LOG-CSHARP": "A credential is written to the log",
    "SENSITIVE-DATA-LOG-JAVA": "A credential is written to the log",
    "SENSITIVE-DATA-LOG-PHP": "A credential is written to the log or to the page",
    "SENSITIVE-DATA-LOG-JSTS": "A credential is written to the console",
    "AUTH-MISSING-NET-CONTROLLER": "This controller changes data and has no [Authorize]",
    "AUTH-MISSING-EXPRESS-ROUTE": "This Express route changes data and no middleware seems to ask who is calling",
    "VERBOSE-ERROR-STACK-JSTS": "The answer carries the stack of the error: keep it in the log",
    "VERBOSE-ERROR-DISCLOSURE-PHP": "PHP shows its errors in the page: keep them in the log",
    "VERBOSE-ERROR-STACKTRACE-JAVA": "The answer carries the stack of the error: keep it in the log",
    "VERBOSE-ERROR-EXCEPTION-CSHARP": "The answer carries the detail of the exception: keep it in the log",
    "INSECURE-BIND-NODE-EXPRESS": "The server listens on every network: use 127.0.0.1, or publish only the port you need",
    "HARDCODED-INTERNAL-HOSTNAME": "Name of an internal server written in the code: move it to the settings",
    "HARDCODED-ENV-URL-PREFIX": "Address of one environment written in the code: move it to the settings",
    "CREDENTIAL-PLAINTEXT-WEBCONFIG": "Credential in plain sight in web.config: move it to a secrets manager",
    "CREDENTIAL-PLAINTEXT-CONNECTION-STRING": "Password in plain sight in a connection string: move it to a secrets manager",
    "BARE-EXCEPT-HANDLER-CSHARP": "An empty catch: the error happens and nobody finds out",
    "BARE-EXCEPT-HANDLER-JAVA": "An empty catch: the error happens and nobody finds out",
    "BARE-EXCEPT-HANDLER-JSTS": "An empty catch: the error happens and nobody finds out",
    "BARE-EXCEPT-HANDLER-PHP": "An empty catch: the error happens and nobody finds out",
    "MISSING-TIMEOUT-FETCH-JSTS": "fetch without a signal to stop it: it can wait far too long",
    "MISSING-TIMEOUT-AXIOS-JSTS": "axios without a timeout: it can wait forever",
    "MISSING-RATE-LIMIT-EXPRESS-ROUTE": "This Express route changes data and can be called without end",
    "STATIC-REMOVE-IN-ITERATION-CSHARP": "The collection changes while it is being walked: it throws when it runs; walk a copy (ToList) or filter",
    "STATIC-SINGLETON-NO-THREADSAFETY-CSHARP": "Shared instance created without Lazy<T> or a lock: two threads can create two",
    "STATIC-GENERIC-EXCEPTION-CATCH-CSHARP": "Catches every Exception: it hides the ones you did not expect; catch the ones you know",
    "STATIC-EXCESSIVE-TOLIST-CSHARP": "The whole list is loaded in memory: check whether it can stay lazy",
    "STATIC-MISSING-RETRY-EXTERNAL-CALL-CSHARP": "Call to an outside service: check that it retries when the failure is brief",
    "STATIC-SENSITIVE-LOG-CSHARP": "A credential, token or secret is written to the log: hide it first",
    "STATIC-PII-LOG-CSHARP": "Personal data (birth date, ID number, passport, card) is written to the log: hide it first",
    "STATIC-SFTP-NO-HOSTKEY-VERIFICATION-CSHARP": "SFTP without checking the server's key: someone in between can pose as it; handle HostKeyReceived",
    "STATIC-SMTP-NO-TLS-CSHARP": "Nothing in this file shows that the mail travels encrypted: set EnableSsl, or connect with StartTls",
    "STATIC-EXCEPTION-DETAILS-EXPOSURE-CSHARP": "The detail of the exception goes in a mail, an answer or a screen: keep it in the log",
    "STATIC-THROW-EX-DESTROYS-STACK-CSHARP": "'throw ex' loses where the error began: use 'throw;'",
    "STATIC-TIMESPAN-HOURS-MISUSE-CSHARP": "TimeSpan.Hours goes from 0 to 23, it is not the total: use TotalHours",
    "STATIC-IP-LITERAL-IN-CONFIG": "IP address written in the settings: use a DNS name",
    "STATIC-SUBSTRING-NAME-MATCHING-CSHARP": "People matched by a piece of their name: 'MARIA' also matches 'MARIAL'; use a unique identifier",
    "AWS-CDK-KMS-AWS-MANAGED-FORBIDDEN": "Encrypted with a key AWS manages: you do not control its policy or rotation; use a customer managed key",
    "ORG-CDK-STACK-REQUIRES-MANDATORY-TAGS": "CDK stack: check that it sets the tags your organization requires (example policy: "
                                             "CostCenter, Owner, Project, Environment, Application)",
    "AWS-S3-MISSING-KMS-ENCRYPTION": "S3 bucket without your own KMS key: BucketEncryption.KMS with encryption_key",
    "AWS-KMS-AWS-MANAGED-PROHIBITED": "Uses alias/aws/*: only customer managed keys are allowed, except for ACM",
    "ORG-SERVICE-PROHIBITED": "AWS service outside the organization's policy (example: OpsWorks, SimpleDB, Lightsail)",
    "ORG-IAM-ROLE-WRONG-PREFIX": "IAM role without the organization's prefix (example: acme-role-*)",
    "ORG-CDK-DIRECT-COMMAND": "The script calls cdk directly: the example policy asks for the wrapper that sets account, region and role",
    "AWS-IAM-WILDCARD-POLICY": "IAM policy with * in Action or Resource: list only what it needs",
    "VBNET-HARDCODED-IP-IN-URL": "Address with an IP written in the code: move it to the settings and use a DNS name",
    "VBNET-HARDCODED-CONNSTR": "Connection string with the password in the code: move it to a secrets manager",
    "APPSETTINGS-CONNSTR-NO-SECRETS-MANAGER": "Connection string written in appsettings.json: read it from a secrets manager",
    "NETFX-EOL-HIGH": ".NET Framework 4.7 or older, no longer supported: move to .NET 8, or at least 4.8.1",
    "ORG-RESOURCE-SUFFIX-MISSING": "Resource with a fixed name, without the environment (dev, qa, prod): two environments would collide",
    "AWS-CLOUDFRONT-OAI-DEPRECATED": "CloudFront with Origin Access Identity, which is being retired: use Origin Access Control",
    "DOTNET-HARDCODED-DECRYPT-KEY": "Master key written in the code: whoever reads it can decrypt everything else",
    "DOTNET-PREDICTABLE-SALT": "The salt is always the same: it has to be random for each secret and stored next to the result",
    "ORG-CDK-BOOTSTRAP-DEFAULT-FORBIDDEN": "cdk bootstrap without --template: by default it leaves a role with AdministratorAccess",
    "AWS-CDK-ADMIN-ACCESS-POLICY": "AdministratorAccess attached: use a policy with only what it needs",
    "AWS-CDK-FSTRING-WITH-TOKEN": "f-string around a CfnParameter: its value is not known yet; use Fn.join or Fn.sub",
    "AWS-CDK-STR-CONCAT-TOKEN": "CfnParameter handled as if it were text: its value is not known yet; use Fn.join or Fn.sub",
    "AWS-SC-PRODUCTSTACK-MISSING-VALIDATE-FALSE": "ProductStack without validate_template=False in super().__init__",
    "AWS-SC-CONSTRUCT-WITH-CFN-PARAMETER": "CfnParameter inside a Construct: leave it in the ProductStack and pass the values as arguments",
    "ASPNET-IDENTITY-WEAK-PASSWORD": "Weak password policy: ask for at least 8 characters, with capitals, digits and symbols",
    "DOTNET-TRUST-SERVER-CERTIFICATE": "TrustServerCertificate=True: it accepts any certificate, so someone in between can pose as the server",
    "DOTNET-DPAPI-CONFIG-PROVIDER": "Settings encrypted with DPAPI or RSA, which only work on Windows: they will not run in a Linux container",
    "FRONTEND-ANGULAR-EOL": "Angular 16 or older, no longer supported: move to a version that is",
    "ASPNET-CONTROLLER-MISSING-APICONTROLLER": "ControllerBase without [ApiController]: it does not validate what arrives by itself",
    "DOTNET-SQL-ENCRYPT-DISABLED": "Encrypt=False in the connection to SQL Server: the data travels in plain sight",
    "AWS-CDK-LAMBDA-NO-LOG-RETENTION": "Lambda without log_retention: its logs are kept, and paid for, forever",
    "AWS-CDK-SG-OPEN-INGRESS": "Open to the whole internet (0.0.0.0/0): limit it to your addresses, or put a load balancer with WAF in front",
    "AWS-CDK-RDS-NO-STORAGE-ENCRYPTION": "Database without storage_encrypted=True: its disk is not encrypted",
    "AWS-CDK-ALB-WITHOUT-WAF": "Load balancer without a WAF in front: associate a WebACL",
    "AWS-CDK-CLOUDFRONT-NO-OAC": "CloudFront with Origin Access Identity, which is being retired: use S3OriginAccessControl",
    "AWS-CDK-S3-NO-PUBLIC-ACCESS-BLOCK": "S3 bucket without block_public_access: add BlockPublicAccess.BLOCK_ALL and enforce_ssl=True",
    "ORG-CICD-BUILDSPEC-MISSING-TZ": "buildspec without TZ: its logs mix time zones; add TZ: UTC",
    "ORG-CICD-BUILDSPEC-PYTHON-NOT-3-12": "buildspec with a Python other than 3.12, the version of the example policy",
    "ORG-CDK-EKS-RAW-BYPASS-SC-PRODUCT": "EKS cluster created by hand: the organization's catalog already has one that meets its rules",
    "ORG-CDK-ECR-RAW-BYPASS-SC-PRODUCT": "ECR repository created by hand: the organization's catalog already has one that meets its rules",
}

PHRASES: dict[str, str] = {
    # Un hallazgo
    "CRÍTICA": "CRITICAL", "ALTA": "HIGH", "MEDIA": "MEDIUM", "BAJA": "LOW", "AVISO": "NOTE",
    "un modelo de lenguaje": "a language model",
    "quien corre el programa": "whoever runs the program",
    "entra por": "enters by",
    "{origin}, en {file}:{line}": "{origin}, at {file}:{line}",
    "mandando": "sending",
    "y además": "and also",
    "queda": "becomes",
    "suponiendo": "assuming",
    "que {assumed}": "that {assumed}",
    " y que ": " and that ",
    "ojo": "note",
    "este ataque descompone la instrucción, pero no la completa; otro podría":
        "this attack breaks the statement but does not complete it; another one might",
    "{result}   (… es lo que no se sabe)": "{result}   (… is the part nobody knows)",
    "código": "code",
    "arreglo": "fix",
    "también en": "also at",
    "regla": "rule",
    "{shown} y {n} más": "{shown} and {n} more",
    "{name} vacío": "{name} empty",
    "el valor que espera el programa": "the value the program expects",
    "{name} no cambia el dato": "{name} does not change the value",
    "«{condition}» da verdadero": "“{condition}” is true",
    "«{condition}» da falso": "“{condition}” is false",
    "{name} lo deja pasar": "{name} lets it through",
    "Un literal que este proyecto prohíbe": "Text this project does not allow",
    "Quítalo del código; si es un secreto, cámbialo también": "Take it out of the code; if it is a secret, change it too",
    # El resumen
    "Nada que corregir": "Nothing to fix",
    "{n} hallazgo ({detail})": "{n} finding ({detail})",
    "{n} hallazgos ({detail})": "{n} findings ({detail})",
    "{total} en {n} archivo": "{total} in {n} file",
    "{total} en {n} archivos": "{total} in {n} files",
    "1 destino recibe datos de fuera y resistió todos los ataques": "1 sink takes outside data and resisted every attack",
    "{n} destinos reciben datos de fuera y resistieron todos los ataques": "{n} sinks take outside data and resisted every attack",
    "{n} con excepción aprobada": "{n} with an approved exception",
    "{n} de gravedad baja sin mostrar: agrega --todo": "{n} of low severity not shown: add --all",
    "Sin revisar: {what}: {names}": "Not reviewed: {what}: {names}",
    " · se lee con la gramática de Python {version}": " · read with the grammar of Python {version}",
    "Carpetas que no se revisan, por ser generadas, de otros o excluidas: {names}":
        "Folders left out because they are generated, someone else's or excluded: {names}",
    "{n} archivo demasiado grande": "{n} file too big",
    "{n} archivos demasiado grandes": "{n} files too big",
    "{n} archivo de Python que no se pudo leer": "{n} Python file that could not be read",
    "{n} archivos de Python que no se pudieron leer": "{n} Python files that could not be read",
    "{n} función sin terminar de revisar": "{n} function not reviewed to the end",
    "{n} funciones sin terminar de revisar": "{n} functions not reviewed to the end",
    "{n} destino que no se pudo probar": "{n} sink that could not be tested",
    "{n} destinos que no se pudieron probar": "{n} sinks that could not be tested",
    "{n} archivo en el que falló el motor": "{n} file on which the engine failed",
    "{n} archivos en los que falló el motor": "{n} files on which the engine failed",
    "{n} archivo donde una regla tardó demasiado": "{n} file where a rule took too long",
    "{n} archivos donde una regla tardó demasiado": "{n} files where a rule took too long",
    # SARIF
    " (y {others})": " (and {others})",
    " Mandando {attack}{extra} queda: {result}": " Sending {attack}{extra} it becomes: {result}",
    " (suponiendo que {assumed})": " (assuming that {assumed})",
    " Entra por {origin}.": " It enters by {origin}.",
    # Lo que no se pudo hacer
    "no existe {path}": "{path} does not exist",
    "{path} está fuera de esta carpeta; córrelo desde la carpeta del proyecto":
        "{path} is outside this folder; run it from the project folder",
    "no hay archivos que revisar aquí": "there are no files to review here",
    "--staged revisa la carpeta completa; no le pases archivos": "--staged reviews the whole folder; do not give it files",
    "git no pudo leer lo que está por guardarse; ¿es un repositorio?":
        "git could not read what is about to be committed; is this a repository?",
    "aios-config.json no se pudo leer ({error}): se usaron los valores de fábrica":
        "aios-config.json could not be read ({error}): the default settings were used",
    "aios-config.json no tiene la forma esperada: se usaron los valores de fábrica":
        "aios-config.json does not have the expected shape: the default settings were used",
    "el proyecto pide un modelo que no se conoce; los que hay son {known}":
        "the project asks for a model nobody knows; the ones there are: {known}",
    "el proyecto pide mandarle partes de su código a {provider}; para permitirlo, {setting}={provider}":
        "the project asks to send parts of its code to {provider}; to allow it, {setting}={provider}",
    # La ayuda
    "En Python sigue los datos que llegan de fuera y prueba un ataque contra cada destino peligroso, sin ejecutar el código. "
    "En los demás lenguajes reconoce formas peligrosas. Sale con 1 si hay algo grave, con 0 si no, y con 2 si no pudo revisar.":
        "In Python it follows the data that comes from outside and tries an attack on every dangerous sink, without running "
        "the code. In other languages it recognizes dangerous shapes. It exits with 1 if there is something serious, 0 if "
        "there is not, and 2 if it could not review.",
    "carpeta del proyecto, o archivos sueltos (por omisión, esta carpeta)":
        "the project folder, or single files (this folder by default)",
    "sólo lo que está en git add, tal como se va a guardar": "only what is in git add, just as it will be committed",
    "muestra también lo de gravedad baja": "also show what is of low severity",
    "el resultado completo, para otro programa": "the whole result, for another program",
    "guarda el resultado para la pestaña de seguridad de GitHub": "save the result for the security tab of GitHub",
    "en inglés": "in English",
    "ARCHIVO": "FILE", "rutas": "paths",
}
