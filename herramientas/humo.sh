#!/usr/bin/env bash
# Prueba de humo del paquete INSTALADO (no del árbol): versión esperada + comandos que leen datos del paquete.
# Uso: herramientas/humo.sh <ruta-al-ejecutable-aios> [versión-esperada]
set -euo pipefail
AIOS="${1:?uso: humo.sh <ruta-a-aios> [versión]}"
ESPERADA="${2:-}"
TRABAJO="$(mktemp -d)"
trap 'rm -rf "$TRABAJO"' EXIT
cd "$TRABAJO"

"$AIOS" version | tee version.txt
if [ -n "$ESPERADA" ]; then
  grep -q "v${ESPERADA}" version.txt || { echo "humo: se esperaba v${ESPERADA}"; exit 1; }
fi
"$AIOS" tier classify --app partners >/dev/null                       # tiers.yaml dentro del paquete
"$AIOS" governance check --app billing --root . >/dev/null             # naming.yaml + approvals.yaml
"$AIOS" governance request --type bd-access --app billing --format md --output ./req --audit-root . >/dev/null
ls req/*.md >/dev/null                                                 # plantillas Jinja2 dentro del paquete

# dowser, sobre un programa con una falla: tiene que encontrarla (sale con 1) y contarla en los dos idiomas.
DOWSER="$(dirname "$AIOS")/dowser"
mkdir programa
cat > programa/app.py <<'PY'
from flask import Flask, request
app = Flask(__name__)

@app.get("/read")
def read():
    return open("/srv/files/" + request.args["name"].replace("../", "")).read()
PY
for idioma in "" "--en"; do
  codigo=0
  # shellcheck disable=SC2086
  "$DOWSER" $idioma programa > dowser.txt || codigo=$?
  [ "$codigo" = 1 ] && grep -q "FLOW-PATH" dowser.txt || { echo "humo: dowser no vio la falla"; cat dowser.txt; exit 1; }
done
grep -q "Whoever sends this value" dowser.txt
echo "humo: OK"
