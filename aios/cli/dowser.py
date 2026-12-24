"""`dowser`: busca fallas en una carpeta y las explica en la terminal.

En Python sigue los datos que llegan de fuera y prueba un ataque contra cada destino peligroso, sin ejecutar el código.
En los demás lenguajes reconoce formas peligrosas. Sale con 1 si hay algo grave, con 0 si no, y con 2 si no pudo revisar.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from aios import __version__
from aios.core.security_gate import Finding, Review, _read_config, as_dict, explain, review
from aios.core.staged import NoRepository, staged_copy
from aios.core.suppressions import open_findings
from aios.words import SPANISH, Language, Phrase

NAMES = {"CRITICAL": "CRÍTICA", "HIGH": "ALTA", "MEDIUM": "MEDIA", "LOW": "BAJA", "INFO": "AVISO"}
GRAVE = ("CRITICAL", "HIGH")
ORIGINS = {"model": "un modelo de lenguaje", "local": "quien corre el programa"}
ABOUT = ("En Python sigue los datos que llegan de fuera y prueba un ataque contra cada destino peligroso, sin ejecutar el código. "
         "En los demás lenguajes reconoce formas peligrosas. Sale con 1 si hay algo grave, con 0 si no, y con 2 si no pudo revisar.")
HOME = "https://github.com/christianescamilla15-cell/aios-framework"


def one_line(text: str, limit: int = 110) -> str:
    """En una línea y con los saltos a la vista, para que se note lo que de verdad se mandó."""
    line = text.replace("\n", "\\n").replace("\t", "\\t").replace("\r", "\\r")
    return line if len(line) <= limit else line[:limit - 1] + "…"


def _places(places: list[tuple[str, int]], say: Language, limit: int = 4) -> str:
    shown = ", ".join(f"{file}:{line}" for file, line in places[:limit])
    return shown if len(places) <= limit else say("{shown} y {n} más", shown=shown, n=len(places) - limit)


def _settings(others: list[tuple[str, str]], say: Language) -> str:
    """Lo que tienen que traer las demás entradas para que el programa llegue hasta ahí."""
    return ", ".join(f"{name} = {say.tell(text)}" if text else say("{name} vacío", name=name) for name, text in others)


def _assumed(f: Finding, say: Language) -> str:
    return say(" y que ").join(map(say.tell, f.assumes))


def describe(f: Finding, say: Language = SPANISH) -> list[str]:
    """Un hallazgo en unas cuantas líneas: dónde, qué puede pasar, con qué se probó y cómo se arregla."""
    rule = explain(f.rule_id, say)
    rows = [("", f"{say(NAMES.get(f.severity, f.severity))}  {f.file}:{f.line}  {rule.title or f.snippet}")]
    if f.origin:
        origin = f.origin + (f" ({say(ORIGINS[f.origin_kind])})" if f.origin_kind in ORIGINS else "")
        file, line = f.trail[0] if f.trail else (f.file, f.line)
        rows.append((say("entra por"), origin if (file, line) == (f.file, f.line) else
                     say("{origin}, en {file}:{line}", origin=origin, file=file, line=line)))
    if f.attack:
        rows.append((say("mandando"), one_line(f.attack)))
        if f.others:
            rows.append((say("y además"), one_line(_settings(f.others, say))))
        rows.append((rule.shows, one_line(f.result)))
        if f.assumes:
            rows.append((say("suponiendo"), say("que {assumed}", assumed=_assumed(f, say))))
        if not f.works:
            rows.append((say("ojo"), say("este ataque descompone la instrucción, pero no la completa; otro podría")))
    elif f.rule_id.startswith("UNTRACED-"):
        rows.append((say("queda"), say("{result}   (… es lo que no se sabe)", result=one_line(f.result))))
    elif f.snippet and rule.title:
        rows.append((say("código"), one_line(f.snippet)))
    if rule.fix:
        rows.append((say("arreglo"), rule.fix))
    if f.also:
        rows.append((say("también en"), _places(f.also, say)))
    rows.append((say("regla"), f"{f.rule_id} · {f.cwe}"))
    return [text if not name else f"    {name:<12}{text}" for name, text in rows]


def summary(found: list[Finding], hidden: int, result: Review, waived: int, say: Language = SPANISH) -> str:
    counts = [(sum(f.severity == s for f in found), say(NAMES[s]).lower()) for s in NAMES]
    detail = ", ".join(f"{n} {name}{'s' if n > 1 and not say.english else ''}" for n, name in counts if n)
    total = say("Nada que corregir") if not found else say(
        "{n} hallazgo ({detail})" if len(found) == 1 else "{n} hallazgos ({detail})", n=len(found), detail=detail)
    parts = [say("{total} en {n} archivo" if result.files == 1 else "{total} en {n} archivos", total=total, n=result.files)]
    if result.resisted:
        parts.append(say("{n} destinos reciben datos de fuera y resistieron todos los ataques", n=result.resisted)
                     if result.resisted > 1 else say("1 destino recibe datos de fuera y resistió todos los ataques"))
    if waived:
        parts.append(say("{n} con excepción aprobada", n=waived))
    if hidden:
        parts.append(say("{n} de gravedad baja sin mostrar: agrega --todo", n=hidden))
    lines = [" · ".join(parts)]
    if result.gaps:
        names = [*result.unread, *result.unfinished, *result.unreached, *result.too_big, *result.slow,
                 *(f"{file} ({error})" for file, error in result.broken)]
        version = f"{sys.version_info[0]}.{sys.version_info[1]}"
        grammar = say(" · se lee con la gramática de Python {version}", version=version) if result.unread else ""
        lines.append(say("Sin revisar: {what}: {names}", what=", ".join(map(say.tell, result.gaps)), names=_some(names, 5)) + grammar)
    if result.skipped:
        lines.append(say("Carpetas que no se revisan, por ser generadas, de otros o excluidas: {names}",
                         names=_some(result.skipped, 8)))
    return "\n".join(lines)


def _some(names: list[str], limit: int) -> str:
    return ", ".join(names[:limit]) + (" …" if len(names) > limit else "")


# ── SARIF: el formato que lee la pestaña de seguridad de GitHub ──────────────────────────────────────────

_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0", "INFO": "0.5"}
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}


def _place(file: str, line: int) -> dict:
    return {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": max(line, 1)}}}


def as_sarif(found: list[Finding], say: Language = SPANISH) -> dict:
    """Cada hallazgo con el recorrido del dato, que GitHub muestra paso por paso."""
    rules, results = {}, []
    for f in found:
        rule = explain(f.rule_id, say)
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "shortDescription": {"text": rule.title or f.rule_id},
            "help": {"text": rule.fix or rule.title or f.rule_id},
            "properties": {"security-severity": _SCORE.get(f.severity, "0.5"),
                           "tags": ["security", f"external/cwe/cwe-{f.cwe.removeprefix('CWE-').zfill(3)}"]}})
        extra = say(" (y {others})", others=_settings(f.others, say)) if f.others else ""
        proof = say(" Mandando {attack}{extra} queda: {result}", attack=repr(one_line(f.attack)), extra=extra,
                    result=one_line(f.result, 200)) if f.attack else ""
        proof += say(" (suponiendo que {assumed})", assumed=_assumed(f, say)) if f.assumes else ""
        origin = say(" Entra por {origin}.", origin=f.origin) if f.origin else ""
        result = {"ruleId": f.rule_id, "level": _LEVEL.get(f.severity, "note"),
                  "message": {"text": f"{rule.title or f.snippet}.{origin}{proof}"}, "locations": [_place(f.file, f.line)]}
        if f.trail:
            steps = [{"location": _place(file, line)} for file, line in f.trail]
            result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
        if f.also:
            result["relatedLocations"] = [_place(file, line) for file, line in f.also]
        results.append(result)
    driver = {"name": "Dowser", "version": __version__, "informationUri": HOME, "rules": list(rules.values())}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": driver}, "results": results}]}


# ── La consola ───────────────────────────────────────────────────────────────────────────────────────────


def _targets(paths: list[str]) -> tuple[Path, Optional[list[str]]]:
    """La carpeta del proyecto y, si se pidieron archivos sueltos, cuáles."""
    given = [Path(p) for p in paths] or [Path(".")]
    for path in given:
        if not path.exists():
            raise ValueError(Phrase("no existe {path}", path=path))
    if len(given) == 1 and given[0].is_dir():
        return given[0].resolve(), None
    root = Path.cwd().resolve()
    files: list[str] = []
    for path in given:
        full = path.resolve()
        if not full.is_relative_to(root):
            raise ValueError(Phrase("{path} está fuera de esta carpeta; córrelo desde la carpeta del proyecto", path=path))
        files += [str(p.relative_to(root)) for p in sorted(full.rglob("*")) if p.is_file()] if full.is_dir() else [
            str(full.relative_to(root))]
    return root, files


def _report(root: Path, files: Optional[list[str]], args: argparse.Namespace, say: Language) -> int:
    """Revisa, enseña lo que encontró y devuelve el código de salida."""
    config, config_error = _read_config(root)
    result = review(root, config, files)
    for note in [*([config_error] if config_error else []), *result.notes]:
        print(f"dowser: {say.tell(note)}", file=sys.stderr)
    found, waived = open_findings(result.findings, root)
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(as_sarif(found, say), ensure_ascii=False, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps({"files": result.files, "findings": [as_dict(f, say) for f in found], "resisted": result.resisted,
                          "suppressed": waived, "not_reviewed": [say.tell(gap) for gap in result.gaps], "skipped": result.skipped,
                          "notes": [say.tell(note) for note in result.notes]}, ensure_ascii=False, indent=2))
    elif not result.files:
        print(f"dowser: {say('no hay archivos que revisar aquí')}", file=sys.stderr)
    else:
        shown = [f for f in found if args.todo or f.severity in GRAVE or f.severity == "MEDIUM"]
        for f in shown:
            print("\n".join(describe(f, say)), end="\n\n")
        print(summary(shown, len(found) - len(shown), result, waived, say))
    if not result.files:
        return 0 if args.staged else 2  # un commit que sólo cambia documentos está bien; una carpeta vacía, no
    return int(any(f.severity in GRAVE for f in found))


def main(argv: Optional[list[str]] = None) -> int:
    # El idioma se decide antes de leer los demás argumentos, para que la ayuda también salga en él.
    say = Language("--en" in (sys.argv[1:] if argv is None else argv))
    parser = argparse.ArgumentParser(prog="dowser", description=say(ABOUT))
    parser.add_argument("rutas", nargs="*", metavar=say("rutas"),
                        help=say("carpeta del proyecto, o archivos sueltos (por omisión, esta carpeta)"))
    parser.add_argument("--staged", action="store_true", help=say("sólo lo que está en git add, tal como se va a guardar"))
    parser.add_argument("--todo", "--all", action="store_true", help=say("muestra también lo de gravedad baja"))
    parser.add_argument("--json", action="store_true", help=say("el resultado completo, para otro programa"))
    parser.add_argument("--sarif", metavar=say("ARCHIVO"),
                        help=say("guarda el resultado para la pestaña de seguridad de GitHub"))
    parser.add_argument("--en", action="store_true", help=say("en inglés"))
    parser.add_argument("--version", action="version", version=f"dowser {__version__}")
    args = parser.parse_args(argv)
    try:
        root, files = _targets(args.rutas)
        if args.staged and files is not None:
            raise ValueError(Phrase("--staged revisa la carpeta completa; no le pases archivos"))
        if not args.staged:
            return _report(root, files, args, say)
        with staged_copy(root) as (copy, changed):
            return _report(copy, changed, args, say)
    except (ValueError, NoRepository) as error:
        print(f"dowser: {say.tell(error.args[0]) if error.args else error}", file=sys.stderr)
        return 2


def run() -> None:
    sys.exit(main())


if __name__ == "__main__":
    run()
