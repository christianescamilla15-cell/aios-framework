#!/usr/bin/env python3
"""Califica a Dowser con OWASP Benchmark para Python, y a los resultados de otros que el propio OWASP publica ahí.

    git clone https://github.com/OWASP-Benchmark/BenchmarkPython && cd BenchmarkPython
    git checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba      # Python 3.12 o superior: su código no se lee con menos
    python <aquí>/herramientas/examen_owasp.py . impares|pares|todos

Mientras se programó el motor sólo se leyeron los casos IMPARES. Los pares son el examen: de ellos se da la cuenta y nunca
cuáles fallan, para que nadie, tampoco el autor, los use para ajustar. Las dos mitades salen del mismo generador, así que
esto dice qué tan bien se entienden esas formas y no cómo le irá con cualquier programa.

Un caso acierta si se avisa en él con el mismo número de CWE. El puntaje es el de OWASP: aciertos menos falsas alarmas,
promediado entre categorías.
"""

from __future__ import annotations

import csv
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

from aios.flow import scan_folder

# Bandit y Bearer usan otro número para lo mismo. Se les cuenta como acierto: la diferencia es de catálogo.
SAME = {"Bandit": {327: 328, 20: 611}, "Bearer": {326: 327, 327: 328}}


def expected(root: Path, half: str) -> dict[str, tuple[str, bool, int]]:
    """Caso → (categoría, si de veras tiene la falla, CWE)."""
    rows = csv.reader((root / "expectedresults-0.1.csv").read_text().splitlines())
    cases = {row[0]: (row[1], row[2] == "true", int(row[3])) for row in rows if not row[0].startswith("#")}
    wanted = {"impares": (1,), "pares": (0,), "todos": (0, 1)}[half]
    return {name: case for name, case in cases.items() if int(name[-5:]) % 2 in wanted}


def dowser(root: Path, cases: dict) -> dict[str, set[int]]:
    told = {}
    for name in cases:
        report = scan_folder(root, [root / "testcode" / f"{name}.py"])
        if report.unread or report.broken:
            sys.exit(f"{name}: no se pudo leer {report.unread or report.broken}")
        told[name] = {int(f.cwe) for f in report.findings}
    return told


def bandit(root: Path) -> dict[str, set[int]]:
    run = json.loads((root / "results/BenchmarkPython-Bandit.sarif").read_text())["runs"][0]
    cwe = {rule["id"]: int(next(t for t in rule["properties"]["tags"] if "cwe" in t).rsplit("-", 1)[1])
           for rule in run["tool"]["driver"]["rules"]}
    told: dict[str, set[int]] = defaultdict(set)
    for result in run["results"]:
        file = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        told[Path(file).stem].add(cwe[result["ruleId"]])
    return told


def bearer(root: Path) -> dict[str, set[int]]:
    told: dict[str, set[int]] = defaultdict(set)
    for finding in json.loads((root / "results/Benchmark-Bearer-v1.51.1.json").read_text())["findings"]:
        told[Path(finding["filename"]).stem].add(int(finding["cwe_ids"][0]))
    return told


def grade(name: str, cases: dict, told: dict[str, set[int]], detail: bool = False) -> None:
    same = SAME.get(name, {})
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    wrong = []
    for case, (category, real, cwe) in cases.items():
        found = cwe in {same.get(n, n) for n in told.get(case, ())} | set(told.get(case, ()))
        counts[category][(0 if real else 2) + (0 if found else 1)] += 1
        if found != real:
            wrong.append(f"{case[-5:]} ({category}, {'de más' if found else 'se escapa'})")
    scores = []
    for category, (seen, lost, false, quiet) in sorted(counts.items()):
        scores.append(seen / max(seen + lost, 1) - false / max(false + quiet, 1))
        if detail:
            print(f"  {category:16} ve {seen:3} de {seen + lost:3}   falsas {false:3} de {false + quiet:3}   {scores[-1]:+.0%}")
    seen, lost, false, quiet = (sum(column) for column in zip(*counts.values(), strict=True))
    print(f"{name:7} ve {seen} de {seen + lost} · falsas alarmas {false} de {false + quiet} · puntaje {sum(scores) / len(scores):+.1%}")
    if detail and wrong and all(int(case[:5]) % 2 for case in wrong):
        print("  por ver:", ", ".join(wrong))


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[2] not in ("impares", "pares", "todos"):
        sys.exit(__doc__)
    root, half = Path(sys.argv[1]).resolve(), sys.argv[2]
    cases = expected(root, half)
    start = time.time()
    grade("Dowser", cases, dowser(root, cases), detail=True)
    print(f"  {len(cases)} casos en {time.time() - start:.0f} s")
    grade("Bandit", cases, bandit(root))
    grade("Bearer", cases, bearer(root))


if __name__ == "__main__":
    main()
