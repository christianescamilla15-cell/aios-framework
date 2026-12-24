"""Arma la página en demo/dist: el motor de este repositorio, un Python que corre en el navegador (Pyodide) y Flask.

    cd demo && npm ci && python3.14 build.py

Necesita Python 3.14, el mismo que trae Pyodide: los módulos van ya compilados para que la página arranque en la mitad.
"""

from __future__ import annotations

import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

DEMO = Path(__file__).resolve().parent
DIST = DEMO / "dist"
AIOS = DEMO.parent / "aios"
PYODIDE = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
FONTS = ("spline-sans/files/spline-sans-latin-400-normal.woff2", "spline-sans/files/spline-sans-latin-700-normal.woff2",
         "spline-sans-mono/files/spline-sans-mono-latin-400-normal.woff2", "spline-sans-mono/files/spline-sans-mono-latin-600-normal.woff2")


def pack(target: Path) -> None:
    """Todo el Python de la página en un solo archivo."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-deps", "--no-compile",
                        "--require-hashes", "--target", str(root), "-r", str(DEMO / "requirements.txt")], check=True, timeout=300)
        shutil.copytree(AIOS / "flow", root / "aios" / "flow", ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("words.py", "english.py"):
            shutil.copy(AIOS / name, root / "aios" / name)
        (root / "aios" / "__init__.py").write_text("")
        shutil.copy(DEMO / "src" / "judge.py", root / "judge.py")
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
            for source in sorted(root.rglob("*.py")):
                name = source.relative_to(root)
                compiled = py_compile.compile(str(source), cfile=str(source.with_suffix(".pyc")), dfile=str(name), doraise=True,
                                              invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
                info = zipfile.ZipInfo(str(name.with_suffix(".pyc")), (2026, 1, 1, 0, 0, 0))    # mismo código, mismo archivo
                info.compress_type = zipfile.ZIP_DEFLATED
                bundle.writestr(info, Path(compiled).read_bytes())
            for note in sorted([*root.glob("*.dist-info/METADATA"), *root.glob("*.dist-info/**/LICENSE*")]):  # Werkzeug lee su versión de ahí
                bundle.writestr(zipfile.ZipInfo(str(note.relative_to(root)), (2026, 1, 1, 0, 0, 0)), note.read_bytes())


def headers(policy: str) -> list[dict[str, str]]:
    return [{"key": "Content-Security-Policy", "value": policy},
            {"key": "X-Content-Type-Options", "value": "nosniff"},
            {"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
            {"key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()"}]


def main() -> None:
    if sys.version_info[:2] != (3, 14):
        sys.exit("build.py necesita Python 3.14, el mismo de Pyodide")
    shutil.rmtree(DIST, ignore_errors=True)
    shutil.copytree(DEMO / "public", DIST)
    for name in ("app.js", "worker.js", "rounds.js", "texts.js", "verdict.js"):
        shutil.copy(DEMO / "src" / name, DIST / name)
    (DIST / "python").mkdir()
    for name in PYODIDE:
        shutil.copy(DEMO / "node_modules" / "pyodide" / name, DIST / "python" / name)
    pack(DIST / "python" / "dowser.zip")
    (DIST / "fonts").mkdir(exist_ok=True)
    for name in FONTS:
        shutil.copy(DEMO / "node_modules" / "@fontsource" / name, DIST / "fonts" / Path(name).name)
    shutil.copy(DEMO / "node_modules/@fontsource/spline-sans/LICENSE", DIST / "fonts" / "OFL.txt")
    own = "'self'"
    page = (f"default-src 'none'; script-src {own}; worker-src {own}; style-src {own}; img-src {own}; font-src {own}; connect-src {own}; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    # Sólo el hilo donde corre Python puede compilar WebAssembly, y no puede hablar con nadie más que este sitio.
    thread = f"default-src 'none'; script-src {own} 'wasm-unsafe-eval'; connect-src {own}"
    forever = [{"key": "Cache-Control", "value": "public, max-age=86400, stale-while-revalidate=604800"}]
    config = {"$schema": "https://openapi.vercel.sh/vercel.json", "headers": [
        {"source": "/((?!worker\\.js).*)", "headers": headers(page)}, {"source": "/worker.js", "headers": headers(thread)},
        {"source": "/(fonts|python)/(.*)", "headers": forever}]}
    (DIST / "vercel.json").write_text(json.dumps(config, indent=2) + "\n")
    for file in sorted(DIST.rglob("*")):
        if file.is_file() and file.stat().st_size > 50_000:
            print(f"{file.relative_to(DIST)}  {file.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    os.umask(0o022)
    main()
