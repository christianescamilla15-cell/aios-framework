"""AIOS y Dowser. La versión sale del paquete instalado, para que no haya dos que puedan contradecirse."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("aios-kiro")
except PackageNotFoundError:
    __version__ = "5.1.0"  # se está usando la carpeta sin instalarla
