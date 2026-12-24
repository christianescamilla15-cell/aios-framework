"""Servidor MCP: las revisiones de este proyecto como herramientas para un agente (Claude Code u otro cliente).

    aios-mcp              # por entrada y salida estándar, lo normal
    aios-mcp --http 8765  # por HTTP, sólo en esta máquina

En Claude Code (~/.claude.json):

    {"mcpServers": {"aios": {"command": "aios-mcp", "args": [], "env": {"AIOS_MCP_ROOTS": "/ruta/a/mis/proyectos"}}}}

Un agente hace lo que le diga el texto que acaba de leer, así que aquí sólo alcanza lo que nombró la persona:

    AIOS_MCP_ROOTS          carpetas que puede revisar (sin ella, sólo la carpeta donde arrancó el servidor)
    AIOS_ARENA_HOSTS        servidores que puede atacar la arena, además de esta máquina
    AIOS_ENGAGEMENT_SCRIPT  el generador de expedientes; nunca se corre el que diga el proyecto revisado
"""

from __future__ import annotations

import argparse
import json
import os
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Optional

from mcp.server.fastmcp import FastMCP

from .core.arena_runner import list_targets as _arena_list_targets
from .core.arena_runner import run_arena as _run_arena
from .core.boundaries import NotAllowed, agent_folder, agent_name, agent_script, agent_url
from .core.engagement_scaffold import run_scaffold as _run_scaffold
from .core.release_gate import check_release_readiness
from .core.report_aggregator import build_report
from .core.security_gate import as_dict, review
from .core.suppressions import open_findings


app = FastMCP("aios")
_SHOWN = 20  # hallazgos que se mandan completos; de los demás va la cuenta


def _kcb_emit(
    event_type: str,
    payload: dict,
    duration_ms: Optional[int] = None,
    correlation_id: Optional[str] = None,
) -> None:
    """Emit event to kcb events.jsonl · no-op if KCB_SESSION_ID unset.
    Never raises · instrumentation failures must not break the tool."""
    session_id = os.environ.get("KCB_SESSION_ID")
    if not session_id:
        return
    try:
        state_dir = Path(os.environ.get("KCB_STATE_DIR", ".kcb-state")).expanduser()
        events_path = state_dir / "events.jsonl"
        event: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "session_id": session_id,
            "event_type": event_type,
            "actor": os.environ.get("KCB_ACTOR", "aios-mcp"),
            "payload": payload,
        }
        if duration_ms is not None:
            event["duration_ms"] = duration_ms
        if correlation_id:
            event["correlation_id"] = correlation_id
        events_path.parent.mkdir(parents=True, exist_ok=True)
        with events_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    except Exception:
        pass


def instrument_tool(func: Callable) -> Callable:
    """Decorator · emit mcp_tool_call start/end events to the kcb bridge.
    Args are sanitized to str and truncated to 200 chars. No-op when
    KCB_SESSION_ID is unset. Errors never leak from instrumentation.

    Lo que la persona no autorizó vuelve como {"error": ...}, con la forma de autorizarlo."""
    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        tool_name = func.__name__
        correlation_id = f"mcp-{tool_name}-{int(time.time() * 1000)}"
        sanitized: dict[str, Any] = {}
        for i, a in enumerate(args):
            sanitized[f"arg{i}"] = str(a)[:200]
        for k, v in kwargs.items():
            sanitized[k] = str(v)[:200]
        _kcb_emit(
            "mcp_tool_call",
            {"tool": tool_name, "phase": "start", "args": sanitized},
            correlation_id=correlation_id,
        )
        start = time.perf_counter()
        error_msg: Optional[str] = None
        try:
            return func(*args, **kwargs)
        except NotAllowed as refusal:
            error_msg = str(refusal)[:300]
            return {"error": str(refusal)}
        except Exception as exc:
            error_msg = f"{type(exc).__name__}: {exc}"[:300]
            raise
        finally:
            duration_ms = int((time.perf_counter() - start) * 1000)
            payload: dict[str, Any] = {"tool": tool_name, "phase": "end"}
            if error_msg:
                payload["error"] = error_msg
            _kcb_emit(
                "mcp_tool_call",
                payload,
                duration_ms=duration_ms,
                correlation_id=correlation_id,
            )
    return wrapper


@app.tool()
@instrument_tool
def security_scan(project_path: str) -> dict:
    """Busca fallas de seguridad en una carpeta. En Python sigue los datos que llegan de fuera y prueba un ataque contra
    cada destino: cada hallazgo trae por dónde entra, con qué texto se probó, qué quedó y cómo se arregla. En los demás
    lenguajes reconoce formas peligrosas. `not_reviewed` dice qué no se pudo revisar: si no está vacío, cero hallazgos no
    quiere decir cero fallas."""
    root = agent_folder(project_path)
    result = review(root)
    found, waived = open_findings(result.findings, root)
    by_sev: dict[str, int] = {}
    for f in found:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    return {
        "path": str(root),
        "files": result.files,
        "total_findings": len(found),
        "by_severity": by_sev,
        "top_findings": [as_dict(f) for f in found[:_SHOWN]],
        "resisted": result.resisted,
        "suppressed": waived,
        "not_reviewed": result.gaps,
        "skipped": result.skipped,
        "notes": result.notes,
    }


@app.tool()
@instrument_tool
def release_gate_check(project_path: str) -> dict:
    """Ejecuta el release gate completo (7 checks · incluye security
    static scan). Util para queries tipo 'puedo desplegar?'."""
    root = agent_folder(project_path)
    try:
        return check_release_readiness(root)
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)}


@app.tool()
@instrument_tool
def arena_list_targets() -> dict:
    """Lista los TUTs (Target-Under-Test) disponibles para Arena
    self-play. Requiere `arena` CLI en PATH."""
    targets = _arena_list_targets()
    return {"count": len(targets), "targets": targets}


@app.tool()
@instrument_tool
def arena_run(
    target: str,
    max_rounds: int = 10,
    target_url: Optional[str] = None,
    timeout_seconds: int = 1200,
) -> dict:
    """Ejecuta Arena self-play (Mythos vs Nemesis) contra un TUT.
    Retorna verdict + metadata + path al timeline. Si target_url
    esta seteado, activa NucleiExploitRunner contra HTTP vivo: sólo en
    esta máquina o en los servidores de AIOS_ARENA_HOSTS."""
    result = _run_arena(
        target=agent_name(target, "target"),
        target_url=agent_url(target_url) if target_url else None,
        max_rounds=min(max(max_rounds, 1), 50),
        timeout_seconds=min(max(timeout_seconds, 1), 3600),
    )
    return {
        "ok": result.ok,
        "verdict": result.verdict,
        "rounds_completed": result.rounds_completed,
        "mythos_win_streak": result.mythos_win_streak,
        "stalemate_counter": result.stalemate_counter,
        "run_id": result.run_id,
        "timeline_path": result.timeline_path,
        "elapsed_seconds": result.elapsed_seconds,
        "detail": result.detail[:400],
    }


@app.tool()
@instrument_tool
def engagement_list(project_root: str = ".") -> dict:
    """Lista el catalogo de apps para Nemesis engagement scaffolds.
    Corre el script que la persona puso en AIOS_ENGAGEMENT_SCRIPT."""
    result = _run_scaffold(agent_folder(project_root), ["--list"], timeout=30, script=agent_script())
    return {
        "ok": result.ok,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
    }


@app.tool()
@instrument_tool
def engagement_scaffold(
    app_id: str,
    project_root: str = ".",
    quarter: Optional[str] = None,
    force: bool = False,
    dry_run: bool = False,
) -> dict:
    """Genera el paquete de engagement (roe.yaml + BRIEFING + PREFLIGHT
    + RUNBOOK) para una app del catalogo. Default FROZEN."""
    root = agent_folder(project_root)
    args = ["--app", agent_name(app_id, "app_id")]
    if quarter:
        args.extend(["--quarter", agent_name(quarter, "quarter")])
    if force:
        args.append("--force")
    if dry_run:
        args.append("--dry-run")
    result = _run_scaffold(root, args, timeout=60, script=agent_script())
    return {
        "ok": result.ok,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
    }


@app.tool()
@instrument_tool
def aggregate_report(project_path: str) -> dict:
    """Genera el reporte consolidado (release + arena + SARIF +
    engagements) como markdown · no escribe a disco, retorna string."""
    root = agent_folder(project_path)
    report = build_report(root)
    return {
        "generated_at": report.generated_at,
        "root": report.root,
        "sections_count": len(report.sections),
        "markdown": report.to_markdown(),
    }


@app.tool()
@instrument_tool
def forbidden_literals_suggest(project_path: str = ".") -> dict:
    """Devuelve guia + estado del config de forbidden_literals que
    security_scan consume desde aios-config.json.

    Verifica si `aios-config.json` existe en project_path y reporta
    el count actual. Retorna categorias de ejemplo con placeholders
    (patrones genericos · no valores sensibles) y un JSON template
    listo para copy-paste al config."""
    root = agent_folder(project_path)
    cfg_file = root / "aios-config.json"
    current_count = 0
    current_enabled = False
    config_status = "missing"
    if cfg_file.exists():
        config_status = "present"
        try:
            raw = json.loads(cfg_file.read_text(encoding="utf-8"))
            sg = raw.get("security_gate", {}) if isinstance(raw, dict) else {}
            current_enabled = bool(sg.get("enabled", False))
            current_count = len(
                [lit for lit in sg.get("forbidden_literals", []) if lit]
            )
        except Exception as exc:  # noqa: BLE001
            config_status = f"invalid_json: {exc}"

    example_categories = [
        {
            "category": "hardcoded_credentials",
            "description": "passwords, API keys, secret tokens inline en codigo",
            "placeholders": [
                "<HARDCODED_PASSWORD>",
                "<API_KEY_LITERAL>",
                "<BEARER_TOKEN>",
            ],
        },
        {
            "category": "internal_ip_addresses",
            "description": "IPs de red interna que no deben salir del perimetro",
            "placeholders": [
                "<INTERNAL_IP_PROD>",
                "<INTERNAL_IP_STAGE>",
                "<DB_HOST_LITERAL>",
            ],
        },
        {
            "category": "domain_specific_ids",
            "description": "IDs de negocio que no deben quedar hardcoded",
            "placeholders": [
                "<FIXTURE_RECORD_ID>",
                "<TEST_TRANSACTION_CODE>",
                "<LEGACY_SERVICE_ID>",
            ],
        },
        {
            "category": "project_branding",
            "description": "nombres codigo o branding que no debe filtrarse",
            "placeholders": [
                "<INTERNAL_PROJECT_CODENAME>",
                "<LEGACY_SYSTEM_NAME>",
            ],
        },
    ]

    template = {
        "security_gate": {
            "enabled": True,
            "strict": False,
            "max_critical": 0,
            "max_high": 5,
            "forbidden_literals": [
                "<REPLACE_WITH_YOUR_LITERAL_1>",
                "<REPLACE_WITH_YOUR_LITERAL_2>",
            ],
        }
    }

    return {
        "config_path": str(cfg_file),
        "config_status": config_status,
        "security_gate_enabled": current_enabled,
        "current_forbidden_literals_count": current_count,
        "how_to_configure": (
            "Agrega tus literales en aios-config.json -> "
            "security_gate.forbidden_literals (lista de strings). "
            "Despues corre security_scan o release_gate_check para que "
            "los detecte. Este tool NO expone los literales en si · "
            "se cargan desde el config del proyecto."
        ),
        "example_categories": example_categories,
        "config_template": template,
        "canonical_catalog_hint": (
            "Mantén el catálogo canónico de literales en un repositorio "
            "privado de la organización (nunca en el repo auditado) y "
            "cópialo al aios-config.json local del proyecto."
        ),
    }


def main(argv: Optional[list[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="AIOS MCP server")
    parser.add_argument(
        "--http", type=int, default=None,
        help="Si se pasa un puerto, sirve MCP sobre HTTP (default: stdio)",
    )
    args = parser.parse_args(argv)

    if args.http:
        app.run(transport="sse", host="127.0.0.1", port=args.http)
    else:
        app.run(transport="stdio")


if __name__ == "__main__":
    main()
