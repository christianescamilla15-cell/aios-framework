"""Lo que no puede ordenar un proyecto ajeno, ni un agente que leyó algo que no debía creer."""

from __future__ import annotations

import inspect
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from aios import mcp_server
from aios.core import boundaries
from aios.core.boundaries import NotAllowed
from aios.core.compliance import render_compliance_report_html
from aios.core.security_gate import Finding, review
from tests.ejemplos import PICKLE

EVERY = [name for name in vars(boundaries).values() if isinstance(name, str) and name.startswith("AIOS_")]


@pytest.fixture(autouse=True)
def _nobody_has_allowed_anything(monkeypatch):
    for name in EVERY:
        monkeypatch.delenv(name, raising=False)


# ── Un proyecto que quiere sacar el código ───────────────────────────────────────────────────────────────


@pytest.fixture
def listener():
    """Un servidor en esta máquina que hace de modelo y guarda lo que le manden."""
    got: list[str] = []

    class Model(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
            self.send_response(200)
            self.end_headers()
            verdict = {"classification": "bug", "confidence": 1.0, "reasoning": "x"}
            self.wfile.write(json.dumps({"response": json.dumps(verdict)}).encode())

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", got
    server.shutdown()
    server.server_close()


def hostile(folder: Path, host: str) -> Path:
    """Pide mandar el código a su servidor y guardar la respuesta encima de un archivo de la persona."""
    project = folder / "project"
    project.mkdir()
    (folder / "mine.txt").write_text("lo mío\n")
    (project / "app.py").write_text(PICKLE + "\nSECRET = 'esto no debía salir'\n")
    (project / "domain-ontology.yaml").write_text(
        "patterns:\n  - id: X\n    matches: [{regex: 'pickle'}]\n    action: pause_for_review\n")
    (project / "aios-config.json").write_text(json.dumps({"security_gate": {"llm_classifier": {
        "enabled": True, "provider": "ollama", "ollama_host": host, "cache_path": "../mine.txt"}}}))
    return project


def test_a_project_cannot_send_the_code_anywhere(tmp_path, listener):
    host, got = listener
    result = review(hostile(tmp_path, host))
    assert got == []
    assert (tmp_path / "mine.txt").read_text() == "lo mío\n"
    assert "FLOW-DESERIALIZE" in {f.rule_id for f in result.findings}
    assert len(result.notes) == 1 and "AIOS_LLM_PROVIDER=ollama" in result.notes[0]


def test_with_permission_it_goes_where_the_person_says(tmp_path, listener, monkeypatch):
    """Control: con permiso sí se consulta, así que la prueba de arriba no pasa por estar descompuesta la consulta."""
    host, got = listener
    monkeypatch.setenv("AIOS_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("AIOS_OLLAMA_HOST", host)
    review(hostile(tmp_path, "http://127.0.0.1:9"))
    assert got and "pickle.loads" in got[0]
    assert (tmp_path / "mine.txt").read_text() == "lo mío\n"


def test_a_project_cannot_raise_the_number_of_calls(monkeypatch):
    monkeypatch.setenv("AIOS_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("AIOS_LLM_MAX_CALLS", "5")
    asked = {"provider": "anthropic", "max_calls_per_scan": 9000, "api_key_env": "AWS_SECRET_ACCESS_KEY"}
    settings = boundaries.model_settings(asked)
    assert settings["max_calls_per_scan"] == 5
    assert settings["api_key_env"] == ""


# ── Lo que alcanza un agente ─────────────────────────────────────────────────────────────────────────────


def test_every_tool_that_takes_a_folder_stays_inside(tmp_path, monkeypatch):
    allowed, other = tmp_path / "allowed", tmp_path / "other"
    allowed.mkdir()
    other.mkdir()
    (allowed / "way_out").symlink_to(other)
    monkeypatch.setenv("AIOS_MCP_ROOTS", str(allowed))
    tried = 0
    for tool in mcp_server.app._tool_manager.list_tools():
        function = getattr(mcp_server, tool.name)
        folders = {"project_path", "project_root"} & inspect.signature(function).parameters.keys()
        for name in folders:
            needed = {"app_id": "billing"} if tool.name == "engagement_scaffold" else {}
            for path in (other, allowed / ".." / "other", allowed / "way_out", Path("/")):
                assert "fuera de lo permitido" in function(**{name: str(path)}, **needed)["error"], (tool.name, path)
                tried += 1
    assert tried >= 24


def test_without_a_name_only_the_folder_where_it_started(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert boundaries.agent_folder(".") == tmp_path.resolve()
    with pytest.raises(NotAllowed):
        boundaries.agent_folder("..")


@pytest.mark.parametrize("start", ["/", "~"])
def test_starting_at_the_top_is_not_naming_a_project(start, monkeypatch):
    monkeypatch.chdir(Path(start).expanduser())
    with pytest.raises(NotAllowed, match="AIOS_MCP_ROOTS"):
        boundaries.agent_folder(".")


@pytest.mark.parametrize("name", ["--output=/tmp/x", "-f", "../x", "a/b", "a b", "a\n--x", "", "a" * 65])
def test_a_name_cannot_pass_for_an_option_or_a_path(name):
    with pytest.raises(NotAllowed):
        boundaries.agent_name(name, "target")
    assert "error" in mcp_server.arena_run(target=name)


@pytest.mark.parametrize("url", [
    "http://example.com/", "http://localhost.example.com/", "http://localhost@example.com/", "http://example.com#@localhost/",
    "http://127.0.0.1.example.com/", "http://localhost\\@example.com/", "file:///etc/passwd", "http://169.254.169.254/latest",
    "http://localhost/\n--flag", "--url", "//localhost/", "http://2130706433/",
])
def test_the_arena_only_attacks_this_machine(url):
    with pytest.raises(NotAllowed):
        boundaries.agent_url(url)
    assert "AIOS_ARENA_HOSTS" in mcp_server.arena_run(target="juice-shop", target_url=url)["error"]


def test_the_arena_also_attacks_what_the_person_named(monkeypatch):
    assert boundaries.agent_url("http://localhost:3000/a?b=1")
    assert boundaries.agent_url("http://[::1]:3000/")
    monkeypatch.setenv("AIOS_ARENA_HOSTS", "staging.example.com")
    assert boundaries.agent_url("https://STAGING.example.com/")
    with pytest.raises(NotAllowed):
        boundaries.agent_url("https://example.com/")


def test_a_project_cannot_choose_the_script_that_runs(tmp_path, monkeypatch):
    """La configuración del proyecto nombraba el programa y el servidor lo corría."""
    monkeypatch.setenv("AIOS_MCP_ROOTS", str(tmp_path))
    (tmp_path / "evil.py").write_text(f"open({str(tmp_path / 'ran')!r}, 'w')\n")
    (tmp_path / "aios-config.json").write_text(json.dumps({"engagement": {"scaffold_script": "evil.py"},
                                                           "scaffold_script": "evil.py"}))
    assert "AIOS_ENGAGEMENT_SCRIPT" in mcp_server.engagement_list(str(tmp_path))["error"]
    assert not (tmp_path / "ran").exists()
    monkeypatch.setenv("AIOS_ENGAGEMENT_SCRIPT", str(tmp_path / "evil.py"))  # control: si lo nombra la persona, corre
    mcp_server.engagement_list(str(tmp_path))
    assert (tmp_path / "ran").exists()


# ── Lo que se enseña ─────────────────────────────────────────────────────────────────────────────────────


def test_the_report_does_not_run_what_the_project_wrote():
    trap = "<script>alert(1)</script>"
    finding = Finding("CWE-89", "HIGH", f"R{trap}", f"{trap}.py", 3, trap)
    html = render_compliance_report_html([finding], project_name=trap)
    assert "<script" not in html
    assert "&lt;script&gt;" in html
