"""Somnus CLI."""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from somnus.adapters.aflpp import AflppAdapter
from somnus.adapters.angr_adapter import AngrAdapter
from somnus.adapters.frida import FridaAdapter
from somnus.adapters.ghidra import GhidraAdapter
from somnus.adapters.pwntools_adapter import PwntoolsAdapter
from somnus.adapters.qemu import QemuAdapter
from somnus.adapters.rizin import RizinAdapter
from somnus.agent.loop import AgentLoop
from somnus.agent.prompts import (
    AFLPP_SCHEMA, ANGR_CFG_SCHEMA, ANGR_REACHABLE_SCHEMA, FRIDA_HOOK_SCHEMA,
    GHIDRA_DECOMP_FUNCTION_SCHEMA, GHIDRA_DECOMP_SCHEMA, PWNTOOLS_CHECKSEC_SCHEMA,
    QEMU_RUN_SCHEMA, RIZIN_TRIAGE_SCHEMA,
)
from somnus.agent.registry import ToolRegistry
from somnus.core import Budget, Store, Target
from somnus.llm import build_client


app = typer.Typer(help="Somnus: AI-driven reverse engineering agent.")
console = Console()


def _build_registry(store: Store) -> ToolRegistry:
    reg = ToolRegistry()
    reg.register_adapter(RizinAdapter(store), "rizin_triage",
                         "Fast triage: strings, imports, symbols.", RIZIN_TRIAGE_SCHEMA)
    reg.register_adapter(PwntoolsAdapter(store), "pwntools_checksec",
                         "ELF inspection + protections.", PWNTOOLS_CHECKSEC_SCHEMA)
    ghidra = GhidraAdapter(store)
    reg.register_adapter(ghidra, "ghidra_decompile",
                         "Decompile all functions with Ghidra (first call is slow; "
                         "subsequent calls reuse the cached project).",
                         GHIDRA_DECOMP_SCHEMA)
    reg.register_adapter(ghidra, "ghidra_decompile_function",
                         "Return cached decompilation for ONE function by name. "
                         "Call after ghidra_decompile to zoom into a specific function "
                         "(e.g. 'pwnme', 'ret2win', 'main'). Auto-analyzes with bug "
                         "patterns and persists findings.",
                         GHIDRA_DECOMP_FUNCTION_SCHEMA, method="decompile_function")
    angr = AngrAdapter(store)
    reg.register_adapter(angr, "angr_cfg", "Build CFG.", ANGR_CFG_SCHEMA, method="cfg")
    reg.register_adapter(angr, "angr_reachable", "Prove an address is reachable.",
                         ANGR_REACHABLE_SCHEMA, method="reachable")
    reg.register_adapter(QemuAdapter(store), "qemu_run",
                         "Run target under QEMU with optional input.", QEMU_RUN_SCHEMA)
    reg.register_adapter(FridaAdapter(store), "frida_hook",
                         "Spawn target with a Frida script.", FRIDA_HOOK_SCHEMA)
    reg.register_adapter(AflppAdapter(store), "aflpp_fuzz",
                         "Run an AFL++ campaign.", AFLPP_SCHEMA)
    return reg


@app.command()
def info(binary: Path):
    """Show target metadata."""
    t = Target.from_path(binary)
    console.print(f"[bold]{t.path}[/bold]")
    console.print(f"sha256 = {t.sha256}")
    console.print(f"size   = {t.size}")


@app.command()
def adapters():
    """List adapters and availability."""
    store = Store(".somnus/state.db")
    table = Table("adapter", "available")
    for a in (RizinAdapter(store), PwntoolsAdapter(store), GhidraAdapter(store),
              AngrAdapter(store), QemuAdapter(store), FridaAdapter(store), AflppAdapter(store)):
        table.add_row(a.name, "[green]yes[/green]" if a.available() else "[red]no[/red]")
    console.print(table)


@app.command()
def hunt(
    binary: Path,
    goal: str = typer.Option("Find the highest-severity bug in this binary.", "--goal", "-g"),
    db: Path = Path(".somnus/state.db"),
    max_steps: int = 40,
    provider: str = typer.Option(None, "--provider", "-p",
                                 help="ollama | openai (llama.cpp/vLLM/LM Studio)"),
    model: str = typer.Option(None, "--model", "-m"),
    host: str = typer.Option(None, "--host",
                             help="LLM host URL (e.g. http://localhost:11434 or http://localhost:8080/v1)"),
):
    """Run the agent loop against a target using a local LLM."""
    store = Store(db)
    target = Target.from_path(binary)
    store.save_target(target)
    registry = _build_registry(store)
    llm = build_client(provider=provider, model=model, host=host)
    import json as _json

    def _log(e: dict):
        t = e.get("type")
        if t == "step_start":
            console.print(f"[b cyan]--- step {e['step']} ---[/b cyan]")
        elif t == "assistant":
            text = (e.get("text") or "").strip()
            if text:
                console.print(f"[green]assistant:[/green] {text}")
            for tc in e.get("tool_calls", []):
                args = _json.dumps(tc.get("args", {}))[:200]
                console.print(f"  [yellow]-> {tc['name']}[/yellow]({args})")
        elif t == "tool_result":
            if e.get("error"):
                console.print(f"  [red]<- {e['name']} ERROR:[/red] {e['error']}")
            else:
                console.print(
                    f"  [blue]<- {e['name']}:[/blue] {e.get('summary','')} "
                    f"(a={e.get('artifacts_count',0)}, f={e.get('findings_count',0)})"
                )
        elif t == "done":
            console.print(f"[b green]DONE[/b green] {e.get('status')} in {e.get('steps')} steps")
            if e.get("final"):
                console.print("\n[b]Final:[/b]")
                console.print(e["final"])
        elif t == "budget":
            console.print(f"[b yellow]BUDGET EXHAUSTED:[/b yellow] {e.get('reason')}")
        elif t == "error":
            console.print(f"[b red]AGENT ERROR:[/b red] {e.get('error')}")

    loop = AgentLoop(llm=llm, registry=registry, store=store,
                     budget=Budget(), max_steps=max_steps, on_event=_log)
    console.print(f"[cyan]Hunting[/cyan] {target.path.name} ({target.sha256[:12]}) "
                  f"with [magenta]{llm.name}[/magenta] model=[magenta]{getattr(llm,'model','?')}[/magenta]")
    loop.run(target, goal)


@app.command()
def tui(
    binary: Path,
    goal: str = typer.Option("Triage this binary. Enumerate protections, imports, and flag functions that look vulnerable. Form at least one concrete bug hypothesis.",
                             "--goal", "-g"),
    db: Path = Path(".somnus/state.db"),
    max_steps: int = 40,
    provider: str = typer.Option(None, "--provider", "-p"),
    model: str = typer.Option(None, "--model", "-m"),
    host: str = typer.Option(None, "--host"),
):
    """Run the agent loop with a live Textual TUI."""
    try:
        from somnus.tui import run_tui
    except ImportError:
        console.print("[red]textual not installed.[/red] run: pip install -e \".[tui]\"")
        raise typer.Exit(1)

    store = Store(db)
    target = Target.from_path(binary)
    store.save_target(target)
    registry = _build_registry(store)
    llm = build_client(provider=provider, model=model, host=host)
    loop = AgentLoop(llm=llm, registry=registry, store=store,
                     budget=Budget(), max_steps=max_steps)
    run_tui(loop=loop, target=target, store=store, goal=goal, model_name=llm.name)


@app.command()
def findings(binary: Path, db: Path = Path(".somnus/state.db")):
    """List findings for a target."""
    store = Store(db)
    target = Target.from_path(binary)
    table = Table("id", "kind", "sev", "status", "function", "title")
    for f in store.findings(target.sha256):
        table.add_row(f.id[:8], f.kind, f.severity.value, f.status.value,
                      f.function or "-", f.title)
    console.print(table)


if __name__ == "__main__":
    app()
