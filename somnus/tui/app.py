"""Somnus Textual TUI.

Layout:
    +--------------------------------------------------+
    | Header: target name | arch | sha256 | model      |
    +-------------------------+------------------------+
    | Transcript              | Tabs:                  |
    |   step 0: assistant ... |   Findings             |
    |   -> rizin_triage(...)  |   Artifacts            |
    |   <- 2100 strings, ...  |   Tool Output          |
    |   step 1: assistant ... |                        |
    |                         |                        |
    +-------------------------+------------------------+
    | Footer: step N | tools N | tokens IN/OUT | elapsed|
    +--------------------------------------------------+
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.reactive import reactive
from textual.widgets import (
    DataTable, Footer, Header, Log, Static, TabbedContent, TabPane,
)

from somnus.agent.loop import AgentLoop
from somnus.core import Store, Target


class SomnusTUI(App):
    """Live TUI over a Somnus agent run."""

    CSS = """
    Screen { layout: vertical; }
    #main { height: 1fr; }
    #left { width: 55%; }
    #right { width: 45%; }
    #transcript { height: 1fr; border: round $primary; }
    #target-info { height: 3; padding: 0 1; background: $panel; }
    TabPane { padding: 0; }
    DataTable { height: 1fr; }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("ctrl+c", "quit", "Quit"),
        Binding("c", "clear_log", "Clear transcript"),
    ]

    steps: reactive[int] = reactive(0)
    tool_calls: reactive[int] = reactive(0)
    tokens_in: reactive[int] = reactive(0)
    tokens_out: reactive[int] = reactive(0)
    state: reactive[str] = reactive("idle")

    def __init__(
        self,
        loop: AgentLoop,
        target: Target,
        store: Store,
        goal: str,
        model_name: str,
    ) -> None:
        super().__init__()
        self.loop = loop
        self.target = target
        self.store = store
        self.goal = goal
        self.model_name = model_name
        self._worker: threading.Thread | None = None

    # ---------- layout ----------
    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(self._target_line(), id="target-info")
        with Horizontal(id="main"):
            with Vertical(id="left"):
                yield Log(id="transcript", highlight=True, auto_scroll=True)
            with Vertical(id="right"):
                with TabbedContent(initial="findings"):
                    with TabPane("Findings", id="findings"):
                        ft = DataTable(id="findings-table", zebra_stripes=True)
                        ft.add_columns("id", "kind", "sev", "status", "fn", "title")
                        yield ft
                    with TabPane("Artifacts", id="artifacts"):
                        at = DataTable(id="artifacts-table", zebra_stripes=True)
                        at.add_columns("kind", "adapter", "fn", "addr")
                        yield at
                    with TabPane("Tool Output", id="tool-output"):
                        yield Log(id="tool-log", highlight=True, auto_scroll=True)
        yield Footer()

    def _target_line(self) -> str:
        t = self.target
        return (
            f"[b]{t.path.name}[/b]  "
            f"arch={t.arch.value}  fmt={t.fmt.value}  "
            f"sha256={t.sha256[:12]}  "
            f"model=[magenta]{self.model_name}[/magenta]"
        )

    # ---------- lifecycle ----------
    def on_mount(self) -> None:
        self.title = "Somnus"
        self.sub_title = self.target.path.name
        self._transcript().write_line(f"[dim]goal:[/dim] {self.goal}")
        self._transcript().write_line("[dim]starting agent...[/dim]")
        self._start_worker()
        self.set_interval(1.0, self._refresh_status)

    def _start_worker(self) -> None:
        self.state = "running"

        def _run() -> None:
            try:
                self.loop.run(self.target, self.goal)
            except Exception as e:  # surface to UI, don't crash the app
                self.call_from_thread(self._on_event, {"type": "error", "error": str(e)})
            finally:
                self.call_from_thread(self._mark_idle)

        self._worker = threading.Thread(target=_run, daemon=True)
        self._worker.start()

    # ---------- event ingestion ----------
    def push_event(self, event: dict[str, Any]) -> None:
        """Called from the worker thread via AgentLoop.on_event."""
        self.call_from_thread(self._on_event, event)

    def _on_event(self, e: dict[str, Any]) -> None:
        t = e.get("type")
        log = self._transcript()
        if t == "step_start":
            log.write_line(f"[b cyan]--- step {e['step']} ---[/b cyan]")
        elif t == "assistant":
            self.steps = e["step"] + 1
            text = (e.get("text") or "").strip()
            if text:
                log.write_line(f"[green]assistant:[/green] {text}")
            for tc in e.get("tool_calls", []):
                args = json.dumps(tc.get("args", {}))[:200]
                log.write_line(f"  [yellow]-> {tc['name']}[/yellow]({args})")
        elif t == "tool_call":
            self.tool_calls += 1
        elif t == "tool_result":
            name = e["name"]
            summary = e.get("summary", "")
            if e.get("error"):
                log.write_line(f"  [red]<- {name} ERROR:[/red] {e['error']}")
            else:
                log.write_line(f"  [blue]<- {name}:[/blue] {summary} "
                               f"(artifacts={e.get('artifacts_count', 0)}, "
                               f"findings={e.get('findings_count', 0)})")
            self._tool_log().write_line(f"[b]{name}[/b]: {summary}")
            self._refresh_findings()
            self._refresh_artifacts()
        elif t == "done":
            log.write_line(f"[b green]DONE[/b green] ({e.get('status')}) after {e.get('steps')} steps")
            final = (e.get("final") or "").strip()
            if final:
                log.write_line("")
                log.write_line("[b]Final report:[/b]")
                for line in final.splitlines():
                    log.write_line(line)
        elif t == "budget":
            log.write_line(f"[b yellow]BUDGET EXHAUSTED:[/b yellow] {e.get('reason')}")
        elif t == "error":
            log.write_line(f"[b red]AGENT ERROR:[/b red] {e.get('error')}")

    # ---------- periodic ----------
    def _refresh_status(self) -> None:
        b = self.loop.budget
        self.tokens_in = b.tokens_in
        self.tokens_out = b.tokens_out
        self.sub_title = (
            f"{self.target.path.name} · "
            f"state={self.state} · steps={self.steps} · "
            f"tools={b.tool_calls} · "
            f"tok={b.tokens_in}/{b.tokens_out} · "
            f"{b.elapsed_s:.0f}s"
        )

    def _refresh_findings(self) -> None:
        table: DataTable = self.query_one("#findings-table", DataTable)
        table.clear()
        for f in self.store.findings(self.target.sha256):
            table.add_row(
                f.id[:8], f.kind, f.severity.value, f.status.value,
                f.function or "-", f.title[:60],
            )

    def _refresh_artifacts(self) -> None:
        table: DataTable = self.query_one("#artifacts-table", DataTable)
        table.clear()
        for a in self.store.artifacts(self.target.sha256):
            table.add_row(
                a.kind.value, a.source_adapter,
                a.function or "-",
                hex(a.address) if a.address else "-",
            )

    def _mark_idle(self) -> None:
        self.state = "idle"

    def _transcript(self) -> Log:
        return self.query_one("#transcript", Log)

    def _tool_log(self) -> Log:
        return self.query_one("#tool-log", Log)

    # ---------- actions ----------
    def action_clear_log(self) -> None:
        self._transcript().clear()


def run_tui(
    loop: AgentLoop,
    target: Target,
    store: Store,
    goal: str,
    model_name: str,
) -> None:
    app = SomnusTUI(loop=loop, target=target, store=store, goal=goal, model_name=model_name)
    # Wire the loop's events to the app. Loop runs in a worker thread inside the app.
    loop.on_event = app.push_event
    app.run()
