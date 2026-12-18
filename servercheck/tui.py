import asyncio
import os
import signal
import socket
from importlib.resources import files
from pathlib import Path
from time import monotonic

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import Button, ContentSwitcher, DataTable, Footer, Log, Static, Tab, Tabs, Tree

from .model import Status
from .output import RunOutput
from .profiles import PROFILES, select
from .runner import execute
from .tui_widgets import ProgressLine, TestRow, TestTree, group_tests, sends_ip


class ServerCheckApp(App):
    CSS = files("servercheck").joinpath("tui.tcss").read_text(encoding="utf-8")
    ENABLE_COMMAND_PALETTE = False
    BINDINGS = [
        Binding("space", "toggle", "Toggle", priority=True),
        Binding("a", "select_all", "All"),
        Binding("n", "clear", "None"),
        Binding("p", "profile", "Profile"),
        Binding("r", "run_selected", "Run"),
        Binding("c", "cancel", "Cancel"),
        Binding("l", "log_tab", "Log"),
        Binding("q", "quit", "Quit"),
        Binding("question_mark", "help", "Help", key_display="?"),
        Binding("ctrl+c", "interrupt", "Interrupt", show=False, priority=True),
    ]

    def __init__(self, args, registry, config, *, is_root=None):
        super().__init__()
        self.args, self.registry, self.config = args, registry, config
        self.profile = args.profile
        self.is_root = os.geteuid() == 0 if is_root is None else is_root
        self.locked = {t.id for t in registry.values() if t.locked_on or t.id.startswith("info.")}
        self.selected = set(select(registry, self.profile, args.sets, args.tests)) | self.locked
        self.groups = group_tests(registry)
        self.test_tree = TestTree(registry, self.groups)
        self.group_bars = {group: ProgressLine(group) for group in self.groups}
        self.overall = ProgressLine("Overall")
        self.rows: dict[str, TestRow] = {}
        self.cancel: asyncio.Event | None = None
        self.output_path: Path | None = None
        self.exit_after_run = False

    def compose(self) -> ComposeResult:
        yield Static(id="heading", markup=False)
        yield Static(id="root-warning", markup=False)
        with Horizontal(id="workspace"):
            yield self.test_tree
            with Vertical(id="right-pane"):
                yield Tabs(Tab("Tests", id="tests-tab"), Tab("Details", id="details-tab"),
                           Tab("Log", id="log-tab"), Tab("Results", id="results-tab"),
                           active="details-tab", id="tabs")
                with ContentSwitcher(initial="details", id="views"):
                    with VerticalScroll(id="details"):
                        yield Static("Highlight a test to see its details.", id="description", markup=False)
                    yield Log(id="run-log")
                    with Vertical(id="results"):
                        yield Static(id="verdict", markup=False)
                        yield Static(id="output-path", markup=False)
                        yield DataTable(id="result-table")
        yield self.overall
        with VerticalScroll(id="progress-groups"):
            yield from self.group_bars.values()
        with Horizontal(id="controls"):
            yield Button("Run selected", variant="success", id="run")
            yield Button("Cancel", id="cancel", disabled=True)
            yield Button("Select all", id="select-all")
            yield Button("Clear", id="clear")
            yield Button("Profile", id="profile")
            yield Button("Open report path", id="open-report", disabled=True)
        yield Footer()

    def on_mount(self):
        self.query_one(DataTable).add_columns("ID", "Status", "Summary")
        self.refresh_selection()
        self.update_layout()
        if self.has_class("compact"):
            self.query_one(Tabs).active = "tests-tab"
        self.test_tree.focus()
        self.set_interval(0.15, self.refresh_running_rows)

    def on_resize(self):
        if self.is_mounted:
            self.update_layout()

    def update_layout(self):
        compact = self.size.width < 100 or self.size.height <= 26
        self.set_class(compact, "compact")
        tabs = self.query_one(Tabs)
        if compact:
            tabs.show("tests-tab")
        else:
            tabs.hide("tests-tab")
        self.show_tab(tabs.active)

    @on(Tabs.TabActivated)
    def tab_activated(self, event: Tabs.TabActivated):
        self.show_tab(event.tab.id)

    def show_tab(self, tab_id):
        tests_visible = tab_id == "tests-tab"
        self.set_class(tests_visible, "show-tests")
        self.test_tree.display = tests_visible or not self.has_class("compact")
        self.query_one("#views").display = not tests_visible
        if tests_visible:
            self.test_tree.focus()
        elif tab_id:
            self.query_one(ContentSwitcher).current = {
                "details-tab": "details", "log-tab": "run-log", "results-tab": "results",
            }[tab_id]

    @on(Tree.NodeHighlighted)
    def show_details(self, event: Tree.NodeHighlighted):
        if not event.node.data:
            return
        is_group, key = event.node.data
        if is_group:
            description = f"{key}\n{len(self.groups[key])} tests\n\nSpace or click to toggle the group."
        else:
            test = self.registry[key]
            lines = [test.id, test.title, "", test.description, f"Estimated time ~{test.est_seconds} s"]
            if key in self.locked:
                lines.append("🔒 Always selected")
            if test.needs_root:
                lines.append("🔒 Requires root. Skipped when running without root.")
            if sends_ip(test):
                lines.append("🌐 Sends this server's public IP to a third-party service.")
            if test.discloses:
                lines.append(test.discloses)
            description = "\n".join(lines)
        self.query_one("#description", Static).update(description)

    @on(Tree.NodeSelected)
    def toggle_node(self, event: Tree.NodeSelected):
        if self.cancel is not None or not event.node.data:
            return
        is_group, key = event.node.data
        ids = set(self.groups[key]) if is_group else {key}
        if ids <= self.selected:
            self.selected.difference_update(ids - self.locked)
        else:
            self.selected.update(ids)
        self.refresh_selection()

    def action_toggle(self):
        if self.test_tree.has_focus:
            self.test_tree.action_select_cursor()
        elif isinstance(self.focused, Button):
            self.focused.press()

    def refresh_selection(self):
        root = "yes" if self.is_root else "no"
        self.query_one("#heading", Static).update(
            f"ServerCheck  |  {socket.gethostname()}  |  Root {root}  |  Profile {self.profile}"
        )
        skipped = [t.id for t in self.registry.values() if t.needs_root and t.id in self.selected]
        warning = self.query_one("#root-warning", Static)
        warning.display = not self.is_root and bool(skipped)
        warning.update("Will skip (needs root): " + ", ".join(skipped))
        self.test_tree.update_labels(self.selected, self.rows)
        self.query_one("#run", Button).disabled = self.cancel is not None or not self.selected

    def action_select_all(self):
        if self.cancel is None:
            self.selected = set(self.registry)
            self.refresh_selection()

    def action_clear(self):
        if self.cancel is None:
            self.selected = self.locked.copy()
            self.refresh_selection()

    def action_profile(self):
        if self.cancel is None:
            self.profile = PROFILES[(PROFILES.index(self.profile) + 1) % len(PROFILES)]
            self.selected = set(select(self.registry, self.profile, [], [])) | self.locked
            self.refresh_selection()

    def action_run_selected(self):
        if self.cancel is not None or not self.selected:
            return
        self.cancel = asyncio.Event()
        self.output_path = None
        self.rows = {test_id: TestRow() for test_id in self.registry if test_id in self.selected}
        for name in ("select-all", "clear", "profile", "open-report"):
            self.query_one(f"#{name}", Button).disabled = True
        self.query_one("#cancel", Button).disabled = False
        self.query_one(Log).clear()
        self.query_one(DataTable).clear()
        self.query_one("#output-path", Static).update("")
        self.query_one("#verdict", Static).update("")
        if self.has_class("compact"):
            self.query_one(Tabs).active = "tests-tab"
        self.refresh_selection()
        self.refresh_progress()
        self.run_tests(self.cancel)

    @work
    async def run_tests(self, cancel):
        log_widget = self.query_one(Log)
        expected = select(self.registry, self.profile, [], [])
        output = RunOutput(self.args, self.profile, list(self.rows), self.config, log_widget.write_line,
                           expected=expected)

        def started(test_id):
            self.rows[test_id].start = monotonic()

        def progress(test_id, fraction, note):
            self.rows[test_id].fraction = fraction
            output.log("INFO", test_id, f"{fraction:>4.0%}  {note}")
            self.refresh_progress()

        def finished(test_id, results):
            output.completed.add(test_id)
            row = self.rows[test_id]
            row.end = monotonic()
            row.fraction = 1
            # Sets can return multiple results. Show the most significant status in the tree.
            statuses = {r.status for r in results}
            priority = (Status.ERROR, Status.FILTERED, Status.SANCTIONED, Status.GEO_BLOCKED,
                        Status.UNSTABLE, Status.UNKNOWN, Status.SLOW, Status.OK, Status.SKIPPED)
            row.status = next((status for status in priority if status in statuses), Status.UNKNOWN)
            self.refresh_progress()

        try:
            with output:
                results, incomplete = await execute(
                    self.registry, list(self.rows), self.config, cancel, output.log, progress,
                    is_root=self.is_root, started=started, finished=finished,
                )
                output.finish(results, incomplete)
            self.output_path = output.path.resolve() / "report.html"
            self.show_results(results, incomplete, output)
        except OSError as exc:
            self.notify(output.clean(str(exc)), title="Could not save run", severity="error")
        finally:
            for row in self.rows.values():
                if row.end is None:
                    row.end = monotonic()
                    row.cancelled = True
            self.cancel = None
            for name in ("select-all", "clear", "profile"):
                self.query_one(f"#{name}", Button).disabled = False
            self.query_one("#open-report", Button).disabled = self.output_path is None
            self.query_one("#cancel", Button).disabled = True
            self.refresh_selection()
            self.refresh_progress()
            if self.exit_after_run:
                self.exit(return_code=130)

    def show_results(self, results, incomplete, output):
        table = self.query_one(DataTable)
        for result in results:
            name = result.metrics.get("name")
            detail = f"{name} — {result.summary}" if name else result.summary
            table.add_row(Text(result.test_id), Text(result.status.value), Text(output.clean(detail)))
        verdict = output.report["verdict"]
        if verdict:
            text = (f"{verdict['label']} · {verdict['score']}/100 · "
                    f"{verdict['confidence']} confidence ({verdict['coverage_pct']:g}% coverage)")
        else:
            text = "Availability summary"
        self.query_one("#verdict", Static).update(text)
        label = output.report["run"]["status"]
        self.query_one("#output-path", Static).update(output.clean(f"{label} · {self.output_path}"))
        self.query_one(Tabs).active = "results-tab"

    def refresh_running_rows(self):
        if self.cancel is not None:
            self.test_tree.update_labels(self.selected, self.rows)

    def refresh_progress(self):
        self.overall.update_rows(self.rows.values())
        for group, ids in self.groups.items():
            self.group_bars[group].update_rows(self.rows[t] for t in ids if t in self.rows)
        self.test_tree.update_labels(self.selected, self.rows)

    def action_cancel(self):
        if self.cancel is not None:
            self.cancel.set()
            self.query_one("#cancel", Button).disabled = True

    def action_interrupt(self):
        if self.cancel is None:
            self.exit(return_code=130)
        elif self.cancel.is_set():
            self.exit_after_run = True
        else:
            self.action_cancel()

    def action_quit(self):
        if self.cancel is not None:
            self.exit_after_run = True
            self.action_cancel()
        else:
            self.exit()

    def action_log_tab(self):
        self.query_one(Tabs).active = "log-tab"

    def action_help(self):
        self.notify("↑/↓ Move · Space/Enter Toggle · Click the arrow to expand or collapse\n"
                    "a All · n Clear · p Profile · r Run · c Cancel · l Log · q Quit\n"
                    "Ctrl+C cancels a run. Press again to exit after saving.",
                    title="Keyboard help", timeout=12)

    @work
    async def action_open_report(self):
        if self.output_path is None:
            return
        try:
            opener = await asyncio.create_subprocess_exec(
                "xdg-open", str(self.output_path), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            if await opener.wait() == 0:
                return
        except OSError:
            pass
        self.notify("Use the output path shown in Results.", title="Could not open report")

    @on(Button.Pressed)
    def control_pressed(self, event: Button.Pressed):
        actions = {
            "run": self.action_run_selected, "cancel": self.action_cancel,
            "select-all": self.action_select_all, "clear": self.action_clear,
            "profile": self.action_profile, "open-report": self.action_open_report,
        }
        actions[event.button.id]()


async def run_terminal(app: ServerCheckApp) -> int:
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, app.action_quit)
    try:
        await app.run_async()
        return app.return_code or 0
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
