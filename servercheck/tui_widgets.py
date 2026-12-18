from dataclasses import dataclass
from time import monotonic

from rich.text import Text
from textual.containers import Horizontal
from textual.widgets import Label, ProgressBar, Tree

from .model import Status
from .runner import GROUP_ORDER

STATUS_ICONS = {
    Status.OK: "✓", Status.SLOW: "△", Status.SKIPPED: "↷", Status.UNKNOWN: "?",
    Status.UNSTABLE: "≈", Status.ERROR: "✗", Status.FILTERED: "✗",
    Status.SANCTIONED: "✗", Status.GEO_BLOCKED: "✗",
}


def sends_ip(test) -> bool:
    return test.id in {"info.ip", "iran.reach"}


@dataclass
class TestRow:
    fraction: float = 0
    start: float | None = None
    end: float | None = None
    status: Status | None = None
    cancelled: bool = False

    def label(self) -> str:
        if self.start is None:
            return "Cancelled" if self.cancelled else "Queued"
        now = monotonic()
        elapsed = (self.end if self.end is not None else now) - self.start
        if self.cancelled:
            state = "×"
        elif self.end is not None:
            state = STATUS_ICONS[self.status]
        else:
            state = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[int(elapsed * 10) % 10]
        return f"{state} {self.fraction:>4.0%} {elapsed:.1f}s"


class TestTree(Tree):
    def __init__(self, registry, groups):
        super().__init__("Tests", id="test-tree")
        self.show_root = False
        self.auto_expand = False
        self.registry = registry
        self.groups = groups
        self.group_nodes = {}
        self.test_nodes = {}
        for group, ids in self.groups.items():
            parent = self.root.add(group, (True, group), expand=True)
            self.group_nodes[group] = parent
            for test_id in ids:
                self.test_nodes[test_id] = parent.add_leaf(test_id, (False, test_id))

    def update_labels(self, selected, rows):
        for group, ids in self.groups.items():
            count = sum(test_id in selected for test_id in ids)
            mark = "☑" if count == len(ids) else "◩" if count else "☐"
            self.group_nodes[group].set_label(f"{mark} {group}")
        for test_id, node in self.test_nodes.items():
            test = self.registry[test_id]
            mark = "☑" if test_id in selected else "☐"
            icons = (" 🔒" if test.needs_root or test.locked_on or test_id.startswith("info.") else "")
            if sends_ip(test):
                icons += " 🌐"
            state = f"  {rows[test_id].label()}" if test_id in rows else ""
            node.set_label(Text(f"{mark} {test_id}{icons}{state}"))


def group_tests(registry):
    groups = dict.fromkeys((*GROUP_ORDER, *(test.group for test in registry.values())))
    for test in registry.values():
        if groups[test.group] is None:
            groups[test.group] = []
        groups[test.group].append(test.id)
    return {group: ids for group, ids in groups.items() if ids}


class ProgressLine(Horizontal):
    def __init__(self, label: str):
        super().__init__(classes="progress-line")
        self.label = label
        self.bar = ProgressBar(total=100, show_eta=False)

    def compose(self):
        yield Label(self.label)
        yield self.bar

    def update_rows(self, rows):
        fractions = [row.fraction for row in rows]
        self.bar.update(progress=100 * sum(fractions) / len(fractions) if fractions else 0)
