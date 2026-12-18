"""Compare both current and pre-verdict version 1 reports."""
import json
from pathlib import Path

from .report import label, page, section, show, table, toolbar
from .report_fa import METRICS, SETS

COUNT_KEYS = ("open", "filtered", "sanctioned", "geo", "unknown", "unstable")
METRIC_ROWS = {
    "hw.cpu": ("sha256_single_mb_per_s", "scaling_efficiency", "steal_pct"),
    "hw.memory": ("memory_copy_gbps",),
    "hw.disk": ("fsync_p99_ms", "seq_write_mb_per_s", "random_read_iops"),
    "net.latency": ("packet_loss_pct", "jitter_ms"),
    "net.speed": ("international_mbps", "domestic_mbps"),
    "net.throttle": ("throttle_ratio",),
    "time.sync": ("ntp_offset_ms",),
}
MARKERS = {"better": "↑", "worse": "↓", "equal": "=", "different": "≠"}


def load_report(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError(f"Unsupported report schema in {path}")
    if not isinstance(data.get("results"), list) or "verdict" not in data:
        raise ValueError(f"Missing results or verdict in {path}")
    return data


def direction(a, b, higher=True):
    if a is None or b is None:
        return ""
    if a == b:
        return "equal"
    return "better" if (b > a) == higher else "worse"


def rows(a, b):
    va, vb = a["verdict"] or {}, b["verdict"] or {}
    order = {"SKIP": 0, "ACCEPTABLE": 1, "BUY": 2}
    la, lb = va.get("label"), vb.get("label")
    yield "verdict", la, lb, direction(order.get(la), order.get(lb))
    sa, sb = va.get("score"), vb.get("score")
    yield "score", sa, sb, direction(sa, sb)
    ra, rb = ({r["test_id"]: r["metrics"] for r in report["results"]} for report in (a, b))
    for test_id, keys in METRIC_ROWS.items():
        for key in keys:
            x, y = ra.get(test_id, {}).get(key), rb.get(test_id, {}).get(key)
            if x is not None or y is not None:
                measure = direction(x, y, METRICS[key][2]) if all(type(v) in (int, float) for v in (x, y)) else ""
                yield key, x, y, measure
    x = ra.get("dns.quality", {}).get("resolvers", {}).get("system", {}).get("success_pct")
    y = rb.get("dns.quality", {}).get("resolvers", {}).get("system", {}).get("success_pct")
    if x is not None or y is not None:
        yield "dns", x, y, direction(x, y)


def availability_rows(a, b):
    ga, gb = (report.get("availability", {}) for report in (a, b))
    ea, eb = ({(r["test_id"], r["metrics"].get("name")): r["status"] for r in report["results"]
               if r["test_id"].startswith("avail.") and r["metrics"].get("name")} for report in (a, b))
    for name in sorted(ga.keys() | gb.keys()):
        x, y = (group.get(name, {}).get("counts") for group in (ga, gb))
        test_id = "avail." + name
        changes = [(key[1], ea.get(key), eb.get(key)) for key in sorted(ea.keys() | eb.keys())
                   if key[0] == test_id and ea.get(key) != eb.get(key)]
        yield name, x, y, changes


def terminal_number(value):
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value) if value is not None else "—"


def terminal_table(headers, body):
    widths = [max(len(header), *(len(row[index]) for row in body)) if body else len(header)
              for index, header in enumerate(headers)]
    for row in [headers, *body]:
        print(" | ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip())


def compare_files(a_path, b_path):
    a, b = load_report(a_path), load_report(b_path)
    metrics = list(rows(a, b))
    availability = list(availability_rows(a, b))
    terminal_table(("Metric", "A", "B", "Change"), [
        (key, terminal_number(x), terminal_number(y), MARKERS.get(change, ""))
        for key, x, y, change in metrics
    ])

    def counts(group, translate):
        return " · ".join(f"{translate(key)} {group.get(key, 0)}" for key in COUNT_KEYS) if group else "—"

    print()
    terminal_table(("Set / service", "A", "B", "Change"), [
        item for name, x, y, changes in availability for item in [
            (name, counts(x, str), counts(y, str), "≠" if changes or x != y else "="),
            *((f"  {entry}", terminal_number(before), terminal_number(after), "≠")
              for entry, before, after in changes),
        ]
    ])
    body = f'<header><div>{toolbar()}<h1>{label("compare")}</h1><p>{show(a_path.name)} / {show(b_path.name)}</p></div></header>'
    body += section("metrics", '<div class="panel">' + table(("metric", "a", "b", "change"), (
        (show(METRICS[key][0]) if key in METRICS else label(key),
         label(x) if key == "verdict" and x else show(x),
         label(y) if key == "verdict" and y else show(y),
         f'{MARKERS[change]} {label(change)}' if change else "—")
        for key, x, y, change in metrics
    )) + "</div>")
    body += section("availability", '<div class="panel">' + table(("name", "a", "b", "change"), (
        item for name, x, y, changes in availability for item in [
            (show(SETS.get(name, name)), counts(x, label), counts(y, label),
             label("different" if changes or x != y else "equal")),
            *((show(entry), label(before) if before else "—", label(after) if after else "—",
               label("different")) for entry, before, after in changes),
        ]
    )) + "</div>")
    destination = Path("compare.html")
    destination.write_text(page("compare", body), encoding="utf-8")
    print(destination.resolve())
