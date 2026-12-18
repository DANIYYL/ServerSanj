"""Render the offline Persian report from the same data written to JSON."""
from collections import defaultdict
from html import escape
from importlib.resources import files
import json
from urllib.parse import quote

from .report_fa import FA, METRICS, SETS


def tr(key):
    return FA.get(key, key)


def label(key):
    return escape(tr(key))


def show(value):
    if value is None or value == "" or value == [] or value == {}:
        return "—"
    if isinstance(value, bool):
        return label("yes" if value else "no")
    if isinstance(value, (list, tuple)):
        return "، ".join(show(item) for item in value)
    if isinstance(value, dict):
        return "<br>".join(f"{show(key)} · {show(item)}" for key, item in value.items())
    if isinstance(value, float):
        value = f"{value:.3f}".rstrip("0").rstrip(".")
    return f"<bdi>{escape(str(value))}</bdi>"


STYLES = {
    "OK": ("✓", "good"), "GOOD": ("✓", "good"), "BUY": ("✓", "good"),
    "SLOW": ("◷", "warn"), "UNSTABLE": ("≈", "warn"), "POOR": ("!", "warn"),
    "ACCEPTABLE": ("●", "warn"), "INCOMPLETE": ("!", "warn"),
    "FILTERED": ("×", "bad"), "SANCTIONED": ("×", "bad"), "GEO_BLOCKED": ("×", "bad"),
    "BAD": ("×", "bad"), "ERROR": ("!", "bad"), "SKIP": ("×", "bad"),
}


def chip(status, grade=False):
    symbol, tone = STYLES.get(status, ("?", ""))
    name = "grade_ok" if grade and status == "OK" else status
    return f'<span class="chip {tone}"><span aria-hidden="true">{symbol}</span>{label(name)}</span>'


def page(title, body):
    css = files("servercheck").joinpath("report.css").read_text(encoding="utf-8")
    script = """
const root = document.documentElement;
document.getElementById('theme').addEventListener('click', (event) => {
  const dark = getComputedStyle(root).colorScheme === 'dark';
  root.dataset.theme = dark ? 'light' : 'dark';
  event.currentTarget.setAttribute('aria-pressed', String(!dark));
});
document.getElementById('theme').setAttribute('aria-pressed',
  String(getComputedStyle(root).colorScheme === 'dark'));
for (const date of document.querySelectorAll('[data-jalali]')) {
  const day = new Date(date.dataset.jalali + 'T12:00:00Z');
  date.textContent = new Intl.DateTimeFormat('fa-IR-u-ca-persian-nu-latn',
    {year:'numeric', month:'2-digit', day:'2-digit', timeZone:'UTC'}).format(day);
}
"""
    return (f'<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            f'style-src \'unsafe-inline\'; script-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">'
            f'<title>{label(title)}</title><style>{css}</style><main>{body}</main>'
            f'<script>{script}</script></html>')


def toolbar():
    return (f'<div class="toolbar"><bdi>ServerCheck</bdi>'
            f'<button type="button" id="theme">{label("theme")}</button></div>')


def placeholder(key="empty"):
    return f'<p class="muted">{label(key)}</p>'


def section(key, body):
    return f'<section id="{key}"><h2>{label(key)}</h2>{body}</section>'


def anchor(test_id):
    return "test-" + quote(test_id, safe=".-_")


def card(title, body, *, test_id=None, classes=""):
    attr = f' id="{anchor(test_id)}"' if test_id else ""
    return f'<article{attr} class="{classes}"><h3>{title}</h3>{body}</article>'


def pairs(items):
    return "<dl>" + "".join(f"<dt>{label(key)}</dt><dd>{show(value)}</dd>" for key, value in items) + "</dl>"


def table(headers, rows):
    rows = list(rows)
    if not rows:
        return placeholder()
    head = "".join(f'<th scope="col">{label(key)}</th>' for key in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f'<div class="table"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def bar(percent):
    if percent is None:
        return ""
    width = max(0, min(100, percent))
    return (f'<svg class="bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">'
            f'<rect class="track" width="100" height="6"/><rect class="fill" width="{width:.2f}" height="6"/></svg>')


def usage(percent):
    if percent is None:
        return "—"
    return f'<div class="usage">{label("used")} <bdi>{percent:.1f}%</bdi>{bar(percent)}</div>'


def header(report):
    verdict = report["verdict"]
    run = report["run"]
    stamp = run["started_at"]
    ring = ""
    outcome = label("summary")
    if verdict:
        score = verdict["score"]
        outcome = (f'{chip(verdict["label"])} <br>{label("confidence")} '
                   f'{label(verdict["confidence"])} · {label("coverage")} <bdi>{verdict["coverage_pct"]:g}%</bdi>')
        ring = (f'<svg viewBox="0 0 120 120" role="img" aria-label="{label("score")} {score}">'
                '<circle cx="60" cy="60" r="51" fill="none" stroke="var(--line)" stroke-width="8"/>'
                '<circle cx="60" cy="60" r="51" fill="none" stroke="currentColor" stroke-width="8" '
                f'pathLength="100" stroke-dasharray="{min(score, 100)} 100" stroke-linecap="round" '
                'transform="rotate(-90 60 60)"/>'
                f'<text x="60" y="70" text-anchor="middle" font-size="34" fill="currentColor">{score}</text></svg>')
    return (f'<header><div>{toolbar()}<h1>{label("title")}</h1><p class="outcome">{outcome}</p>'
            f'<div class="meta"><span>{label("gregorian")} {show(stamp[:19].replace("T", " "))}</span>'
            f'<span>{label("jalali")} <bdi data-jalali="{escape(stamp[:10])}">—</bdi></span>'
            f'<span>{label("duration")} {show(run["duration"])} {label("seconds")}</span>'
            f'<span>{label("version")} {show(report["tool_version"])}</span>'
            f'<span>{label("profile")} {show(run["profile"])}</span></div></div>{ring}</header>')


def reasons(verdict):
    items = []
    for row in verdict["reasons"]:
        test_id = row["test_id"]
        name = f' · {show(row["name"])}' if "name" in row else ""
        status = f' {chip(row["status"])}' if "status" in row else ""
        if "grade" in row:
            status = f' {chip(row["grade"], grade=True)}'
        deduction = f' · {FA["points"].format(**row)}' if "deduction" in row else ""
        items.append(f'<li><a href="#{anchor(test_id)}">{show(test_id)}</a>{name} · '
                     f'{label(row["code"])}{status}{deduction}</li>')
    return ("<ul>" + "".join(items) + "</ul>") if items else placeholder("none")


def overview(info):
    system = info.get("system", {})
    cpu = info.get("cpu", {})
    memory = info.get("memory", {})
    disks = info.get("disks", {})
    net = info.get("network", {})
    public = info.get("ip", {})

    def capacity(used, total):
        return (f'<bdi>{used / 2**30:.2f} / {total / 2**30:.2f} GiB</bdi>'
                + usage(100 * used / total if total else 0))

    cards = [
        card(label("system"), pairs((key, system.get(key)) for key in
             ("os", "kernel", "virtualization", "uptime_s", "hostname")), test_id="info.system"),
        card(label("cpu"), pairs((key, cpu.get(key)) for key in ("model", "threads"))
             + usage(cpu.get("usage_pct")), test_id="info.cpu"),
        card(label("memory"), (capacity(memory["used_bytes"], memory["total_bytes"])
             + f'<h4>{label("swap")}</h4>'
             + capacity(memory["swap_used_bytes"], memory["swap_total_bytes"])) if memory else placeholder(),
             test_id="info.memory"),
        card(label("ip"), pairs((key, public.get(key)) for key in
             ("ipv4", "ipv6", "country", "asn", "organization", "ptr")), test_id="info.ip"),
    ]
    mounts = disks.get("mounts", [])
    mounted = [f'<div><bdi>{escape(row["mount"])}</bdi> · {show(row.get("fs"))} '
               f'{usage(row.get("used_pct"))}</div>' for row in mounts]
    unmounted = [f'<div>{show(row["device"])} · <bdi>{row["size_bytes"] / 2**30:.2f} GiB</bdi></div>'
                 for row in disks.get("devices", []) if not row["mounted"]]
    cards.append(card(label("disks"), '<div class="grid">' + "".join(mounted + unmounted) + "</div>"
                      if mounted or unmounted else placeholder(), test_id="info.disks", classes="wide"))
    columns = ("name", "ipv4", "ipv6", "mac", "mtu", "speed_mbps")
    cards.append(card(label("network"), table(columns, ([show(row.get(key)) for key in columns]
                      for row in net.get("interfaces", []))), test_id="info.network", classes="wide"))
    return '<div class="grid overview-grid">' + "".join(cards) + "</div>"


def evidence(row, limit):
    if not row["evidence"]:
        return ""
    encoded = escape(json.dumps(row["evidence"], ensure_ascii=False, indent=1))
    encoded_bytes = encoded.encode("utf-8")
    if len(encoded_bytes) > limit:
        if not limit:
            return placeholder("details_in_json")
        excerpt = encoded_bytes[:limit].decode("utf-8", errors="ignore")
        return f'<pre>{excerpt}…</pre>' + placeholder("details_in_json")
    return f'<pre>{encoded}</pre>'


def availability(groups, by_test, limit):
    cards = []
    for name, group in groups.items():
        test_id = "avail." + name
        rows = [row for row in by_test[test_id] if row["metrics"].get("name")]
        counts = " ".join(f'<span>{label(key)} <bdi>{count}</bdi></span>'
                          for key, count in group["counts"].items())
        entries = []
        for row in rows:
            metrics = row["metrics"]
            critical = f' · {label("critical")}' if metrics.get("critical") else ""
            entries.append(f'<details><summary>{show(metrics["name"])} {chip(row["status"])}</summary>'
                           f'<p>{show(row["summary"])}{critical}</p>{evidence(row, limit)}</details>')
        title = escape(SETS.get(name, group.get("title", name)))
        flag = label("scored" if group["affects_score"] else "diagnostic")
        body = f'<p class="muted">{flag}</p><div class="counts">{counts}</div>'
        body += '<div class="entries">' + "".join(entries) + "</div>" if entries else placeholder()
        cards.append(card(title, body, test_id=test_id))

    banner = ""
    if "iran-filtering" in groups:
        state = groups["iran-filtering"].get("connectivity", {})
        banner = (f'<div class="banner"><strong>{label("iran-filtering")}</strong> · '
                  f'{label("foreign")} {label(state.get("foreign", "unknown"))} · '
                  f'{label("domestic")} {label(state.get("domestic", "unknown"))} · '
                  f'{label("stages")} {show(state.get("failure_stages"))}</div>')
    return banner + ('<div class="stack">' + "".join(cards) + "</div>" if cards else placeholder())


def reach(rows):
    probes = []
    for row in rows:
        metrics = row["metrics"]
        observations = [item for item in row["evidence"] if "node" in item]
        if not observations:
            observations = [dict(node=node, city=city[-1] if isinstance(city, list) else city)
                            for node, city in metrics.get("node_cities", {}).items()]
        for item in observations:
            node = item["node"]
            probes.append((show(metrics.get("name")), show(node), show(item["city"]),
                           label("domestic" if node.startswith("ir") else "control"),
                           show(item.get("response")), chip(row["status"])))
    return card(label("reach"), table(("test", "node", "city", "group", "response", "status"), probes),
                test_id="iran.reach")


def throttle(rows):
    metrics = rows[0]["metrics"] if rows else {}
    series = metrics.get("series", [])
    if not series:
        return placeholder()
    peak = max(1, *(row["mbps"] for row in series))
    span = max(1, series[-1]["second"])

    def x(second):
        return 18 + 564 * second / span

    coords = " ".join(f'{x(row["second"]):.1f},{130 - 116 * row["mbps"] / peak:.1f}' for row in series)
    early = x(min(5, span))
    late = x(max(0, span - 10))
    return (f'<figure><svg class="chart" viewBox="0 0 600 150" role="img" aria-label="{label("chart_alt")}">'
            f'<rect x="18" y="14" width="{early - 18:.1f}" height="116" fill="currentColor" opacity=".10"/>'
            f'<rect x="{late:.1f}" y="14" width="{582 - late:.1f}" height="116" fill="var(--warn)" opacity=".12"/>'
            f'<path d="M18 130H582 M{early:.1f} 14V130 M{late:.1f} 14V130" fill="none" '
            'stroke="var(--muted)" stroke-dasharray="3 4"/>'
            f'<polyline points="{coords}" fill="none" stroke="currentColor" stroke-width="2.5"/>'
            f'<text x="18" y="147" fill="currentColor" font-size="11">0 s</text>'
            f'<text x="582" y="147" text-anchor="end" fill="currentColor" font-size="11">{span} s</text></svg>'
            f'<figcaption class="marks"><span>{label("first5")} · {show(metrics.get("first5_mbps"))} Mbps</span>'
            f'<span>{label("last10")} · {show(metrics.get("last10_mbps"))} Mbps</span></figcaption></figure>')


def measurements(by_test, limit):
    cards = []
    special = {"net.throttle", "net.traceroute", "dns.quality", "time.sync"}
    for test_id, rows in list(by_test.items()):
        if test_id.startswith(("avail.", "info.", "fw.", "docker.")) or test_id in special | {"iran.reach"}:
            continue
        tiles = metric_tiles(rows)
        cards.append(card(show(test_id), tiles + row_details(rows, limit), test_id=test_id,
                          classes="wide" if tiles else ""))
    cards.extend([
        card(label("throttle"), throttle(by_test["net.throttle"]) + metric_tiles(by_test["net.throttle"])
             + row_details(by_test["net.throttle"], limit), test_id="net.throttle", classes="wide"),
        card(label("traceroute"), traces(by_test["net.traceroute"]), test_id="net.traceroute", classes="wide"),
        card(label("dns"), dns(by_test["dns.quality"]), test_id="dns.quality", classes="wide"),
        card(label("ntp"), "".join(pairs([("offset", row["metrics"].get("offset_ms"))])
             for row in by_test["time.sync"]) + metric_tiles(by_test["time.sync"])
             + row_details(by_test["time.sync"], limit), test_id="time.sync"),
    ])
    checklist = []
    for test_id in ("fw.prereq", "docker.registry", "docker.runtime"):
        rows = by_test[test_id]
        checks = []
        for row in rows:
            metrics = row["metrics"]
            if test_id == "fw.prereq" and metrics:
                checks.extend((key, metrics.get(key)) for key in
                              ("ready", "ip_forward", "br_netfilter", "forward_policy", "docker_chains"))
            if test_id == "docker.runtime":
                checks.extend(metrics.get("probes", {}).items())
        check_list = pairs(checks) if checks else ""
        checklist.append(f'<div id="{anchor(test_id)}"><h4>{show(test_id)}</h4>'
                         f'{check_list}{row_details(rows, limit)}</div>')
    cards.append(card(label("firewall"), "".join(checklist), classes="wide"))
    return '<div class="grid">' + "".join(cards) + "</div>"


def metric_tiles(rows):
    tiles = []
    for row in rows:
        metrics = row["metrics"]
        for key, (title, unit, _) in METRICS.items():
            value = metrics.get(key)
            if value is None:
                continue
            grade = metrics.get("metric_grades", {}).get(key)
            tone = STYLES.get(grade, ("", ""))[1]
            indicator = {"GOOD": 100, "OK": 72, "POOR": 45, "BAD": 20}.get(grade)
            tiles.append(f'<article class="metric {tone}"><h4>{escape(title)}</h4>'
                         f'<strong>{show(value)}</strong> <bdi>{unit}</bdi> '
                         f'{chip(grade, grade=True) if grade else ""}{bar(indicator)}</article>')
    return '<div class="grid">' + "".join(tiles) + "</div>" if tiles else ""


def row_details(rows, limit):
    return "".join(f'<details><summary>{chip(row["status"])} {show(row["summary"])}</summary>'
                   f'{evidence(row, limit)}</details>' for row in rows) or placeholder()


def traces(rows):
    columns = ("host", "hop", "address", "ms")
    hops = []
    for row in rows:
        for trace in row["metrics"].get("traces", []):
            hops.extend([show(trace.get("host")), *(show(hop.get(key)) for key in columns[1:])]
                        for hop in trace.get("hops", []))
    return table(columns, hops)


def dns(rows):
    columns = ("resolver", "success_pct", "ms", "integrity_mismatches", "udp_53", "grade")
    resolvers = []
    for row in rows:
        for name, metric in row["metrics"].get("resolvers", {}).items():
            resolvers.append((show(name), show(metric.get("success_pct")), show(metric.get("median_ms")),
                              show(metric.get("integrity_mismatches")), show(metric.get("udp_53")),
                              chip(metric["grade"], grade=True) if "grade" in metric else "—"))
    return table(columns, resolvers)


def render_report(report):
    def render(report, limit, abridged=False):
        verdict = report["verdict"]
        by_test = defaultdict(list)
        for row in report["results"]:
            by_test[row["test_id"]].append(row)
        body = header(report)
        if abridged:
            body += f'<div class="banner warn">{label("abridged")}</div>'
        if report["run"]["status"] == "INCOMPLETE":
            missing = report["run"].get("not_run", [])
            body += (f'<div class="banner warn">{chip("INCOMPLETE")} <bdi>INCOMPLETE</bdi> · '
                     f'{label("not_run")} {show(missing)}</div>')
        if verdict:
            body += section("reasons", f'<div class="panel">{reasons(verdict)}</div>')
        body += section("overview", overview(report["system_info"]))
        body += section("availability", availability(report["availability"], by_test, limit))
        body += section("reach", reach(by_test["iran.reach"]))
        body += section("metrics", measurements(by_test, limit))
        problems = [(show(row["test_id"]), show(row["metrics"].get("name")), chip(row["status"]),
                     show(row["skipped_reason"] or row["summary"])) for row in report["results"]
                    if row["status"] in {"SKIPPED", "UNKNOWN", "ERROR"}]
        fallback_targets = {}
        if verdict:
            for reason in verdict["reasons"]:
                test_id = reason["test_id"]
                target = f'id="{anchor(test_id)}"'
                if target not in body:
                    fallback_targets[test_id] = target
            for row in verdict["missing"]:
                if row["status"] == "NOT_RUN":
                    test_id = row["test_id"]
                    target = fallback_targets.pop(test_id, "")
                    problems.append((f'<span {target}>{show(test_id)}</span>', show(row["name"]),
                                     chip("NOT_RUN"), label("critical_missing")))
            for test_id, target in fallback_targets.items():
                problems.append((f'<span {target}>{show(test_id)}</span>', "—", "—",
                                 label("details_in_json")))
        body += section("issues", f'<div class="panel">{table(("test", "name", "status", "reason"), problems)}</div>')
        notes = "".join(f'<li>{label(key)}</li>' for key in ("limit_detection", "limit_snapshot", "limit_thresholds"))
        return page("title", body + section("notes", f'<div class="panel"><ul>{notes}</ul></div>'))

    html = render(report, 12000)
    if len(html.encode("utf-8")) < 1_500_000:
        return html
    html = render(report, 0)
    if len(html.encode("utf-8")) < 1_500_000:
        return html

    # Keep the HTML bounded even for oversized custom lists and probe payloads.
    def compact(value, budget):
        if isinstance(value, list):
            return [compact(item, budget) for item in value[:budget]]
        if isinstance(value, dict):
            return {key: compact(item, budget) for key, item in list(value.items())[:max(32, budget)]}
        if isinstance(value, str) and len(value) > 512:
            return value[:511] + "…"
        return value

    for budget in (128, 64, 32, 16, 8, 4, 1):
        html = render(compact(report, budget), 0, abridged=True)
        if len(html.encode("utf-8")) < 1_500_000:
            return html
    return page("title", header(report) + f'<div class="banner warn">{label("abridged")}</div>')
