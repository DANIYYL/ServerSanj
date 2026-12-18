from dataclasses import asdict
from html.parser import HTMLParser
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
from urllib.parse import unquote

import pytest

from servercheck.compare import compare_files
from servercheck.config import load_thresholds
from servercheck.model import Grade, Result, Status
from servercheck.output import RunOutput
from servercheck.profiles import critical_tests, scoring_flags
from servercheck.report import render_report
from servercheck.scoring import assess


def row(test_id, status=Status.OK, grade=None, **metrics):
    return Result(test_id, status, "measurement", grade, metrics)


def group(name, *critical):
    return dict(title=name, scoring=scoring_flags(name, bool(critical)),
                entries={entry: dict(name=entry, critical=True) for entry in critical})


@pytest.fixture
def config():
    sets = {name: group(name, "required") for name in ("packages", "payment", "infra", "social")}
    sets["packages"]["entries"]["optional"] = dict(name="optional", critical=False)
    return dict(sets=sets, thresholds=load_thresholds())


@pytest.mark.parametrize("test_id,metrics,status,code", [
    ("net.ports", {"ports": [{"port": 443, "connected": False}]}, Status.UNKNOWN, "outbound_https"),
    ("dns.quality", {"resolvers": {"system": {"success_pct": 0}}}, Status.UNKNOWN, "dns_broken"),
    ("dns.quality", {"resolvers": {"DoH": {"integrity_mismatches": 1}}}, Status.UNSTABLE, "dns_tampered"),
    ("hw.disk", {"fsync_p99_ms": 30.1}, Status.OK, "fsync_p99_ms"),
    ("hw.cpu", {"steal_pct": 10.1}, Status.OK, "steal_pct"),
    ("net.throttle", {"throttle_ratio": 0.599}, Status.SLOW, "throttle_ratio"),
    ("iran.reach", {}, Status.FILTERED, "iran_blocked"),
])
def test_critical_failures(config, test_id, metrics, status, code):
    verdict = assess([row(test_id, status, **metrics)], "online-shop", config)
    assert verdict["label"] == "SKIP"
    assert verdict["reasons"][0] == dict(test_id=test_id, severity="critical", code=code)


@pytest.mark.parametrize("status", [Status.FILTERED, Status.SANCTIONED, Status.GEO_BLOCKED, Status.UNKNOWN])
def test_entry_penalties_by_profile(config, status):
    scored = [row("avail.packages", status, name="required", reachable=False),
              row("avail.packages", status, name="optional")]
    other = [row(f"avail.{name}", status, name="required", reachable=False)
             for name in ("payment", "infra", "social")]
    assert assess(scored + other, "developer", config)["score"] == 88
    assert assess(scored + other, "developer", config)["label"] == "SKIP"
    assert assess(scored + other, "online-shop", config)["score"] == 78
    assert assess(scored + other, "all", config)["score"] == 68
    assert assess(scored + other, "filtering-only", config) is None


@pytest.mark.parametrize("status", [Status.OK, Status.SLOW, Status.UNSTABLE, Status.SKIPPED, Status.ERROR])
def test_entry_non_penalized_statuses(config, status):
    verdict = assess([row("avail.packages", status, name="required")], "developer", config)
    assert (verdict["score"], verdict["label"]) == (100, "BUY")


@pytest.mark.parametrize("grades,score,expected", [
    ([Grade.BAD], 85, "BUY"),
    ([Grade.BAD, Grade.POOR], 80, "ACCEPTABLE"),
    ([Grade.BAD] * 3 + [Grade.POOR], 50, "ACCEPTABLE"),
    ([Grade.BAD] * 3 + [Grade.POOR] * 2, 45, "SKIP"),
    ([Grade.BAD] * 8, 0, "SKIP"),
])
def test_score_thresholds(config, grades, score, expected):
    results = [row(f"measurement.{index}", grade=grade) for index, grade in enumerate(grades)]
    verdict = assess(results, "developer", config)
    assert (verdict["score"], verdict["label"]) == (score, expected)
    severity = [reason["severity"] for reason in verdict["reasons"]]
    assert severity == sorted(severity, key=["critical", "bad", "poor", "missing"].index)


def test_critical_poor_and_profile_iran(config):
    results = [row("hw.cpu", grade=Grade.POOR, steal_pct=10),
               row("hw.disk", fsync_p99_ms=30),
               row("net.throttle", throttle_ratio=0.6),
               row("iran.reach", Status.FILTERED)]
    verdict = assess(results, "developer", config)
    assert (verdict["score"], verdict["label"]) == (95, "ACCEPTABLE")
    assert assess(results, "online-shop", config)["label"] == "SKIP"


def test_missing_and_inconclusive_outcomes(config):
    results = [
        row("net.throttle", Status.UNKNOWN, throttle_ratio=0.1),
        row("hw.disk", Status.SKIPPED),
        row("hw.cpu", Status.ERROR),
        row("avail.packages", Status.UNKNOWN, name="required", reachable=True),
    ]
    verdict = assess(results, "online-shop", config)
    assert (verdict["label"], verdict["score"], verdict["confidence"]) == ("BUY", 90, "low")
    assert verdict["coverage_pct"] == 0
    assert {item["status"] for item in verdict["missing"]} == {"NOT_RUN", "UNKNOWN", "SKIPPED", "ERROR"}
    assert len(verdict["missing"]) == verdict["critical_total"]


@pytest.mark.parametrize("count,expected", [(10, "high"), (9, "high"), (8, "medium"),
                                             (6, "medium"), (5, "low"), (0, "low")])
def test_confidence_boundaries(config, count, expected):
    names = [str(index) for index in range(5)]
    config["sets"] = {"packages": group("packages", *names)}
    results = [row(test_id) for test_id in sorted(critical_tests("developer"))]
    results += [row("avail.packages", name=name) for name in names]
    verdict = assess(results[:count], "developer", config)
    assert verdict["confidence"] == expected
    assert verdict["coverage_pct"] == count * 10
    assert len(verdict["missing"]) == 10 - count


class Document(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.sections = []
        self.ids = []
        self.links = []
        self.attributes = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.attributes.extend(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if tag == "section":
            self.sections.append(attributes["id"])
        if tag == "a":
            self.links.append(unquote(attributes["href"][1:]))


def test_outputs_schema_sections_and_redaction(tmp_path, config, monkeypatch):
    monkeypatch.setattr("servercheck.redact.socket.gethostname", lambda: "private-server")
    secrets = ["198.51.100.77", "2001:db8:abcd::1987", "::ffff:192.0.2.123",
               "ac:de:48:00:12:98", "aabb.ccdd.eeff", "private-server"]
    details = " ".join(secrets)
    system = row("info.system", hostname=secrets[-1])
    system.evidence = [{secrets[0]: secrets, "unsafe": '<img src="https://bad.example" onerror="alert(1)">'}]
    entry = row("avail.packages", Status.SANCTIONED, name="required", reachable=False)
    entry.evidence = system.evidence
    entry.summary = details
    args = SimpleNamespace(out=tmp_path, redact=True, debug=True)
    tests = ["info.system", "avail.packages", "net.throttle"]
    with RunOutput(args, "online-shop", tests, config) as output:
        output.log("DEBUG", "info.system", details)
        output.completed.add("info.system")
        report = output.finish([system, entry], True)

    assert set(report) == {"schema_version", "tool_version", "run", "system_info", "availability",
                           "results", "verdict"}
    assert report["schema_version"] == 1
    assert set(report["run"]) == {"started_at", "duration", "status", "profile", "tests", "not_run"}
    assert report["run"]["status"] == "INCOMPLETE"
    assert report["run"]["not_run"] == ["avail.packages", "net.throttle"]
    assert set(report["results"][0]) == set(asdict(system))
    assert set(report["verdict"]) == {"label", "score", "confidence", "coverage_pct",
                                     "critical_total", "missing", "reasons"}
    assert json.loads((tmp_path / "report.json").read_text()) == report
    assert report["system_info"]["system"]["hostname"] == "[hostname]"
    assert "198.51.x.x" in json.dumps(report)

    path = tmp_path / "report.html"
    html = path.read_text()
    assert "INCOMPLETE" in html and "<details>" in html and 'lang="fa" dir="rtl"' in html
    assert 'data-jalali="' in html
    assert path.stat().st_size < 1_500_000
    doc = Document(html)
    assert doc.sections == ["reasons", "overview", "availability", "reach", "metrics", "issues", "notes"]
    assert len(doc.ids) == len(set(doc.ids))
    assert set(doc.links) <= set(doc.ids)
    assert all(not v.startswith(("https://", "http://", "//"))
               for k, v in doc.attributes if k in {"src", "href"})
    for secret in secrets:
        scan = subprocess.run(["grep", "-Fi", "--", secret, *(str(tmp_path / name)
                               for name in ("report.html", "report.json", "run.log"))],
                              capture_output=True)
        assert scan.returncode == 1, scan.stdout.decode()

    report["verdict"] = None
    html = render_report(report)
    assert "reasons" not in Document(html).sections
    assert 'aria-label="امتیاز' not in html


def test_compare_metrics_and_set_status(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    report = dict(schema_version=1, verdict=dict(label="ACCEPTABLE", score=75),
                  availability={"packages": {"counts": {"open": 0, "unknown": 1}}},
                  results=[asdict(row("hw.disk", fsync_p99_ms=12)),
                           asdict(row("avail.packages", Status.UNKNOWN, name="registry"))])
    a = Path("a.json")
    a.write_text(json.dumps(report))
    report["verdict"] = dict(label="BUY", score=95)
    report["availability"]["packages"]["counts"] = {"open": 1, "unknown": 0}
    report["results"][0]["metrics"]["fsync_p99_ms"] = 9
    report["results"][1]["status"] = "OK"
    b = Path("b.json")
    b.write_text(json.dumps(report))
    compare_files(a, b)
    text = capsys.readouterr().out
    assert "fsync_p99_ms" in text and "↑" in text
    assert "registry" in text and "UNKNOWN" in text and "≠" in text
    html = Path("compare.html").read_text()
    assert "registry" in html and "بهتر" in html and "بخر" in html
