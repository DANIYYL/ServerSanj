"""Apply verdict rules to measured results and the profile's expected coverage."""
from collections import defaultdict

from .measure import grade_value
from .model import Grade, Status
from .profiles import critical_tests

MISSING = {Status.SKIPPED, Status.UNKNOWN, Status.ERROR}
ENTRY_PENALTY = {Status.FILTERED, Status.SANCTIONED, Status.GEO_BLOCKED, Status.UNKNOWN}
SEVERITY = {"critical": 0, "bad": 1, "poor": 2, "missing": 3}


def failures(row, profile, thresholds):
    metrics = row.metrics
    if row.test_id == "net.ports":
        if any(port["port"] == 443 and port["connected"] is False for port in metrics.get("ports", [])):
            yield "outbound_https"
    if row.test_id == "dns.quality":
        resolvers = metrics.get("resolvers", {})
        success = resolvers.get("system", {}).get("success_pct")
        if success is not None and success <= thresholds["critical_dns"]["broken_at_most"]:
            yield "dns_broken"
        if any(resolver.get("integrity_mismatches") for resolver in resolvers.values()):
            yield "dns_tampered"
    for test_id, metric in (("hw.disk", "fsync_p99_ms"), ("hw.cpu", "steal_pct"),
                            ("net.throttle", "throttle_ratio")):
        value = metrics.get(metric)
        if row.test_id != test_id:
            continue
        if metric == "throttle_ratio" and (row.status in MISSING or metrics.get("cap_reached")):
            continue
        if metric == "fsync_p99_ms" and "fsync_samples" in metrics and metric not in metrics.get("metric_grades", {}):
            continue
        if type(value) in (int, float):
            if grade_value(value, thresholds[metric]) == Grade.BAD:
                yield metric
    if row.test_id == "iran.reach" and profile == "online-shop" and row.status == Status.FILTERED:
        yield "iran_blocked"


def assess(results, profile, config):
    if profile == "filtering-only":
        return None
    thresholds = config["thresholds"]
    rules = thresholds["score"]
    sets = config["sets"]
    core = critical_tests(profile)
    expected = {(test_id, None) for test_id in core}
    by_check = defaultdict(list)
    reasons = []
    score = rules["start"]
    critical_poor = False

    def reason(test_id, severity, code, name=None, **details):
        entry = dict(test_id=test_id, severity=severity, code=code, **details)
        if name is not None:
            entry["name"] = name
        if entry not in reasons:
            reasons.append(entry)

    for name, group in sets.items():
        if group["scoring"][profile]:
            expected.update(("avail." + name, entry["name"]) for entry in group["entries"].values()
                            if entry["critical"])

    for row in results:
        test_id = row.test_id
        if test_id.startswith("avail."):
            group = sets.get(test_id.removeprefix("avail."))
            name = row.metrics.get("name")
            if not group or not group["scoring"][profile] or name is None:
                continue
            critical = (test_id, name) in expected
            by_check[test_id, name].append(row)
            if row.status in ENTRY_PENALTY:
                points = rules["critical_entry" if critical else "other_entry"]
                score -= points
                reason(test_id, "bad" if critical else "poor", "entry_status", name,
                       status=row.status.value, deduction=points)
                if critical and (row.status != Status.UNKNOWN or row.metrics.get("reachable") is False):
                    reason(test_id, "critical", "entry_unreachable", name, status=row.status.value)
            continue

        by_check[test_id, None].append(row)
        for code in failures(row, profile, thresholds):
            reason(test_id, "critical", code)
        if row.grade in (Grade.BAD, Grade.POOR):
            severity = row.grade.value.lower()
            points = rules[severity + "_test"]
            score -= points
            reason(test_id, severity, "test_grade", deduction=points, grade=row.grade.value)
            critical_poor |= test_id in core and row.grade == Grade.POOR

    missing = []
    for test_id, name in sorted(expected):
        rows = by_check[test_id, name]
        if not rows or all(row.status in MISSING for row in rows):
            status = rows[0].status.value if rows else "NOT_RUN"
            missing.append(dict(test_id=test_id, name=name, status=status))
            reason(test_id, "missing", "critical_missing", name, status=status)
    coverage = 100 * (len(expected) - len(missing)) / len(expected)
    confidence = thresholds["confidence"]
    level = ("high" if coverage >= confidence["high_at_least"] else
             "medium" if coverage >= confidence["medium_at_least"] else "low")
    score = max(0, score)
    verdict = ("SKIP" if score < rules["skip_below"] or any(r["severity"] == "critical" for r in reasons)
               else "ACCEPTABLE" if score < rules["buy_at_least"] or critical_poor else "BUY")
    return dict(label=verdict, score=score, confidence=level, coverage_pct=round(coverage, 2),
                critical_total=len(expected), missing=missing,
                reasons=sorted(reasons, key=lambda r: (SEVERITY[r["severity"]], r["test_id"],
                                                       r.get("name", ""), r["code"])))
