import asyncio
from collections import Counter
from functools import partial
import traceback

from .availability import check, SUCCESS
from .model import Result, Status
from .registry import Context, Registry, Test


def counts(results: list[Result]) -> dict[str, int]:
    statuses = Counter(r.status for r in results)
    return {
        "open": sum(statuses[s] for s in SUCCESS),
        "filtered": statuses[Status.FILTERED],
        "sanctioned": statuses[Status.SANCTIONED],
        "geo": statuses[Status.GEO_BLOCKED],
        "unknown": statuses[Status.UNKNOWN],
        "unstable": statuses[Status.UNSTABLE],
    }


def connectivity(results: list[Result], role: str) -> str:
    controls = [r for r in results if r.metrics["role"] == role]
    opened = sum(r.status in SUCCESS for r in controls)
    if not controls:
        return "unknown"
    if role == "domestic":
        return "connected" if opened or any(r.metrics["reachable"] for r in controls) else "cut"
    if opened == len(controls):
        return "connected"
    if opened or any(r.metrics["reachable"] for r in controls):
        return "limited"
    return "cut"


def failure_stages(results: list[Result]) -> list[str]:
    failures = set()
    for result in results:
        for attempt in result.evidence:
            if attempt.get("status") in SUCCESS or "stage" not in attempt:
                continue
            stage = attempt.get("failure_stage", attempt["stage"])
            failures.add("TLS-SNI" if stage == "TLS" else stage)
    return sorted(failures)


def summary(results: list[Result], name: str) -> str:
    line = "  ".join(f"{label} {count}" for label, count in counts(results).items())
    if name == "iran-filtering" and results:
        line = (f"International: {connectivity(results, 'foreign')}  "
                f"Domestic: {connectivity(results, 'domestic')}  "
                f"Failures: {', '.join(failure_stages(results)) or 'none'}  |  {line}")
    return line


async def run_set(name: str, ctx: Context) -> list[Result]:
    entries = list(ctx.config["sets"][name]["entries"].values())
    test_id = "avail." + name

    async def run_entry(item: dict) -> None:
        metrics = dict(name=item["name"], critical=item["critical"], role=item.get("role"),
                       reachable=False)
        async with ctx.slots:
            if ctx.cancel.is_set():
                raise asyncio.CancelledError
            try:
                status, evidence = await check(item, ctx)
            except Exception as exc:
                ctx.log("ERROR", f"{item['name']}: {traceback.format_exc()}")
                result = Result(test_id, Status.ERROR, "Entry failed. See run.log.",
                                metrics=metrics, evidence=[{"error": str(exc)}])
            else:
                reason = evidence[-1]["reason"]
                if status == Status.UNSTABLE:
                    outcomes = ", ".join(
                        f"{e['status'].value} ({e.get('failure_stage', e['stage'])})"
                        for e in evidence)
                    reason = "Mixed attempts: " + outcomes
                metrics["reachable"] = any(e.get("reachable", False) for e in evidence)
                result = Result(test_id, status, reason, metrics=metrics, evidence=evidence,
                                duration=sum(e["ms"] for e in evidence) / 1000)
            ctx.partial.append(result)
            ctx.log("DEBUG", f"{item['name']}: {result.evidence!r}")
            if len(ctx.partial) < len(entries):
                ctx.progress(len(ctx.partial) / len(entries), item["name"])

    ctx.progress(0, "Starting")
    tasks = [asyncio.create_task(run_entry(item)) for item in entries]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    ctx.progress(1, summary(ctx.partial, name))
    return ctx.partial


def build_registry(sets: dict) -> Registry:
    from . import p2, p3

    registry = Registry()
    p2.register(registry)
    p3.register(registry)
    for name, group in sets.items():
        registry.register(Test(
            id="avail." + name, group="avail", title=group["title"],
            description="Measure reachability for every entry in this set.",
            needs_root=False, discloses="Contacts listed hosts and sends DNS lookups to public DoH.",
            est_seconds=10 * ((len(group["entries"]) + 15) // 16),
            default_on=True, locked_on=False, run=partial(run_set, name),
        ))
    return registry
