"""Shared measurement, grading and subprocess helpers."""
import asyncio
from importlib.resources import files
import math
import os
from time import monotonic

from .config import load_thresholds, read_yaml
from .model import Grade, Result, Status
from .registry import Context


def grade_value(value: float, rules: dict) -> Grade:
    if "good_at_least" in rules:
        for grade in (Grade.GOOD, Grade.OK, Grade.POOR):
            if value >= rules.get(grade.value.lower() + "_at_least", math.inf):
                return grade
        return Grade.BAD if "poor_at_least" in rules else Grade.POOR
    if value < rules["good_below"]:
        return Grade.GOOD
    if "bad_above" in rules and value > rules["bad_above"]:
        return Grade.BAD
    if "poor_above" in rules:
        return Grade.POOR if value > rules["poor_above"] else Grade.OK
    if value < rules.get("ok_below", -math.inf):
        return Grade.OK
    if "poor_below" in rules and value >= rules["poor_below"]:
        return Grade.BAD
    return Grade.POOR


def percentile(samples: list[float], fraction: float) -> float:
    return sorted(samples)[max(0, math.ceil(len(samples) * fraction) - 1)]


def targets(name: str) -> dict:
    return read_yaml(files("lists").joinpath(name + ".yaml"))


def checkpoint(ctx: Context, fraction: float, note: str) -> None:
    if ctx.cancel.is_set():
        raise asyncio.CancelledError
    ctx.progress(fraction, note)


def result(ctx: Context, test_id: str, start: float, summary: str, metrics: dict,
           evidence: list[dict], *, status: Status = Status.OK,
           grading: tuple[str, ...] = (), skipped_reason: str | None = None) -> list[Result]:
    thresholds = ctx.config.get("thresholds")
    if thresholds is None and grading:
        thresholds = load_thresholds()
    grades = [grade_value(metrics[key], thresholds[key]) for key in grading
              if metrics.get(key) is not None]
    if grades:
        metrics["metric_grades"] = {
            key: grade_value(metrics[key], thresholds[key]).value for key in grading
            if metrics.get(key) is not None
        }
    grade = max(grades, key=list(Grade).index) if grades else None
    checkpoint(ctx, 1, summary)
    return [Result(test_id, status, summary, grade, metrics, evidence, monotonic() - start,
                   skipped_reason)]


def skipped(ctx: Context, test_id: str, start: float, reason: str) -> list[Result]:
    return result(ctx, test_id, start, reason, {}, [{"reason": reason}],
                  status=Status.SKIPPED, skipped_reason=reason)


async def command(*args: str, timeout: float, inherit_env: bool = False,
                  extra_env: dict[str, str] | None = None, on_line=None) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        env={**(os.environ if inherit_env else {}), **(extra_env or {}), "LC_ALL": "C"},
    )
    async def collect():
        if on_line is None:
            output, _ = await proc.communicate()
            return output.decode(errors="replace")
        lines = []
        async for line in proc.stdout:
            decoded = line.decode(errors="replace")
            lines.append(decoded)
            on_line(decoded)
        await proc.wait()
        return "".join(lines)

    try:
        output = await asyncio.wait_for(collect(), timeout)
        return proc.returncode, output
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
