"""Four-stream throughput measurement with one shared payload budget."""
import asyncio
import math
import statistics
from time import monotonic

from .measure import checkpoint, result, skipped, targets
from .model import Status
from .p3_http import request

CAP = 3_000_000_000
WINDOW = 30
LIMITATION = "This window cannot detect long-term credit exhaustion (minutes)."
ERRORS = (OSError, asyncio.TimeoutError, ValueError, EOFError)


class Budget:
    def __init__(self, limit, start):
        self.limit = limit
        self.start = start
        self.total = 0
        self.reserved = 0
        self.done = asyncio.Event()
        self.changed = asyncio.Event()
        self.bins = [0] * WINDOW

    async def read(self, reader, size):
        while True:
            if self.done.is_set():
                return b""
            allowed = min(size, self.limit - self.total - self.reserved)
            if allowed:
                break
            self.changed.clear()
            await self.changed.wait()
        self.reserved += allowed
        try:
            part = await reader.read(allowed)
            index = min(WINDOW - 1, int(monotonic() - self.start))
            self.bins[index] += len(part)
            self.total += len(part)
            if self.total == self.limit:
                self.done.set()
            return part
        finally:
            self.reserved -= allowed
            self.changed.set()


def sample_metrics(series, total, elapsed):
    rates = [row["mbps"] for row in series]
    full = [row["mbps"] for row in series if row["seconds"] == 1]
    first = statistics.mean(full[:5]) if len(full) >= 5 else None
    last = statistics.mean(full[-10:]) if len(full) >= 10 else None
    average = total * 8 / max(elapsed, 0.001) / 1e6
    mean = statistics.mean(rates) if rates else 0
    return dict(series=series, bytes=total, seconds=elapsed, average_mbps=average,
                first5_mbps=first, last10_mbps=last, min_mbps=min(rates, default=None),
                max_mbps=max(rates, default=None),
                coefficient_of_variation=statistics.pstdev(rates) / mean if mean else None,
                throttle_ratio=last / first if last is not None and first else None)


async def throttle(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Pre-probing download sources for up to 3 seconds each")
    source_lists = targets("speed")
    sources = list(dict.fromkeys(source_lists.get("domestic", []) + source_lists.get("international", [])))
    if not sources:
        return skipped(ctx, "net.throttle", start, "No configured download sources")
    evidence = []

    async def preprobe(url):
        row = {"url": url, "stage": "pre-probe"}
        evidence.append(row)
        before = monotonic()
        try:
            await request(ctx, url, row, min(25_000_000, CAP // len(sources)), 3, download=True)
        except ERRORS as exc:
            row["error"] = str(exc) or "3 s pre-probe ended"
        row["mbps"] = row.get("bytes", 0) * 8 / max(monotonic() - before, 0.001) / 1e6
        return row["mbps"], url

    rates = await asyncio.gather(*(preprobe(url) for url in sources))
    preprobe_bytes = sum(row.get("bytes", 0) for row in evidence)
    best = [url for rate, url in sorted(rates, reverse=True) if rate > 0][:2]
    if len(best) < 2:
        return result(
            ctx, "net.throttle", start, "Fewer than two download sources passed pre-probe. " + LIMITATION,
            {"sources": best, "series": []}, evidence, status=Status.SKIPPED,
            skipped_reason="Fewer than two download sources passed pre-probe")

    checkpoint(ctx, 0.08, "Sampling four download streams")
    started = monotonic()
    deadline = start + WINDOW
    window = deadline - started
    budget = Budget(CAP - preprobe_bytes, started)

    async def stream(url, index):
        state = {"url": url, "stream": index, "completed_downloads": 0}
        evidence.append(state)
        while not budget.done.is_set() and monotonic() < deadline:
            row = {}
            try:
                await request(ctx, url, row, CAP, max(0.001, deadline - monotonic()),
                              download=True, budget=budget)
                state["completed_downloads"] += 1
            except ERRORS as exc:
                state.update(row)
                state["error"] = str(exc) or "Sampling window ended"
                return
            if not row.get("bytes"):
                return

    async def wait_for_streams():
        await asyncio.gather(*(stream(best[index % 2], index + 1) for index in range(4)))

    streams = asyncio.create_task(wait_for_streams())
    cap = asyncio.create_task(budget.done.wait())
    try:
        for index in range(math.ceil(window)):
            target = min(started + index + 1, deadline)
            done, _ = await asyncio.wait((streams, cap), timeout=max(0, target - monotonic()),
                                         return_when=asyncio.FIRST_COMPLETED)
            elapsed = min(window, monotonic() - started)
            checkpoint(ctx, min(0.99, 0.08 + 0.91 * elapsed / window), f"Sample {index + 1}: {budget.total:,} bytes")
            if done:
                break
    finally:
        streams.cancel()
        cap.cancel()
        await asyncio.gather(streams, cap, return_exceptions=True)
    elapsed = min(window, monotonic() - started)
    series = []
    for index in range(math.ceil(elapsed)):
        seconds = min(1, elapsed - index)
        series.append({"second": index + 1, "seconds": seconds,
                       "mbps": budget.bins[index] * 8 / seconds / 1e6})
    metrics = sample_metrics(series, budget.total, elapsed)
    metrics.update(sources=best, cap_reached=budget.done.is_set(), preprobe_bytes=preprobe_bytes,
                   total_bytes=budget.total + preprobe_bytes)
    ratio = metrics["throttle_ratio"]
    status = Status.OK
    grading = ("throttle_ratio",)
    if budget.done.is_set():
        summary = "Fast line, no throttling seen in the window"
        grading = ()
    elif elapsed < window - 0.01:
        summary = "Download streams stopped before the full window"
        status = Status.UNKNOWN
        grading = ()
    elif ratio is None:
        summary = "Insufficient throughput for a ratio"
        status = Status.UNKNOWN
    else:
        summary = f"Last-10 s / first-5 s throughput ratio {ratio:.2f}"
        if ratio < ctx.config["thresholds"]["throttle_ratio"]["good_at_least"]:
            status = Status.SLOW
    return result(ctx, "net.throttle", start,
                  f"{summary}. Average {metrics['average_mbps']:.1f} Mbps. {LIMITATION}",
                  metrics, evidence, status=status, grading=grading)
