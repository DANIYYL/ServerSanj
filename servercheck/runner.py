import asyncio
from collections.abc import Callable
import os
from pathlib import Path
import tempfile
from time import monotonic
import traceback

from .model import Result, ServerInfo, Status
from .registry import Context, Registry

GROUP_ORDER = (
    "info", "avail", "dns/time", "net.latency/ports/ipv6/mtu/dnsbl", "hw",
    "net.speed", "net.throttle", "traceroute", "fw/docker", "iran.reach",
)


async def execute(registry: Registry, selected: list[str], config: dict,
                  cancel: asyncio.Event, log: Callable, progress: Callable,
                  watchdog: float = 900, is_root: bool | None = None,
                  temp_parent: Path | None = None, *,
                  started: Callable = lambda test_id: None,
                  finished: Callable = lambda test_id, rows: None) -> tuple[list[Result], bool]:
    if is_root is None:
        is_root = os.geteuid() == 0
    results = []
    server = ServerInfo()
    slots = asyncio.Semaphore(16)
    scratch = temp_parent or os.environ.get("TMPDIR") or "/tmp"
    with tempfile.TemporaryDirectory(prefix="servercheck-", dir=scratch) as temp:
        log("DEBUG", "run", f"Temporary directory: {temp}")
        async def run_one(test_id: str) -> None:
            test = registry[test_id]
            ctx = Context(
                log=lambda level, msg: log(level, test_id, msg),
                progress=lambda fraction, note: progress(test_id, fraction, note),
                cancel=cancel, config=config, tmpdir=Path(temp), is_root=is_root,
                server=server, slots=slots,
            )
            started(test_id)
            start = monotonic()
            if test.needs_root and not is_root:
                rows = [Result(test_id, Status.SKIPPED, "Needs root", skipped_reason="needs root")]
                ctx.progress(1, "Skipped: needs root")
            else:
                try:
                    rows = await test.run(ctx)
                except asyncio.CancelledError:
                    results.extend(ctx.partial)
                    raise
                except Exception as exc:
                    ctx.log("ERROR", traceback.format_exc())
                    rows = [*ctx.partial, Result(
                        test_id, Status.ERROR, "Test failed. See run.log.",
                        evidence=[{"error": f"{type(exc).__name__}: {exc}"}],
                        duration=monotonic() - start,
                    )]
                    ctx.progress(1, "Error")
            results.extend(rows)
            finished(test_id, rows)

        async def schedule() -> None:
            for group in dict.fromkeys((*GROUP_ORDER, *(registry[t].group for t in selected))):
                tests = [t for t in selected if registry[t].group == group]
                if cancel.is_set():
                    return
                if group == "avail":
                    await asyncio.gather(*(run_one(t) for t in tests))
                else:
                    for test_id in tests:
                        if cancel.is_set():
                            return
                        await run_one(test_id)

        work = asyncio.create_task(schedule())
        stop = asyncio.create_task(cancel.wait())
        try:
            await asyncio.wait((work, stop), timeout=watchdog, return_when=asyncio.FIRST_COMPLETED)
            if work.done():
                await work
            else:
                if not cancel.is_set():
                    log("WARNING", "run", f"Watchdog reached the {watchdog:g}-second limit")
                cancel.set()
        finally:
            work.cancel()
            stop.cancel()
            await asyncio.gather(work, stop, return_exceptions=True)
    return results, cancel.is_set()
