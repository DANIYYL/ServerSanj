import asyncio
from functools import partial
from time import monotonic

from .model import Result, Status
from .registry import Context, Registry, Test


async def demo_test(test_id: str, ctx: Context) -> list[Result]:
    start = monotonic()
    for step in range(1, 6):
        await asyncio.sleep(0.15)
        ctx.progress(step / 5, f"Demo step {step}/5")
    failed = test_id == "demo.failure"
    return [Result(test_id, Status.ERROR if failed else Status.OK,
                   "Simulated failure" if failed else "Demo completed",
                   evidence=[{"demo": True}], duration=monotonic() - start)]


def demo_registry() -> Registry:
    registry = Registry()
    for test_id, group, title, root, locked in (
        ("info.demo", "info", "Demo information", False, True),
        ("demo.sleep", "demo", "Demo progress", False, False),
        ("demo.failure", "demo", "Demo failure", False, False),
        ("demo.root", "demo", "Demo root check", True, False),
    ):
        registry.register(Test(test_id, group, title, "Simulated diagnostic with no network access.",
                               root, None, 1, True, locked, partial(demo_test, test_id)))
    return registry
