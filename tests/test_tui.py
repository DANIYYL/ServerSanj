import asyncio
from dataclasses import replace
import json
from time import monotonic

import pytest
from textual.widgets import Button, DataTable, Log, Static, Tabs

from servercheck.__main__ import parser
from servercheck.demo import demo_registry
from servercheck.config import load_thresholds
from servercheck.tui import ServerCheckApp


def demo_app(tmp_path, *, is_root=False):
    args = parser().parse_args(["run", "--demo", "--out", str(tmp_path)])
    return ServerCheckApp(args, demo_registry(), {"sets": {}, "thresholds": load_thresholds()}, is_root=is_root)


def test_startup_and_toggling(tmp_path):
    async def scenario():
        app = demo_app(tmp_path)
        async with app.run_test(size=(120, 35)) as pilot:
            assert not app.has_class("compact")
            assert "Profile online-shop" in str(app.query_one("#heading", Static).render())
            assert "demo.root" in str(app.query_one("#root-warning", Static).render())

            tree = app.test_tree
            assert all(str(node.label).startswith("☑") for node in tree.group_nodes.values())
            tree.move_cursor(tree.test_nodes["demo.sleep"])
            await pilot.press("space")
            assert "demo.sleep" not in app.selected
            assert str(tree.group_nodes["demo"].label).startswith("◩")

            group = tree.group_nodes["demo"]
            await pilot.click(tree, offset=(6, group.line + tree.content_region.y - tree.region.y))
            assert "demo.sleep" in app.selected
            assert str(group.label).startswith("☑")
            await pilot.press("space")
            assert app.selected == {"info.demo"}
            assert str(group.label).startswith("☐")

            tree.move_cursor(tree.test_nodes["info.demo"])
            await pilot.press("space")
            assert app.selected == {"info.demo"}
            await pilot.press("a", "n")
            assert app.selected == {"info.demo"}

    asyncio.run(scenario())


def test_profile_cycles_and_reticks(tmp_path):
    async def scenario():
        app = demo_app(tmp_path)
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.press("n")
            await pilot.click("#profile")
            assert app.profile == "filtering-only"
            assert app.selected == {"info.demo"}
            await pilot.press("p")
            assert app.profile == "all"
            assert app.selected == set(app.registry)
            await pilot.press("p", "p")
            assert app.profile == "online-shop"

    asyncio.run(scenario())


async def wait_for_run(app):
    async def until_finished():
        while app.cancel is not None:
            await asyncio.sleep(0.02)

    await asyncio.wait_for(until_finished(), timeout=2.5)


@pytest.mark.parametrize("size,is_root", [((120, 35), True), ((80, 24), False)])
def test_run_demo(tmp_path, size, is_root):
    async def scenario():
        app = demo_app(tmp_path, is_root=is_root)
        async with app.run_test(size=size) as pilot:
            if size == (80, 24):
                assert app.has_class("compact")
                assert app.query_one(Tabs).active == "tests-tab"
                assert app.test_tree.region.width == 80
            await pilot.click("#run")
            assert app.query_one("#run", Button).disabled
            assert app.rows["demo.root"].start is None
            assert "Queued" in str(app.test_tree.test_nodes["demo.root"].label)
            await pilot.press("l")
            assert app.query_one(Tabs).active == "log-tab"
            await wait_for_run(app)
            await pilot.pause()
            assert app.query_one(Tabs).active == "results-tab"
            assert app.query_one(DataTable).row_count == 4
            assert app.overall.bar.progress == 100
            assert all(line.bar.progress == 100 for line in app.group_bars.values())
            for line in (app.overall, *app.group_bars.values()):
                percentage = line.bar.query_one("#percentage")
                assert percentage.render() == "100%"
                assert percentage.region.right <= line.region.right
            assert not app.query_one("#run", Button).disabled
            assert "BUY · 100/100 · low confidence" in str(app.query_one("#verdict", Static).render())
            assert str(tmp_path / "report.html") in str(app.query_one("#output-path", Static).render())
            report = json.loads((tmp_path / "report.json").read_text())
            assert report["run"]["status"] == "COMPLETE"
            assert [row["status"] for row in report["results"]] == [
                "OK", "OK", "ERROR", "OK" if is_root else "SKIPPED",
            ]
            lines = (tmp_path / "run.log").read_text().splitlines()
            assert lines == list(app.query_one(Log).lines)
            assert " INFO [demo.sleep] " in lines[5]
            assert "✓" in str(app.test_tree.test_nodes["demo.sleep"].label)

    asyncio.run(scenario())


@pytest.mark.parametrize("use_interrupt", [False, True])
def test_cancel_saves_partial_report_and_cleans_up(tmp_path, use_interrupt):
    async def scenario():
        app = demo_app(tmp_path)
        started = asyncio.Event()
        paths = []

        async def slow(ctx):
            paths.append(ctx.tmpdir)
            (ctx.tmpdir / "in-flight").touch()
            started.set()
            await asyncio.sleep(60)

        app.registry["demo.sleep"] = replace(app.registry["demo.sleep"], run=slow)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("r")
            await asyncio.wait_for(started.wait(), timeout=2)
            tick = monotonic()
            if use_interrupt:
                await pilot.press("ctrl+c")
            else:
                await pilot.click("#cancel")
            await wait_for_run(app)
            assert monotonic() - tick < 2
            assert not paths[0].exists()
            assert app.rows["demo.sleep"].cancelled
            report = json.loads((tmp_path / "report.json").read_text())
            assert report["run"]["status"] == "INCOMPLETE"
            assert report["run"]["not_run"] == ["demo.sleep", "demo.failure", "demo.root"]
            assert "INCOMPLETE" in (tmp_path / "report.html").read_text()
            assert [row["test_id"] for row in report["results"]] == ["info.demo"]
            if use_interrupt:
                await pilot.press("ctrl+c")
                assert app.return_code == 130

    asyncio.run(scenario())
