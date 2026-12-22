import asyncio
from dataclasses import asdict
import json

import pytest

from servercheck import avail_tests
from servercheck.avail_tests import build_registry
from servercheck.config import load, load_thresholds
from servercheck.model import Grade, Result, Status
from servercheck.profiles import select
from servercheck.redact import redact
from servercheck.registry import Registry, Test as RegisteredTest
from servercheck.runner import execute
from servercheck.verify import update_lists


def test_sets_and_profiles(tmp_path):
    (tmp_path / "social.yaml").write_text("entries: [{name: Instagram, critical: true}]")
    (tmp_path / "local.yaml").write_text(
        "title: Local\nentries: [{name: Mirror, url: 'https://example.com', critical: true}]")
    sets = load(tmp_path)
    assert sets["social"]["entries"]["Instagram"]["critical"]
    assert len(sets["social"]["entries"]) >= 17
    assert not any(sets["social"]["scoring"].values())
    assert not any(sets["iran-filtering"]["scoring"].values())
    assert sets["local"]["scoring"]["all"]
    assert sets["payment"]["scoring"]["online-shop"]
    assert not sets["payment"]["scoring"]["developer"]
    registry = build_registry(sets)
    assert {t for t in registry if t.startswith("avail.")} == {"avail." + name for name in sets}
    assert all(test.est_seconds >= 0 for test in registry.values())
    info = [t for t in registry if t.startswith("info.")]
    assert select(registry, "filtering-only", [], []) == info + ["dns.quality"] + ["avail." + name for name in sets]
    assert select(registry, "online-shop", ["social"], ["avail.ai"]) == info + ["avail.ai", "avail.social"]


def test_threshold_overrides(tmp_path):
    path = tmp_path / "thresholds.yaml"
    path.write_text("steal_pct: {good_below: 1.5}\n")
    thresholds = load_thresholds(path)
    assert thresholds["steal_pct"] == {"good_below": 1.5, "bad_above": 10}
    assert thresholds["fsync_p99_ms"]["good_below"] == 10
    path.write_text("steal_pct: {invalid: 1}\n")
    with pytest.raises(ValueError):
        load_thresholds(path)


def register(registry, test_id, function, needs_root=False):
    registry.register(RegisteredTest(test_id, "info", test_id, "", needs_root, None,
                                    1, True, True, function))


def test_registry_isolation_and_root(tmp_path):
    logs = []
    registry = Registry()

    async def raises(ctx):
        raise RuntimeError("Mock failure")

    async def succeeds(ctx):
        return [Result("info.good", Status.OK, "Measured", grade=Grade.GOOD)]

    register(registry, "info.root", raises, needs_root=True)
    register(registry, "info.error", raises)
    register(registry, "info.good", succeeds)
    with pytest.raises(ValueError, match="Duplicate"):
        register(registry, "info.good", succeeds)
    results, incomplete = asyncio.run(execute(
        registry, list(registry), {}, asyncio.Event(), lambda *x: logs.append(x), lambda *x: None,
        is_root=False, temp_parent=tmp_path))
    assert not incomplete
    assert [r.status for r in results] == [Status.SKIPPED, Status.ERROR, Status.OK]
    assert results[0].skipped_reason == "needs root"
    assert any(level == "ERROR" and "RuntimeError: Mock failure" in message
               for level, _, message in logs)
    assert json.loads(json.dumps(asdict(results[2])))["grade"] == "GOOD"


@pytest.mark.parametrize("watchdog", [False, True])
def test_cancellation_cleans_tempdir_and_keeps_finished_results(tmp_path, watchdog):
    async def simulate():
        cancel = asyncio.Event()
        registry = Registry()

        async def running(ctx):
            (ctx.tmpdir / "test.bin").write_bytes(b"temp")
            ctx.partial.append(Result("info.running", Status.OK, "Finished row"))
            if not watchdog:
                cancel.set()
            await asyncio.sleep(60)

        register(registry, "info.running", running)
        return await asyncio.wait_for(execute(
            registry, list(registry), {}, cancel, lambda *args: None, lambda *args: None,
            watchdog=0.03 if watchdog else 900, temp_parent=tmp_path), 2)

    results, incomplete = asyncio.run(simulate())
    assert incomplete
    assert [r.summary for r in results] == ["Finished row"]
    assert not list(tmp_path.iterdir())


def test_availability_concurrency_and_progress(monkeypatch):
    active = peak = 0
    calls = []

    async def fake_check(item, ctx):
        nonlocal active, peak
        active += 1
        peak = max(active, peak)
        try:
            await asyncio.sleep(0.005)
        finally:
            active -= 1
        return Status.OK, [dict(ms=1, status=Status.OK, reason="OK", reachable=True)]

    monkeypatch.setattr(avail_tests, "check", fake_check)
    entries = {str(i): dict(name=str(i), critical=False) for i in range(20)}
    sets = {name: dict(title=name, entries=entries) for name in ("a", "b")}
    registry = build_registry(sets)
    results, incomplete = asyncio.run(execute(registry, ["avail." + name for name in sets], {"sets": sets},
        asyncio.Event(), lambda *args: None, lambda *args: calls.append(args)))
    assert not incomplete
    assert len(results) == 40 and peak == 16
    assert {test for test, fraction, _ in calls if fraction == 1} == {"avail.a", "avail.b"}


def test_verify_preserves_existing_verifications(tmp_path):
    path = tmp_path / "local.yaml"
    path.write_text("entries: [{name: kept, verified: true, url: 'https://example.com'}, "
                    "{name: updated, verified: false, url: 'https://example.com'}]")
    result = Result("avail.local", Status.OK, "OK", metrics={"name": "updated"},
                    evidence=[{"reachable": True, "code": 200}])
    assert update_lists(tmp_path, {"local": {}}, [result]) == (2, 1, [])
    assert "verified_at:" in path.read_text()


def test_redaction():
    data = redact({"address": "1.2.3.4 2001:db8::1234", "mac": "aa:bb:cc:dd:ee:ff"})
    assert data["address"] == "1.2.x.x 2001:0db8:0000:0000:0000:0000:0000:xxxx"
    assert data["mac"] == "[MAC]"


def test_cancel_does_not_wait_for_system_dns(monkeypatch):
    from threading import Event

    from servercheck import dns

    started, release = Event(), Event()

    def blocking_lookup(*args, **kwargs):
        started.set()
        release.wait(5)
        return []

    monkeypatch.setattr(dns.socket, "getaddrinfo", blocking_lookup)

    async def cancelled():
        task = asyncio.create_task(dns.resolve("example.com", 443))
        while not started.is_set():
            await asyncio.sleep(0.001)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 1)

    try:
        asyncio.run(cancelled())
        assert not release.is_set()
    finally:
        release.set()


def test_failed_availability_entry_does_not_stop_its_set(monkeypatch):
    async def fake_check(item, ctx):
        if item["name"] == "fails":
            raise RuntimeError("Bad mock response")
        return Status.OK, [dict(ms=1, status=Status.OK, reason="OK", reachable=True)]

    monkeypatch.setattr(avail_tests, "check", fake_check)
    entries = {name: dict(name=name, critical=False) for name in ("fails", "works")}
    sets = {"iran-filtering": dict(title="Filtering", entries=entries)}
    registry = build_registry(sets)
    results, incomplete = asyncio.run(execute(registry, ["avail." + name for name in sets], {"sets": sets},
        asyncio.Event(), lambda *args: None, lambda *args: None))
    assert not incomplete
    assert {row.metrics["name"]: row.status for row in results} == {
        "fails": Status.ERROR, "works": Status.OK,
    }
