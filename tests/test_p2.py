import asyncio
import os
from pathlib import Path
from types import SimpleNamespace
from time import monotonic
from urllib.parse import urlsplit

import pytest

from servercheck import access, hardware, info, linux
from servercheck.avail_tests import build_registry
from servercheck.config import load_thresholds
from servercheck.detect import classify
from servercheck.measure import grade_value
from servercheck.model import Grade, ServerInfo, Status
from servercheck.net_diagnostics import dnsbl_answer
from servercheck.registry import Context
from servercheck.runner import execute


@pytest.fixture
def snapshot():
    return Path(__file__).parent / "fixtures/linux"


def test_proc_and_sys_snapshot(snapshot):
    proc, sys = snapshot / "proc", snapshot / "sys"
    cpu = info.cpu_snapshot(proc, sys)
    assert cpu["threads"] == 4 and cpu["cores"] == 2 and cpu["sockets"] == 1
    assert cpu["features"]["avx2"] and not cpu["features"]["sha_ni"]
    assert cpu["caches"][0] == {"level": "1", "type": "Data", "size": "32K"}
    mem = info.memory_snapshot((proc / "meminfo").read_text())
    assert mem["total_bytes"] > mem["available_bytes"] > mem["free_bytes"] > 0
    assert mem["used_bytes"] + mem["available_bytes"] == mem["total_bytes"]
    assert mem["swap_total_bytes"] > 0
    assert linux.default_routes(proc)[0]["interface"] == "wlan0"
    assert linux.storage(sys, "8:0")["media"] in ("HDD", "SSD/non-rotational")
    assert any(row["filesystem"] == "tmpfs" for row in linux.mounts(proc))
    assert linux.mount_path(r"/var/my\040disk") == "/var/my disk"
    baseline = linux.cpu_times(proc)
    after = [value + change for value, change in zip(baseline, [20, 0, 20, 50, 5, 0, 0, 5])]
    assert linux.cpu_delta(baseline, after) == {"usage_pct": 45, "iowait_pct": 5, "steal_pct": 5}


@pytest.mark.parametrize(("metric", "value", "expected"), [
    ("steal_pct", 1.99, Grade.GOOD), ("steal_pct", 2, Grade.POOR),
    ("steal_pct", 10, Grade.POOR), ("steal_pct", 10.01, Grade.BAD),
    ("scaling_efficiency", 0.8, Grade.GOOD), ("scaling_efficiency", 0.5, Grade.POOR),
    ("scaling_efficiency", 0.499, Grade.BAD),
    ("sha256_single_mb_per_s", 150, Grade.OK), ("sha256_single_mb_per_s", 0, Grade.POOR),
    ("memory_copy_gbps", 4, Grade.GOOD), ("memory_copy_gbps", 2, Grade.OK),
    ("fsync_p99_ms", 10, Grade.OK), ("fsync_p99_ms", 20, Grade.POOR),
    ("fsync_p99_ms", 30, Grade.POOR), ("fsync_p99_ms", 30.01, Grade.BAD),
    ("seq_write_mb_per_s", 200, Grade.GOOD), ("seq_write_mb_per_s", 50, Grade.POOR),
    ("random_read_iops", 500, Grade.POOR), ("random_read_iops", 499, Grade.BAD),
    ("packet_loss_pct", 1, Grade.POOR), ("packet_loss_pct", 3, Grade.POOR),
    ("jitter_ms", 10, Grade.OK), ("jitter_ms", 30, Grade.OK), ("jitter_ms", 31, Grade.POOR),
    ("international_mbps", 10, Grade.POOR), ("international_mbps", 9, Grade.BAD),
])
def test_threshold_boundaries(metric, value, expected):
    assert grade_value(value, load_thresholds()[metric]) is expected


def test_registry_has_every_p2_test():
    from servercheck.p2 import register
    from servercheck.registry import Registry

    registry = Registry()
    register(registry)
    assert set(registry) == {
        "info.system", "info.cpu", "info.memory", "info.disks", "info.network", "info.ip",
        "hw.cpu", "hw.memory", "hw.disk", "net.latency", "net.speed", "net.ports",
        "net.ipv6", "net.mtu", "net.dnsbl",
    }
    assert all(test.locked_on == (test.group == "info") for test in registry.values())


def test_ip_fallback_sets_country(tmp_path, monkeypatch):
    async def run():
        async def resolve(host, port):
            return ["8.8.4.4", "2001:4860:4860::8844"]

        async def exchange(url, ips, port, ev, limit):
            calls.append(url.hostname)
            if url.hostname == "ipwho.is":
                ev["code"] = 429
                return "", ""
            ev["code"] = 200
            if url.hostname == "ipinfo.io":
                return '{"ip":"8.8.8.8","country":"US","org":"AS15169 Google"}', ""
            assert ips == ["2001:4860:4860::8844"]
            return "2001:4860:4860::8844", ""

        async def ptr(fn):
            return ("dns.example", [], [])

        monkeypatch.setattr(info, "system_lookup", ptr)
        calls = []
        server = ServerInfo()
        ctx = Context(lambda *args: None, lambda *args: None, asyncio.Event(), {},
                      tmp_path, False, server, asyncio.Semaphore(1), resolve=resolve, exchange=exchange)
        row, = await info.public_ip(ctx)
        assert row.status is Status.OK
        assert server.ipv4 == "8.8.8.8" and server.ipv6 == "2001:4860:4860::8844"
        assert server.country == "US" and row.metrics["ptr"][server.ipv4] == "dns.example"
        assert calls.index("ipwho.is") < calls.index("ipinfo.io")
        state, _ = classify(403, "Iran only", "", {"iran_only": ["iran only"], "patterns": []},
                            domestic=True, country=server.country)
        assert state is Status.GEO_BLOCKED

    asyncio.run(run())


@pytest.mark.parametrize(("rcode", "answer", "expected"), [
    ("REFUSED", "", "UNKNOWN"),
    ("SERVFAIL", "", "UNKNOWN"),
    ("NXDOMAIN", "", "NOT_LISTED"),
    ("NOERROR", "x. 60 IN A 127.255.255.254", "UNKNOWN"),
    ("NOERROR", "x. 60 IN A 127.0.0.2", "LISTED"),
    ("NOERROR", "x. 60 IN A 127.0.0.2\nx. 60 IN A 127.255.255.254", "UNKNOWN"),
])
def test_dnsbl_response(rcode, answer, expected):
    assert dnsbl_answer(f"; status: {rcode}, id: 1\n{answer}", ["127.0.0.2"]) == expected


@pytest.mark.parametrize("chunked", [False, True])
def test_speed_download_counts_and_caps_bytes(chunked):
    class Writer:
        def write(self, data):
            pass

        async def drain(self):
            pass

    async def run():
        reader = asyncio.StreamReader()
        payload = (b"Transfer-Encoding: chunked\r\n\r\n8\r\nabcdefgh\r\n0\r\n\r\n" if chunked
                   else b"Content-Length: 8\r\n\r\nabcdefgh")
        reader.feed_data(b"HTTP/1.1 200 OK\r\n" + payload)
        reader.feed_eof()
        ev = {}
        await access.http(reader, Writer(), urlsplit("https://example.com"), ev, 5, download=True)
        assert ev["bytes"] == 5

    asyncio.run(run())


def test_disk_file_size_rule():
    mb = hardware.MB
    assert hardware.disk_size(200 * mb - 1) == 0
    assert hardware.disk_size(200 * mb) == 20 * mb
    assert hardware.disk_size(5212 * mb) == 512 * mb
    assert hardware.disk_size(1_239_456_789) == 123_945_678


@pytest.mark.parametrize("cancel_early", [False, True])
def test_disk_on_tmpdir_cleans_up(tmp_path, monkeypatch, cancel_early):
    real_statvfs = hardware.os.statvfs
    real_tempfile = hardware.tempfile.TemporaryFile
    files = []

    def open_tempfile(**kwargs):
        file = real_tempfile(**kwargs)
        files.append(file)
        return file

    monkeypatch.setattr(hardware.tempfile, "TemporaryFile", open_tempfile)
    target = tmp_path / "disk"
    target.mkdir()
    monkeypatch.setattr(hardware.os, "statvfs", lambda path:
                        SimpleNamespace(f_bavail=200, f_frsize=hardware.MB)
                        if path == target else real_statvfs(path))

    async def run():
        cancel = asyncio.Event()
        started = asyncio.Event()

        def progress(test, fraction, note):
            if note == "4 KiB random read at queue depth one":
                started.set()

        registry = build_registry({})
        task = asyncio.create_task(execute(
            registry, ["hw.disk"], {"disk_path": target}, cancel, lambda *args: None, progress,
            temp_parent=tmp_path,
        ))
        if cancel_early:
            await asyncio.wait_for(started.wait(), timeout=5)
            benchmark, = files
            stat = os.fstat(benchmark.fileno())
            assert stat.st_size == 20 * hardware.MB
            assert stat.st_nlink == 0 and not list(target.iterdir())
            before_cancel = monotonic()
            cancel.set()
            rows, incomplete = await asyncio.wait_for(task, timeout=2)
            assert incomplete and not rows and monotonic() - before_cancel < 2
        else:
            rows, incomplete = await task
            row, = rows
            assert not incomplete and row.status is Status.OK
            assert row.metrics["file_bytes"] == row.metrics["bytes_written"] == 20 * hardware.MB
            assert row.metrics["fsync_samples"] == 300
        assert list(tmp_path.iterdir()) == [target]
        assert not list(target.iterdir())
        benchmark, = files
        assert benchmark.closed

    asyncio.run(run())
