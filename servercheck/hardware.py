"""Short, isolated CPU, memory and disk snapshots."""
import asyncio
import errno
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import sys
import tempfile
from threading import Event, Thread
from time import monotonic

from .info import roots
from .linux import cpu_delta, cpu_times, mounts
from .measure import checkpoint, result, skipped
from .model import Status
from .registry import Context

MB = 1_000_000


async def hash_rate(ctx: Context, workers: int, phase: int) -> float:
    payload = bytes(1024 * 1024)
    ready = Event()
    stop = Event()
    counts = [0] * workers

    def hash_loop(index: int):
        ready.wait()
        count = 0
        while not stop.is_set():
            sha256(payload).digest()
            count += 1
        counts[index] = count

    threads = [Thread(target=hash_loop, args=(i,)) for i in range(workers)]
    started = []
    try:
        for thread in threads:
            thread.start()
            started.append(thread)
        start = monotonic()
        ready.set()
        while (elapsed := monotonic() - start) < 4:
            checkpoint(ctx, (phase + elapsed / 4) / 2,
                       f"SHA-256 using {workers} thread(s)")
            await asyncio.sleep(min(0.25, 4 - elapsed))
    finally:
        stop.set()
        ready.set()
        # Workers exit after the current 1 MiB hash.
        for thread in started:
            thread.join()
    return sum(counts) * len(payload) / MB / elapsed


async def cpu(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Starting SHA-256 snapshot")
    threads = len(os.sched_getaffinity(0))
    single = await hash_rate(ctx, 1, 0)
    proc, _, _ = roots(ctx)
    before = cpu_times(proc)
    multi = await hash_rate(ctx, threads, 1)
    times = cpu_delta(before, cpu_times(proc))
    metrics = dict(threads=threads, sha256_single_mb_per_s=single, sha256_multi_mb_per_s=multi,
                   scaling_efficiency=multi / (single * threads) if single else None,
                   steal_pct=times["steal_pct"], iowait_pct=times["iowait_pct"])
    return result(ctx, "hw.cpu", start, f"{single:.0f} MB/s single, {multi:.0f} MB/s across {threads} threads",
                  metrics, [{"source": "hashlib SHA-256, /proc/stat deltas, process CPU affinity"}],
                  grading=("sha256_single_mb_per_s", "scaling_efficiency", "steal_pct"))


async def memory(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Allocating and touching copy buffers")
    size = 256 * MB
    chunk = 4 * MB
    payload = bytes([1]) * chunk
    copied = 0
    seconds = 0.0
    deadline = start + 1.95
    with mmap.mmap(-1, size) as src, mmap.mmap(-1, size) as dst:
        with memoryview(src) as source, memoryview(dst) as target:
            for view in (source, target):
                for offset in range(0, size, chunk):
                    if monotonic() >= deadline:
                        break
                    view[offset:offset + chunk] = payload
                    await asyncio.sleep(0)
                    if offset % (64 * MB) == 0:
                        checkpoint(ctx, 0.25 * (offset + chunk) / size, "Touching copy buffer pages")
                else:
                    continue
                break
            else:
                while monotonic() < deadline:
                    for offset in range(0, size, chunk):
                        if monotonic() >= deadline:
                            break
                        before = monotonic()
                        target[offset:offset + chunk] = source[offset:offset + chunk]
                        seconds += monotonic() - before
                        copied += chunk
                        await asyncio.sleep(0)
                        if ctx.cancel.is_set():
                            raise asyncio.CancelledError
                    checkpoint(ctx, min(0.99, (monotonic() - start) / 2), "Copying memory")
                    if copied >= size * 4:
                        break
    rate = copied / seconds / 1e9 if seconds else None
    return result(ctx, "hw.memory", start,
                  f"{rate:.2f} GB/s memory copy" if rate is not None else "Copy buffers could not be prepared in time",
                  dict(buffer_bytes=size, copied_bytes=copied, memory_copy_gbps=rate),
                  [{"source": "Pre-touched anonymous buffers, 4 MB copy chunks"}],
                  status=Status.OK if rate is not None else Status.UNKNOWN,
                  grading=("memory_copy_gbps",))


def disk_size(free: int) -> int:
    if free < 200 * MB:
        return 0
    return min(512 * MB, free // 10)


def filesystem(path: Path, proc: Path) -> str:
    candidates = [row for row in mounts(proc) if path.is_relative_to(row["mount"])]
    if not candidates:
        return "unknown"
    return max(candidates, key=lambda row: len(row["mount"]))["filesystem"]


async def disk(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Checking disk target and free space")
    directory = Path(ctx.config.get("disk_path") or "/var/tmp").resolve()
    test_id = "hw.disk"
    stat = os.statvfs(directory)
    free = stat.f_bavail * stat.f_frsize
    size = disk_size(free)
    if not size:
        return skipped(ctx, test_id, start, f"Less than 200 MB free at {directory}")
    fs = filesystem(directory, roots(ctx)[0])
    metrics = dict(file_bytes=size, free_bytes=free, filesystem=fs, path=str(directory))
    evidence = [{"source": "statvfs, /proc/self/mountinfo", "filesystem": fs, "path": str(directory)}]
    warning = f"Warning: {directory} is on {fs}." if fs in ("tmpfs", "overlay") else ""
    if warning:
        ctx.log("WARNING", warning)
        checkpoint(ctx, 0, warning)
    # TemporaryFile uses an anonymous inode or unlinks immediately on Linux.
    ctx.log("DEBUG", f"Writing an anonymous temporary disk sample in {directory}")
    try:
        file = tempfile.TemporaryFile(dir=directory)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOSPC, errno.EDQUOT):
            return skipped(ctx, test_id, start, f"Cannot create disk sample at {directory}: {exc}")
        raise
    with file:
        fd = file.fileno()
        # Include the application root when running from a standalone zipapp.
        app_root = str(Path(__file__).resolve().parent.parent)
        worker = ("import runpy, sys; sys.path.insert(0, sys.argv.pop(1)); "
                  "runpy.run_module('servercheck.disk_worker', run_name='__main__')")
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-c", worker, app_root, str(fd), str(size), str(start + 24.5),
            pass_fds=(fd,), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
        )
        phases = 0
        next_progress = monotonic()
        try:
            while (remaining := start + 24.8 - monotonic()) > 0:
                try:
                    line = await asyncio.wait_for(proc.stdout.readline(), min(0.25, remaining))
                except asyncio.TimeoutError:
                    if monotonic() >= next_progress or ctx.cancel.is_set():
                        checkpoint(ctx, phases / 5, "Measuring disk I/O")
                        next_progress = monotonic() + 1
                    continue
                if not line:
                    break
                try:
                    update = json.loads(line)
                except ValueError:
                    evidence.append({"worker": line.decode(errors="replace").strip()})
                    continue
                if "error" in update:
                    evidence.append(update)
                    continue
                if "phase" in update:
                    phases += 1
                    checkpoint(ctx, (phases - 1) / 5, update["phase"])
                metrics.update(update.get("metrics", {}))
        finally:
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
    if fs == "tmpfs":
        for field in ("read_cache", "random_read_cache"):
            if field in metrics:
                metrics[field] = "cached (tmpfs)"
    grading = ("seq_write_mb_per_s", "random_read_iops")
    if metrics.get("fsync_samples") == 300:
        grading += ("fsync_p99_ms",)
    complete = (metrics.get("fsync_samples") == 300 and metrics.get("bytes_read") == size
                and "random_read_iops" in metrics and "random_write_iops" in metrics)
    if "seq_write_mb_per_s" in metrics:
        summary = f"{metrics['seq_write_mb_per_s']:.0f} MB/s sequential write"
        if metrics.get("seq_read_mb_per_s") is not None:
            summary += f", {metrics['seq_read_mb_per_s']:.0f} MB/s read ({metrics['read_cache']})"
        if metrics.get("fsync_p99_ms") is not None:
            summary += f", fsync p99 {metrics['fsync_p99_ms']:.2f} ms"
    else:
        summary = "Disk benchmark produced no completed measurements"
    if not complete:
        summary += " | incomplete disk sample"
    if warning:
        summary += f" | {fs} filesystem"
    return result(ctx, test_id, start, summary, metrics, evidence,
                  status=Status.OK if complete else Status.UNKNOWN,
                  grading=grading)
