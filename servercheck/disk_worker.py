"""Run blocking disk syscalls in a child so the parent owns cleanup."""
import json
import os
from random import Random
import sys
from time import monotonic

from .measure import percentile

BLOCK = 4096
CHUNK = 1024 * 1024


def emit(**row):
    print(json.dumps(row), flush=True)


def evict(fd: int, offset: int = 0, length: int = 0) -> bool:
    try:
        os.posix_fadvise(fd, offset, length, os.POSIX_FADV_DONTNEED)
    except (AttributeError, OSError):
        return False
    return True


def random_io(fd, blocks, write, deadline, payload, uncached):
    samples = []
    rng = Random(42)
    start = monotonic()
    end = min(deadline, start + 4)
    while monotonic() < end:
        offset = rng.randrange(blocks) * BLOCK
        if not write and uncached:
            uncached = evict(fd, offset, BLOCK)
        before = monotonic()
        if write:
            os.pwrite(fd, payload, offset)
        else:
            os.pread(fd, BLOCK, offset)
        samples.append((monotonic() - before) * 1000)
    rate = len(samples) / (monotonic() - start)
    return rate, samples, uncached


def benchmark(fd: int, size: int, deadline: float):
    # Random payloads avoid the optimistic results of zero-filled compressible data.
    payload = os.urandom(CHUNK)
    emit(phase="Sequential disk write")
    start = monotonic()
    count = 0
    # Reserve eight seconds for random phases and some time for fsync.
    seq_deadline = deadline - 10
    while count < size and monotonic() < seq_deadline:
        count += os.write(fd, payload[:min(CHUNK, size - count)])
    os.fdatasync(fd)
    emit(metrics=dict(seq_write_mb_per_s=count / (monotonic() - start) / 1e6,
                      bytes_written=count))
    if count != size:
        raise OSError("Could not write the full test file within the sequential budget")

    emit(phase="Sequential disk read")
    uncached = evict(fd)
    start = monotonic()
    read_count = 0
    while read_count < count and monotonic() < seq_deadline:
        part = os.pread(fd, min(CHUNK, count - read_count), read_count)
        if not part:
            break
        read_count += len(part)
    emit(metrics=dict(seq_read_mb_per_s=read_count / (monotonic() - start) / 1e6
                      if read_count else None, bytes_read=read_count,
                      read_cache="page cache eviction requested" if uncached else "cached"))

    emit(phase="4 KiB random read at queue depth one")
    rate, samples, uncached = random_io(fd, count // BLOCK, False, deadline - 6, payload[:BLOCK],
                                         evict(fd))
    if samples:
        emit(metrics=dict(random_read_iops=rate, random_read_p50_ms=percentile(samples, 0.5),
                          random_read_p95_ms=percentile(samples, 0.95),
                          random_read_cache="page cache eviction requested" if uncached else "cached"))

    emit(phase="4 KiB random write at queue depth one")
    rate, samples, _ = random_io(fd, count // BLOCK, True, deadline - 2, payload[:BLOCK], False)
    if samples:
        emit(metrics=dict(random_write_iops=rate, random_write_p50_ms=percentile(samples, 0.5),
                          random_write_p95_ms=percentile(samples, 0.95),
                          random_write_cache="buffered"))

    emit(phase="300 small writes with fsync")
    os.fdatasync(fd)  # Flush random writes before measuring individual syncs.
    sync = []
    for index in range(300):
        if monotonic() >= deadline:
            break
        before = monotonic()
        os.pwrite(fd, payload[:BLOCK], index * BLOCK)
        os.fsync(fd)
        sync.append((monotonic() - before) * 1000)
    metrics = dict(fsync_samples=len(sync))
    if sync:
        metrics.update({f"fsync_p{p}_ms": percentile(sync, p / 100) for p in (50, 95, 99)})
    emit(metrics=metrics)

if __name__ == "__main__":
    fd = int(sys.argv[1])
    try:
        benchmark(fd, int(sys.argv[2]), float(sys.argv[3]))
    except OSError as exc:
        emit(error=str(exc))
    finally:
        os.close(fd)
