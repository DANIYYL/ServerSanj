"""Bound system DNS calls without making cancellation wait on libc."""
import asyncio
import socket
from threading import BoundedSemaphore, Thread

# Timed-out lookups may still be draining inside libc. Cap the number of workers.
WORKERS = BoundedSemaphore(32)


async def system_lookup(lookup_fn):
    if not WORKERS.acquire(blocking=False):
        raise OSError("System DNS resolver is busy")
    loop = asyncio.get_running_loop()
    result = loop.create_future()

    def deliver(answer, error: Exception | None) -> None:
        if not result.done():
            if error is None:
                result.set_result(answer)
            else:
                result.set_exception(error)

    def lookup() -> None:
        try:
            answer = lookup_fn()
            error = None
        except Exception as exc:
            answer, error = None, exc
        finally:
            WORKERS.release()
        try:
            loop.call_soon_threadsafe(deliver, answer, error)
        except RuntimeError:
            # The run can end before the operating system finishes a DNS lookup.
            pass

    try:
        Thread(target=lookup, name="servercheck-dns", daemon=True).start()
    except BaseException:
        WORKERS.release()
        raise
    return await result


async def resolve(host: str, port: int) -> list[str]:
    def addresses() -> list[str]:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(record[4][0] for record in records))

    return await system_lookup(addresses)
