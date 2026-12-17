"""Bound system DNS calls without making cancellation wait on libc."""
import asyncio
import socket
from threading import BoundedSemaphore, Thread

# Timed-out lookups may still be draining inside libc. Cap the number of workers.
WORKERS = BoundedSemaphore(32)


async def resolve(host: str, port: int) -> list[str]:
    if not WORKERS.acquire(blocking=False):
        raise OSError("System DNS resolver is busy")
    loop = asyncio.get_running_loop()
    result = loop.create_future()

    def deliver(addresses: list[str], error: Exception | None) -> None:
        if not result.done():
            if error is None:
                result.set_result(addresses)
            else:
                result.set_exception(error)

    def lookup() -> None:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(record[4][0] for record in records))
            error = None
        except Exception as exc:
            addresses, error = [], exc
        finally:
            WORKERS.release()
        try:
            loop.call_soon_threadsafe(deliver, addresses, error)
        except RuntimeError:
            # The run can end before the operating system finishes a DNS lookup.
            pass

    try:
        Thread(target=lookup, name="servercheck-dns", daemon=True).start()
    except BaseException:
        WORKERS.release()
        raise
    return await result
