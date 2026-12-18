"""Measure clock offset against NTP, with a coarse HTTPS fallback."""
import asyncio
from email.utils import parsedate_to_datetime
import shutil
import socket
import struct
from time import monotonic, time

from .measure import checkpoint, command, result
from .model import Status
from .p3_http import request

EPOCH = 2208988800
NTP_HOSTS = ("pool.ntp.org", "time.cloudflare.com", "time.google.com")
HTTP_HOSTS = ("www.cloudflare.com", "www.google.com", "www.microsoft.com")


def timestamp(value):
    seconds = int(value)
    return struct.pack("!II", seconds % 2**32, int((value - seconds) * 2**32))


def read_timestamp(packet, offset, reference):
    seconds, fraction = struct.unpack_from("!II", packet, offset)
    era = round((reference + EPOCH - seconds) / 2**32)
    return seconds + era * 2**32 - EPOCH + fraction / 2**32


def ntp_sample(packet, sent, before, after):
    if (len(packet) < 48 or packet[0] >> 6 == 3 or packet[0] & 7 != 4
            or (packet[0] >> 3) & 7 not in (3, 4)
            or not 1 <= packet[1] <= 15 or packet[24:32] != sent
            or not all(any(packet[i:i + 8]) for i in (32, 40))):
        raise ValueError("Invalid, unsynchronized or rate-limited NTP response")
    received = read_timestamp(packet, 32, before)
    transmitted = read_timestamp(packet, 40, before)
    rtt = (after - before) - (transmitted - received)
    if transmitted < received or rtt < -0.005:
        raise ValueError("Invalid NTP server timing")
    return dict(offset_ms=((received - before) + (transmitted - after)) * 500,
                rtt_ms=max(0, rtt * 1000), stratum=packet[1])


async def ntp(ctx, host, row):
    async def probe():
        addresses = await ctx.resolve(host, 123)
        # Try one address per family concurrently so a missing route cannot mask the other.
        async def exchange(ip):
            loop = asyncio.get_running_loop()
            with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET,
                               socket.SOCK_DGRAM) as sock:
                sock.setblocking(False)
                await loop.sock_connect(sock, (ip, 123))
                before = time()
                sent = timestamp(before + EPOCH)
                await loop.sock_sendall(sock, b"\x23" + bytes(39) + sent)
                answer = await loop.sock_recv(sock, 4096)
                return {"ip": ip, **ntp_sample(answer, sent, before, time())}

        selected = {}
        for ip in addresses:
            selected.setdefault(":" in ip, ip)
        if not selected:
            raise OSError("No NTP addresses")
        pending = {asyncio.create_task(exchange(ip)) for ip in selected.values()}
        errors = []
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                answers = []
                for task in done:
                    try:
                        answers.append(task.result())
                    except (ValueError, OSError) as exc:
                        errors.append(str(exc))
                if answers:
                    return min(answers, key=lambda answer: answer["rtt_ms"])
            raise OSError("; ".join(errors))
        finally:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    row.update(await asyncio.wait_for(probe(), 3))


async def http_date(ctx, host, row):
    before = time()
    tick = monotonic()
    await request(ctx, "https://" + host, row, 0, 4, method="HEAD")
    elapsed = monotonic() - tick
    date = parsedate_to_datetime(row.pop("headers")["date"]).timestamp()
    row.update(offset_ms=(date - before - elapsed / 2) * 1000,
               rtt_ms=elapsed * 1000, precision="+-1 s")


async def local_state():
    async def inspect(name, *args):
        binary = shutil.which(name)
        if not binary:
            return {"tool": name, "reason": "not installed"}
        try:
            code, output = await command(binary, *args, timeout=1.5)
            return {"tool": name, "exit_code": code, "output": output.strip()}
        except (OSError, asyncio.TimeoutError) as exc:
            return {"tool": name, "error": str(exc) or "timeout"}

    return await asyncio.gather(inspect("timedatectl", "show", "-p", "NTPSynchronized", "-p", "NTP"),
                                inspect("chronyc", "tracking"))


async def sync(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Querying NTP over UDP/123")
    evidence = []

    async def attempt(probe, host, method):
        row = {"host": host, "method": method}
        evidence.append(row)
        try:
            await probe(ctx, host, row)
        except (OSError, asyncio.TimeoutError, ValueError, TypeError, KeyError, EOFError) as exc:
            row["error"] = str(exc) or "timeout"
        checkpoint(ctx, 0.15 + 0.12 * sum("error" in e or "offset_ms" in e for e in evidence),
                   f"{method}: {host}")

    local = asyncio.create_task(local_state())
    try:
        await asyncio.gather(*(attempt(ntp, host, "NTP") for host in NTP_HOSTS))
        method = "NTP"
        if not any("offset_ms" in row for row in evidence):
            method = "HTTPS Date (+-1 s precision)"
            checkpoint(ctx, 0.55, "NTP unavailable. Trying HTTPS Date.")
            await asyncio.gather(*(attempt(http_date, host, method) for host in HTTP_HOSTS))
        samples = [e for e in evidence if "offset_ms" in e]
        best = min(samples, key=lambda e: e["rtt_ms"], default={})
        offset = best.get("offset_ms")
        metrics = {"method": method, "offset_ms": offset, "rtt_ms": best.get("rtt_ms"),
                   "local_sync": await local}
        if offset is not None and method == "NTP":
            metrics["ntp_offset_ms"] = abs(offset)
        return result(ctx, "time.sync", start,
                      f"{method}: offset {offset:+.1f} ms" if samples else "No usable time response",
                      metrics, evidence, status=Status.OK if samples else Status.UNKNOWN,
                      grading=("ntp_offset_ms",))
    finally:
        local.cancel()
        await asyncio.gather(local, return_exceptions=True)
