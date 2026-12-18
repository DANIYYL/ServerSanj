"""Path MTU and DNS reputation checks."""
import asyncio
from ipaddress import IPv4Address
import re
import shutil
from time import monotonic

from .info import roots
from .linux import default_routes, read, route_interface
from .measure import checkpoint, command, result, skipped, targets
from .model import Status
from .registry import Context


async def mtu(ctx: Context):
    start = monotonic()
    test_id = "net.mtu"
    checkpoint(ctx, 0, "Reading interface MTUs")
    ping = shutil.which("ping")
    if not ping:
        return skipped(ctx, test_id, start, "ping binary not found")
    proc, sys, _ = roots(ctx)
    interfaces = {}
    for path in (sys / "class/net").glob("*/mtu"):
        value = read(path)
        if value:
            interfaces[path.parent.name] = int(value)
    metrics = dict(interface_mtus=interfaces, path_mtu=None)
    evidence = []
    routes = default_routes(proc)
    candidates = ("1.1.1.1", "8.8.8.8")
    for host in candidates:
        iface = None
        try:
            iface = route_interface(host)
        except OSError as exc:
            evidence.append({"host": host, "error": str(exc)})
        if iface is None:
            iface = next((row["interface"] for row in routes if row["family"] == 4), None)
        limit = interfaces.get(iface)
        if limit is None or limit < 68:
            break
        metrics.update(interface=iface, interface_mtu=limit, target=host)
        deadline = start + 9.8

        async def ping_size(size):
            remaining = deadline - monotonic()
            if remaining <= 0:
                return "unknown", None
            checkpoint(ctx, min(0.99, (monotonic() - start) / 10), f"Probing {host} at {size} bytes")
            try:
                code, output = await command(ping, "-4", "-n", "-c", "1", "-W", "1",
                                             "-M", "do", "-s", str(size - 28), host,
                                             timeout=min(1.2, remaining))
            except asyncio.TimeoutError:
                code, output = None, "Probe timed out"
            evidence.append(dict(host=host, packet_bytes=size, exit_code=code, output=output.strip()))
            if code == 0:
                return "reply", None
            lower = output.lower()
            if "operation not permitted" in lower or "permission denied" in lower:
                return "permission", None
            if any(message in lower for message in ("message too long", "frag needed", "fragmentation needed")):
                advertised = re.search(r"mtu\s*[=: ]\s*(\d+)", lower)
                return "too large", int(advertised[1]) if advertised else None
            return "unknown", None

        state, advertised = await ping_size(limit)
        if state == "permission":
            return skipped(ctx, test_id, start, "needs root or ping socket permission")
        if state == "reply":
            metrics["path_mtu"] = limit
            break
        upper = min(limit - 1, advertised or limit - 1) if state == "too large" else limit - 1
        exact = state == "too large"
        lower = min(576, upper)
        if lower < 68:
            continue
        state, _ = await ping_size(lower)
        if state == "reply":
            while lower < upper and monotonic() < deadline:
                size = (lower + upper + 1) // 2
                state, advertised = await ping_size(size)
                if state == "reply":
                    lower = size
                elif state == "too large":
                    upper = min(size - 1, advertised or size - 1)
                else:
                    exact = False
                    break
            metrics["path_mtu_lower_bound"] = lower
            if lower == upper and exact:
                metrics["path_mtu"] = lower
            break
    value = metrics["path_mtu"]
    lower = metrics.get("path_mtu_lower_bound")
    summary = (f"IPv4 path MTU {value} bytes via {metrics['interface']}" if value else
               f"IPv4 path MTU at least {lower} bytes" if lower else "Path MTU unconfirmed")
    return result(ctx, test_id, start, summary, metrics, evidence,
                  status=Status.OK if value else Status.UNKNOWN)


def dnsbl_answer(output: str, accepted: list[str]) -> str:
    status = re.search(r"status: ([A-Z]+)", output)
    if not status:
        return "UNKNOWN"
    if status[1] == "NXDOMAIN":
        return "NOT_LISTED"
    if status[1] != "NOERROR":
        return "UNKNOWN"
    records = re.findall(r"^\S+\s+\d+\s+IN\s+A\s+(\S+)", output, re.MULTILINE)
    if records and all(record in accepted for record in records):
        return "LISTED"
    # Unexpected addresses include DNSBL access errors such as Spamhaus 127.255.255.x.
    if not records and "ANSWER: 0" in output and re.search(r"\sIN\s+SOA\s", output):
        return "NOT_LISTED"
    return "UNKNOWN"


async def dnsbl(ctx: Context):
    start = monotonic()
    test_id = "net.dnsbl"
    checkpoint(ctx, 0, "Preparing public IPv4 reputation queries")
    if not ctx.server.ipv4:
        return skipped(ctx, test_id, start, "Public IPv4 unavailable")
    dig = shutil.which("dig")
    if not dig:
        return skipped(ctx, test_id, start, "dig binary not found")
    address = IPv4Address(ctx.server.ipv4)
    query = address.reverse_pointer.removesuffix(".in-addr.arpa")

    async def check(zone, accepted):
        async def lookup(name):
            try:
                code, output = await command(dig, "+time=2", "+tries=1", "+noall", "+comments",
                                             "+answer", "+authority", name, "A", timeout=4)
            except asyncio.TimeoutError:
                code, output = None, "Query timed out"
            state = dnsbl_answer(output, accepted) if code == 0 else "UNKNOWN"
            return dict(query=name, answer=state, output=output.strip())

        answer, control = await asyncio.gather(lookup(f"{query}.{zone}."),
                                               lookup(f"2.0.0.127.{zone}."))
        state = answer["answer"]
        if control["answer"] != "LISTED":
            state = "UNKNOWN"
        checkpoint(ctx, 0.75, f"{zone}: {state}")
        return dict(zone=zone, state=state), dict(zone=zone, answer=answer, control=control)

    zones = targets("dnsbl")["zones"]
    rows = await asyncio.gather(*(check(zone, accepted) for zone, accepted in zones.items()))
    stats = [row[0] for row in rows]
    listed = sum(row["state"] == "LISTED" for row in stats)
    unknown = sum(row["state"] == "UNKNOWN" for row in stats)
    clear = len(stats) - listed - unknown
    return result(ctx, test_id, start, f"{listed} listed, {clear} clear, {unknown} unknown",
                  dict(ipv4=str(address), zones=stats, listed=listed, clear=clear, unknown=unknown),
                  [row[1] for row in rows], status=Status.UNKNOWN if unknown else Status.OK)
