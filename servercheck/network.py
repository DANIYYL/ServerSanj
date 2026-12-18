"""Bounded TCP and HTTP measurements."""
import asyncio
from ipaddress import ip_address
import socket
from statistics import median
from time import monotonic
from urllib.parse import urlsplit

from .measure import checkpoint, percentile, result, targets
from .model import Status
from .registry import Context

NETWORK_ERRORS = (OSError, ValueError, EOFError, asyncio.TimeoutError)
IPV6_HOSTS = ("www.cloudflare.com", "www.google.com")


def error(exc: Exception) -> str:
    return str(exc) or type(exc).__name__


async def connect(ip: str, port: int, timeout: float) -> float:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.setblocking(False)
        start = monotonic()
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (ip, port)), timeout)
        return (monotonic() - start) * 1000


async def resolve(ctx: Context, host: str, port: int, timeout: float, family: int | None = None):
    addresses = await asyncio.wait_for(ctx.resolve(host, port), timeout)
    return [ip for ip in addresses if ip_address(ip).is_global
            and (family is None or ip_address(ip).version == family)]


async def latency(ctx: Context):
    start = monotonic()
    groups = targets("latency")
    hosts = [(region, row) for region, rows in groups.items() for row in rows]
    checkpoint(ctx, 0, "Resolving latency targets")
    completed = 0

    async def sample(region, row):
        nonlocal completed
        host, port = row["host"], row["port"]
        ev = dict(host=host, port=port, region=region, samples_ms=[], errors=[])
        checkpoint(ctx, 0, f"Preparing {host}")
        try:
            addresses = await resolve(ctx, host, port, 3)
            if not addresses:
                raise OSError("No public address")
            ip = min(addresses, key=lambda addr: ":" in addr)
            ev["ip"] = ip
        except NETWORK_ERRORS as exc:
            ev["errors"].append(error(exc))
        else:
            for index in range(20):
                try:
                    rtt = await connect(ip, port, 1.2)
                except NETWORK_ERRORS as exc:
                    rtt = None
                    ev["errors"].append(error(exc))
                ev["samples_ms"].append(rtt)
                completed += 1
                if index % 5 == 4:
                    checkpoint(ctx, min(0.99, completed / (20 * len(hosts))), f"{host}: {index + 1}/20")
                if ctx.cancel.is_set():
                    raise asyncio.CancelledError
                if index < 19:
                    await asyncio.sleep(0.05)
        successful = [rtt for rtt in ev["samples_ms"] if rtt is not None]
        differences = [abs(a - b) for a, b in zip(ev["samples_ms"], ev["samples_ms"][1:])
                       if a is not None and b is not None]
        stats = dict(host=host, region=region, attempts=len(ev["samples_ms"]),
                     received=len(successful),
                     median_ms=median(successful) if successful else None,
                     p95_ms=percentile(successful, 0.95) if successful else None,
                     jitter_ms=sum(differences) / len(differences) if differences else None,
                     packet_loss_pct=100 * (20 - len(successful)) / 20 if ev["samples_ms"] else None)
        return stats, ev

    rows = await asyncio.gather(*(sample(region, row) for region, row in hosts))
    stats = [row[0] for row in rows]
    attempts = sum(row["attempts"] for row in stats)
    received = sum(row["received"] for row in stats)
    jitter = [row["jitter_ms"] for row in stats if row["jitter_ms"] is not None]
    loss = 100 * (attempts - received) / attempts if attempts else None
    medians = [row["median_ms"] for row in stats if row["median_ms"] is not None]
    metrics = dict(hosts=stats, packet_loss_pct=loss, jitter_ms=max(jitter, default=None),
                   hosts_reached=len(medians))
    summary = f"{len(medians)}/{len(hosts)} hosts replied"
    if medians:
        summary += f", median RTTs {min(medians):.1f}–{max(medians):.1f} ms"
    if loss is not None:
        summary += f", {loss:.1f}% failed connects"
    grading = ("packet_loss_pct", "jitter_ms")
    status = Status.OK if len(medians) == len(hosts) else Status.UNSTABLE if received else Status.UNKNOWN
    return result(ctx, "net.latency", start, summary, metrics, [row[1] for row in rows],
                  status=status, grading=grading)


async def speed(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Starting capped HTTP downloads")
    sources = targets("speed")
    evidence = []
    stats = []
    notes = []
    for region in ("domestic", "international"):
        urls = sources.get(region, [])
        if not urls:
            notes.append(f"{region} skipped (no verified sources)")
        for source in urls:
            remaining = start + 39.8 - monotonic()
            if remaining <= 0:
                notes.append("overall time limit reached")
                break
            url = urlsplit(source)
            checkpoint(ctx, min(0.99, len(stats) / max(1, sum(map(len, sources.values())))),
                       f"Downloading from {url.hostname}")
            ev = dict(url=source, region=region)
            evidence.append(ev)

            async def download():
                port = url.port or (443 if url.scheme == "https" else 80)
                ips = await resolve(ctx, url.hostname, port, 2)
                ips.sort(key=lambda ip: ":" in ip)
                await ctx.exchange(url, ips, port, ev, 25_000_000, download=True)

            before = monotonic()
            try:
                await asyncio.wait_for(download(), min(5, remaining))
            except NETWORK_ERRORS as exc:
                ev["reason"] = "Source time limit reached" if isinstance(exc, asyncio.TimeoutError) else error(exc)
            elapsed = monotonic() - before
            size = ev.get("bytes", 0)
            # Include setup and stalled time in the observed download rate.
            rate = size * 8 / elapsed / 1e6 if size else None
            stats.append(dict(url=source, region=region, bytes=size, seconds=elapsed, mbps=rate))
    metrics = dict(sources=stats)
    for region in ("domestic", "international"):
        best = max((row["mbps"] for row in stats if row["region"] == region
                    and row["mbps"] is not None), default=None)
        metrics[f"{region}_mbps"] = best
        if best is not None:
            notes.append(f"{region} {best:.1f} Mbps")
        elif sources.get(region):
            notes.append(f"{region} no download")
    return result(ctx, "net.speed", start, ", ".join(notes), metrics, evidence,
                  status=Status.OK if any(row["mbps"] is not None for row in stats) else
                  Status.UNKNOWN if stats else Status.SKIPPED,
                  grading=("international_mbps",),
                  skipped_reason="No verified sources" if not stats else None)


async def ports(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Probing outbound TCP ports")
    config = targets("ports")
    port_numbers = (22, 25, 465, 587, 80, 443)

    async def probe(port):
        attempts = []

        async def try_host(host):
            ev = dict(host=host, port=port)
            attempts.append(ev)
            try:
                addresses = await resolve(ctx, host, port, 0.8)
                if not addresses:
                    raise OSError("No public address")
                ev["ip"] = min(addresses, key=lambda ip: ":" in ip)
                ev["rtt_ms"] = await connect(ev["ip"], port, 1.5)
            except NETWORK_ERRORS as exc:
                ev["error"] = error(exc)
                return False
            return True

        ok = await try_host(config["primary"])
        if not ok:
            fallbacks = config["fallbacks"].get(port, [])
            ok = any(await asyncio.gather(*(try_host(host) for host in fallbacks)))
        checkpoint(ctx, 0.75, f"TCP {port}: {'connected' if ok else 'unconfirmed'}")
        return dict(port=port, connected=ok), attempts

    rows = await asyncio.gather(*(probe(port) for port in port_numbers))
    connected = [row["port"] for row, _ in rows if row["connected"]]
    missing = [row["port"] for row, _ in rows if not row["connected"]]
    summary = f"{len(connected)}/{len(port_numbers)} ports connected"
    if missing:
        summary += " | unconfirmed: " + ", ".join(map(str, missing))
    return result(ctx, "net.ports", start, summary,
                  dict(ports=[row for row, _ in rows], ports_connected=len(connected)),
                  [ev for _, attempts in rows for ev in attempts],
                  status=Status.UNKNOWN if missing else Status.OK)


async def ipv6(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Testing IPv6-only TCP connectivity")
    evidence = []

    async def probe(host):
        ev = dict(host=host, port=443)
        evidence.append(ev)
        try:
            addresses = await resolve(ctx, host, 443, 2, 6)
            if not addresses:
                raise OSError("No AAAA records")
            for ip in addresses[:2]:
                ev["ip"] = ip
                try:
                    return await connect(ip, 443, 1.5)
                except NETWORK_ERRORS as exc:
                    ev.setdefault("errors", []).append(error(exc))
        except NETWORK_ERRORS as exc:
            ev["error"] = error(exc)
        return None

    samples = await asyncio.gather(*(probe(host) for host in IPV6_HOSTS))
    for ev, sample in zip(evidence, samples):
        ev["rtt_ms"] = sample
    best = min((sample for sample in samples if sample is not None), default=None)
    return result(ctx, "net.ipv6", start,
                  f"IPv6 connected in {best:.1f} ms" if best is not None else "IPv6 connectivity unconfirmed",
                  dict(connected=best is not None, rtt_ms=best), evidence,
                  status=Status.OK if best is not None else Status.UNKNOWN)
