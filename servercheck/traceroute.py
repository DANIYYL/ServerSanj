"""Bounded traceroute through an installed tool or Linux raw ICMP reception."""
import asyncio
import re
import shutil
import socket
import struct
from time import monotonic

from .measure import checkpoint, command, result, skipped, targets
from .model import Status

MAX_HOPS = 20


def quoted_udp(packet, source_port, destination_port, target):
    outer = (packet[0] & 15) * 4 if packet else 0
    inner = outer + 8
    if outer < 20 or len(packet) < inner + 20 or packet[outer] not in (3, 11):
        return False
    length = (packet[inner] & 15) * 4
    udp = inner + length
    if (length < 20 or len(packet) < udp + 8 or packet[inner + 9] != socket.IPPROTO_UDP
            or packet[inner + 16:inner + 20] != socket.inet_aton(target)):
        return False
    return struct.unpack_from("!HH", packet, udp) == (source_port, destination_port)


async def raw_trace(ip, progress):
    loop = asyncio.get_running_loop()
    hops = []
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as incoming:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outgoing:
            outgoing.bind(("0.0.0.0", 0))
            incoming.setblocking(False)
            outgoing.setblocking(False)
            source_port = outgoing.getsockname()[1]
            for ttl in range(1, MAX_HOPS + 1):
                progress(ttl)
                port = 33434 + ttl
                outgoing.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                before = monotonic()
                await loop.sock_sendto(outgoing, b"ServerCheck", (ip, port))

                async def receive():
                    while True:
                        packet, peer = await loop.sock_recvfrom(incoming, 2048)
                        if quoted_udp(packet, source_port, port, ip):
                            return peer[0]

                try:
                    address = await asyncio.wait_for(receive(), 1)
                except asyncio.TimeoutError:
                    hops.append({"hop": ttl, "address": None, "ms": None})
                else:
                    hops.append({"hop": ttl, "address": address, "ms": (monotonic() - before) * 1000})
                    if address == ip:
                        break
    return hops


def parse_hops(output):
    hops = {}
    for line in output.splitlines():
        match = re.match(r"\s*(\d+)\s*:?\s+(.*)", line)
        if not match:
            continue
        ttl, body = int(match[1]), match[2]
        if ttl > MAX_HOPS:
            continue
        ip = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", body)
        ms = re.search(r"(\d+(?:\.\d+)?)\s*ms", body)
        row = {"hop": ttl, "address": ip[0] if ip else None, "ms": float(ms[1]) if ms else None}
        if ttl not in hops or row["ms"] is not None:
            hops[ttl] = row
    return list(hops.values())


async def traceroute(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Preparing traceroute targets")
    tool = shutil.which("traceroute") or shutil.which("tracepath")
    if not tool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP):
                pass
        except OSError as exc:
            return skipped(ctx, "net.traceroute", start, f"No traceroute tool or raw ICMP permission: {exc}")
    sources = targets("traceroute")
    evidence = []
    progress_by_host = {}
    total = sum(map(len, sources.values()))

    def report_hop(host, hop):
        progress_by_host[host] = max(hop, progress_by_host.get(host, 0))
        checkpoint(ctx, min(0.99, 0.1 + 0.89 * sum(progress_by_host.values()) / (MAX_HOPS * total)),
                   f"{host}: hop {hop}")

    async def trace(host, region):
        row = {"host": host, "region": region, "method": tool or "UDP/raw ICMP"}
        evidence.append(row)
        try:
            ips = await asyncio.wait_for(ctx.resolve(host, 33434), 3)
            ip = next((addr for addr in ips if ":" not in addr), None)
            if not ip:
                raise OSError("No IPv4 address")
            row["ip"] = ip
            checkpoint(ctx, 0.1, f"Tracing {host} ({ip})")
            if tool:
                lines = []

                def record(line):
                    lines.append(line)
                    hops = parse_hops(line)
                    if hops:
                        report_hop(host, hops[0]["hop"])

                stdbuf = shutil.which("stdbuf")
                argv = (stdbuf, "-oL", tool) if stdbuf else (tool,)
                if tool.endswith("tracepath"):
                    args = ("-4", "-n", "-m", str(MAX_HOPS), ip)
                else:
                    args = ("-4", "-n", "-m", str(MAX_HOPS), "-q", "1", "-w", "1", ip)
                try:
                    code, _ = await command(*argv, *args, timeout=21, on_line=record)
                    row["exit_code"] = code
                except asyncio.TimeoutError:
                    row["error"] = "Traceroute time limit reached; hops may be incomplete"
                row["output"] = "".join(lines)
                hops = parse_hops(row["output"])
            else:
                hops = await raw_trace(ip, lambda hop: report_hop(host, hop))
            jumps = [{"hop": b["hop"], "delta_ms": b["ms"] - a["ms"]}
                     for a, b in zip(hops, hops[1:])
                     if a["ms"] is not None and b["ms"] is not None and b["ms"] - a["ms"] >= 20]
            reached = any(h["address"] == ip for h in hops)
            row.update(hops=hops, reached=reached, hop_count=max((h["hop"] for h in hops), default=0),
                       latency_jumps=jumps,
                       first_timeout=next((h["hop"] for h in hops if h["address"] is None), None))
        except (OSError, asyncio.TimeoutError) as exc:
            row["error"] = str(exc) or "traceroute time limit reached"

    await asyncio.gather(*(trace(host, region) for region, hosts in sources.items() for host in hosts))
    reached = sum(row.get("reached", False) for row in evidence)
    return result(ctx, "net.traceroute", start, f"Destination answered for {reached}/{len(evidence)} traces",
                  {"traces": evidence}, evidence, status=Status.OK if reached == len(evidence) else Status.UNKNOWN)
