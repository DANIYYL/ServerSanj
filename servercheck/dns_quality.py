"""DNS wire queries for the system stub and public recursive resolvers."""
import asyncio
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import statistics
import struct
from time import monotonic
from urllib.parse import urlencode

from .measure import checkpoint, result, targets
from .model import Grade, Status
from .p3_http import request

FIXED = {
    "one.one.one.one": {"1.1.1.1", "1.0.0.1"},
    "dns.google": {"8.8.8.8", "8.8.4.4"},
}
QUERIES = ("one.one.one.one", "dns.google", "example.invalid", "example.com",
           "iana.org", "cloudflare.com", "google.com", "wikipedia.org",
           "python.org", "ietf.org")
ERRORS = (OSError, ValueError, asyncio.TimeoutError, EOFError, struct.error)


def query_packet(name):
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return secrets.token_bytes(2) + b"\x01\x00\x00\x01" + bytes(6) + labels + b"\0\0\x01\0\x01"


def read_name(packet, offset):
    labels = []
    end = None
    seen = set()
    while offset < len(packet) and offset not in seen:
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            return b".".join(labels).lower(), end if end is not None else offset + 1
        if length & 0xc0 == 0xc0 and offset + 1 < len(packet):
            if end is None:
                end = offset + 2
            offset = ((length & 0x3f) << 8) | packet[offset + 1]
        elif 0 < length <= 63 and offset + 1 + length < len(packet):
            labels.append(packet[offset + 1:offset + 1 + length])
            offset += length + 1
        else:
            break
    raise ValueError("Invalid DNS name")


def response_flags(packet, query):
    if len(packet) < 12 or packet[:2] != query[:2]:
        raise ValueError("Invalid DNS transaction")
    flags = struct.unpack_from("!H", packet, 2)[0]
    if not flags & 0x8000 or flags & 0x7800:
        raise ValueError("Invalid DNS response flags")
    return flags


def parse_response(packet, query):
    flags = response_flags(packet, query)
    questions, answers = struct.unpack_from("!HH", packet, 4)
    if questions != 1 or flags & 0x0200:
        raise ValueError("Incomplete DNS response")
    question, offset = read_name(packet, 12)
    expected, query_end = read_name(query, 12)
    if question != expected or packet[offset:offset + 4] != query[query_end:]:
        raise ValueError("Mismatched DNS question")
    offset += 4
    records = {}
    aliases = {}
    for _ in range(answers):
        owner, offset = read_name(packet, offset)
        kind, klass, _, size = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        if offset + size > len(packet):
            raise ValueError("Truncated DNS record")
        if (kind, klass, size) == (1, 1, 4):
            records.setdefault(owner, set()).add(socket.inet_ntoa(packet[offset:offset + size]))
        elif (kind, klass) == (5, 1):
            target, end = read_name(packet, offset)
            if end != offset + size:
                raise ValueError("Invalid DNS CNAME")
            aliases[owner] = target
        offset += size
    seen = set()
    while question in aliases:
        if question in seen:
            raise ValueError("DNS CNAME loop")
        seen.add(question)
        question = aliases[question]
    return flags & 15, records.get(question, set())



async def wire_query(ip, name, evidence):
    query = query_packet(name)
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)

        async def udp():
            await loop.sock_connect(sock, (ip, 53))
            await loop.sock_sendall(sock, query)
            packet = await loop.sock_recv(sock, 65535)
            return packet, response_flags(packet, query)

        try:
            packet, flags = await asyncio.wait_for(udp(), 0.8)
            evidence["udp"] = "reply"
        except (OSError, asyncio.TimeoutError) as exc:
            evidence["udp"] = str(exc) or "timeout"
            flags = 0x0200

    if flags & 0x0200:
        async def tcp():
            reader, writer = await asyncio.open_connection(ip, 53)
            try:
                writer.write(struct.pack("!H", len(query)) + query)
                await writer.drain()
                size = struct.unpack("!H", await reader.readexactly(2))[0]
                return await reader.readexactly(size)
            finally:
                writer.close()

        packet = await asyncio.wait_for(tcp(), 0.9)
        evidence["transport"] = "TCP"
    else:
        evidence["transport"] = "UDP"
    return parse_response(packet, query)


async def doh_query(ctx, name, evidence):
    url = "https://dns.google/resolve?" + urlencode({"name": name, "type": "A"})
    body, _ = await request(ctx, url, evidence, 16384, 1.8, ips=["8.8.8.8", "8.8.4.4"])
    if evidence["code"] != 200:
        raise ValueError(f"DoH HTTP {evidence['code']}")
    data = json.loads(body)
    return data["Status"], {r["data"] for r in data.get("Answer", []) if r["type"] == 1}


def integrity(name, rcode, answers):
    if name == "example.invalid":
        return (rcode != 3 or bool(answers)) if rcode in (0, 3) else None
    if name in FIXED and rcode in (0, 3):
        return rcode != 0 or answers != FIXED[name]
    return None


async def quality(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Testing resolver latency and answer integrity")
    path = Path("/etc/resolv.conf")
    system = []
    if path.is_file():
        system = [line.split()[1] for line in path.read_text().splitlines()
                  if line.split()[:1] == ["nameserver"] and len(line.split()) >= 2]
    public = list(dict.fromkeys(str(ipaddress.ip_address(ip)) for ip in targets("dns")["resolvers"]))
    resolvers = {"system": system, **{ip: [ip] for ip in public}, "DoH": []}
    evidence = []
    metrics = {}
    completed = 0

    async def resolver(label, addresses):
        nonlocal completed
        rows = []
        for name in QUERIES:
            row = dict(resolver=label, name=name)
            rows.append(row)
            before = monotonic()
            try:
                if label == "DoH":
                    rcode, answers = await doh_query(ctx, name, row)
                elif not addresses:
                    raise OSError("No system nameserver in /etc/resolv.conf")
                else:
                    # Reserve the catalog's 20 s bound even with multiple system nameservers.
                    errors = []
                    for ip in addresses[:2]:
                        try:
                            row["ip"] = ip
                            rcode, answers = await asyncio.wait_for(wire_query(ip, name, row),
                                                                    1.8 / min(len(addresses), 2))
                            if rcode not in (0, 3) and ip != addresses[:2][-1]:
                                raise ValueError(f"DNS RCODE {rcode}")
                            break
                        except ERRORS as exc:
                            errors.append(str(exc) or "timeout")
                    else:
                        raise OSError("; ".join(errors))
                row.update(rcode=rcode, answers=sorted(answers),
                           mismatch=integrity(name, rcode, answers),
                           success=(rcode == 3 if name == "example.invalid" else rcode == 0 and bool(answers)))
            except ERRORS + (KeyError, TypeError) as exc:
                row["error"] = str(exc) or "timeout"
            row["ms"] = (monotonic() - before) * 1000
            completed += 1
            checkpoint(ctx, completed / (len(resolvers) * 10), f"{label}: {name}")
        good = [row["ms"] for row in rows if row.get("success")]
        metrics[label] = dict(success_pct=len(good) * 10, median_ms=statistics.median(good) if good else None,
                              integrity_mismatches=sum(r.get("mismatch") is True for r in rows))
        if label in public:
            metrics[label]["udp_53"] = ("reply received" if any(r.get("udp") == "reply" for r in rows)
                                        else "no reply")
        evidence.extend(rows)

    await asyncio.gather(*(resolver(label, addresses) for label, addresses in resolvers.items()))
    rules = ctx.config["thresholds"]["dns"]
    for row in metrics.values():
        row["grade"] = (rules["tampering_grade"] if row["integrity_mismatches"] else
                        "POOR" if row["success_pct"] < rules["poor_below"] else "GOOD")
    mismatch = any(row["integrity_mismatches"] for row in metrics.values())
    system_ok = metrics["system"]["success_pct"]
    doh_ok = metrics["DoH"]["success_pct"]
    udp = sum(metrics[ip]["udp_53"] == "reply received" for ip in public)
    note = f"System {system_ok}% vs DoH {doh_ok}% success. Public UDP/53 replies: {udp}/{len(public)}."
    if not udp:
        note += " UDP/53 may be blocked."
    if mismatch:
        note += " DNS integrity mismatch observed."
    primary_grades = [Grade(row["grade"]) for row in metrics.values()]
    comparison = {}
    system_answers = {row["name"]: row for row in evidence if row["resolver"] == "system"}
    for row in evidence:
        if row["resolver"] == "DoH":
            system_row = system_answers[row["name"]]
            if "rcode" in row and "rcode" in system_row:
                comparison[row["name"]] = {"same_rcode": row["rcode"] == system_row["rcode"],
                                           "same_answers": row["answers"] == system_row["answers"]}
    rows = result(ctx, "dns.quality", start, note,
                  {"resolvers": metrics, "system_vs_doh": comparison}, evidence,
                  status=Status.UNSTABLE if mismatch else Status.OK if system_ok else Status.UNKNOWN)
    rows[0].grade = max(primary_grades, key=list(Grade).index)
    return rows
