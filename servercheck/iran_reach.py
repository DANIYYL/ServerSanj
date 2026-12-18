"""Measure inbound reachability using public Check-Host probes."""
import asyncio
from collections.abc import Mapping
from contextlib import asynccontextmanager
import errno
import ipaddress
import json
import re
from time import monotonic
from urllib.parse import urlencode

from .measure import checkpoint, result, skipped
from .model import Status
from .p3_http import request

API = "https://check-host.net"
DISCLOSURE = ("Sends this server's public IP to Check-Host.net and may temporarily listen on TCP "
              "80/443 or, without root, 8080/8443.")
QUALIFIER = ("Check-Host uses public probes, probably datacenter networks rather than mobile "
             "operators. These observations are an indication, not proof.")
DOMAIN = ".node.check-host.net"
FALLBACK = {name + DOMAIN: [name[:2], "", "unknown"]
            for name in ("ir1", "ir3", "ir4", "ir5", "ir6", "de1", "nl1")}
ERRORS = (OSError, asyncio.TimeoutError, ValueError, KeyError, TypeError, EOFError)


class APIError(ValueError):
    pass


async def api(ctx, path, evidence):
    row = {"api": path.partition("?")[0]}
    evidence.append(row)
    try:
        body, _ = await request(ctx, API + path, row, 262144, 3.5,
                                headers_out={"Accept": "application/json"})
        row.pop("headers", None)
        if row["code"] == 429:
            raise APIError("Check-Host API rate limited (HTTP 429)")
        if row["code"] != 200:
            raise APIError(f"Check-Host API HTTP {row['code']}")
        payload = json.loads(body)
        if not isinstance(payload, dict) or payload.get("ok") == 0:
            raise APIError("Check-Host API returned no usable data")
        return payload
    except ERRORS as exc:
        row["error"] = str(exc) or "API request timed out"
        raise APIError(row["error"]) from exc


@asynccontextmanager
async def listeners(address, ports, evidence, lifetime=60):
    servers = []
    expiry = asyncio.get_running_loop().call_later(lifetime, lambda: [s.close() for s in servers])
    try:
        for port, http in zip(ports, (True, False)):
            def accept(reader, writer, http=http):
                try:
                    if http:
                        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                finally:
                    writer.close()

            try:
                server = await asyncio.start_server(accept, address, port)
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE:
                    raise
                evidence.append({"port": port, "listener": "already in use; testing existing service"})
            else:
                servers.append(server)
                evidence.append({"port": port, "listener": "temporary"})
        yield
    finally:
        expiry.cancel()
        for server in servers:
            server.close()
        await asyncio.gather(*(s.wait_closed() for s in servers))


def select_nodes(payload):
    locations = {node: data.get("location", []) for node, data in payload.items()
                 if isinstance(data, Mapping) and node.endswith(DOMAIN)}
    iran = {node: loc for node, loc in locations.items() if node.startswith("ir")}
    controls = {node: loc for node, loc in locations.items() if node.startswith(("de", "nl"))}
    if len(controls) < 2:
        controls.update({node: loc for node, loc in locations.items()
                         if not node.startswith("ir") and loc and loc[0] != "ir"})
    for node, loc in FALLBACK.items():
        if not node.startswith("ir"):
            controls.setdefault(node, loc)
    return {**(iran or {n: v for n, v in FALLBACK.items() if n.startswith("ir")}),
            **dict(list(controls.items())[:2])}


def node_outcome(kind, value):
    if not isinstance(value, list) or not value:
        return None
    if kind == "ping":
        replies = [reply[0] for group in value if isinstance(group, list)
                   for reply in group if isinstance(reply, list) and reply]
        if "OK" in replies:
            return True
        return False if replies and all(r == "TIMEOUT" for r in replies) else None
    if kind == "tcp":
        replies = [reply for reply in value if isinstance(reply, dict)]
        if any("address" in reply and "time" in reply for reply in replies):
            return True
        return False if any(reply.get("error") for reply in replies) else None
    replies = [reply for reply in value if isinstance(reply, list) and len(reply) >= 4]
    if any(str(reply[3]).isdecimal() and 100 <= int(reply[3]) <= 599 for reply in replies):
        return True
    return False if any(reply[0] == 0 and reply[2] for reply in replies) else None


def interpret(kind, nodes, payload, *, api_error=None, domestic=False):
    if api_error:
        return Status.UNKNOWN, f"Check-Host unavailable: {api_error}"
    iran = [node_outcome(kind, payload.get(node)) for node in nodes if node.startswith("ir")]
    control = [node_outcome(kind, payload.get(node)) for node in nodes if not node.startswith("ir")]
    iran_failed = bool(iran) and all(value is False for value in iran)
    control_failed = bool(control) and all(value is False for value in control)
    if True in iran and True in control:
        return Status.OK, "Reachable from Iran and control nodes"
    if iran_failed and True in control:
        if domestic:
            return Status.UNKNOWN, "Domestic reachability failed from Iran probes while controls succeeded"
        return Status.FILTERED, "IP/port likely blocked from Iran"
    if iran_failed and control_failed:
        return Status.UNKNOWN, "Both groups failed. Inbound traffic may be blocked by the server firewall or provider"
    if True in iran:
        return Status.UNKNOWN, "Iran probes reached the target. Control reachability was unconfirmed."
    return Status.UNKNOWN, "Insufficient completed probes to determine reachability"


async def reach(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Preparing Check-Host probes and disclosure")
    ip = ctx.server.ipv4 or ctx.server.ipv6
    if not ip:
        return skipped(ctx, "iran.reach", start, "Public IP unavailable. " + QUALIFIER)
    address = ipaddress.ip_address(ip)
    ports = (80, 443) if ctx.is_root else (8080, 8443)
    domestic = ctx.server.country == "IR"
    evidence = []
    nodes = FALLBACK
    results = []
    note = ("Domestic reachability test. " if domestic else "")
    if not ctx.is_root:
        note += "Ports 80/443 were not tested. Used 8080/8443. "

    async def check(kind, label, host):
        payload = {}
        issue = None
        selected = dict(nodes)
        try:
            query = urlencode([("host", host), *(("node", node) for node in nodes)])
            created = await api(ctx, f"/check-{kind}?{query}", evidence)
            request_id = created.get("request_id", "")
            if not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", request_id):
                raise APIError("Missing Check-Host request ID")
            assigned = created.get("nodes") or {}
            if not isinstance(assigned, dict):
                raise APIError("Invalid Check-Host node list")
            active = set(assigned) & selected.keys()
            for node, loc in assigned.items():
                if node in selected and isinstance(loc, list):
                    selected[node] = loc
            deadline = monotonic() + 30
            while deadline - monotonic() > 3:
                await asyncio.sleep(3)
                payload.update(await asyncio.wait_for(api(ctx, "/check-result/" + request_id, evidence),
                                                      max(0.001, deadline - monotonic())))
                if all(payload.get(node) is not None for node in (active or selected)):
                    break
        except (APIError, asyncio.TimeoutError) as exc:
            issue = str(exc) or "Check-Host polling timed out"
        status, summary = interpret(kind, selected, payload, api_error=issue, domestic=domestic)
        cities = {node: loc[2] if len(loc) > 2 else "unknown" for node, loc in selected.items()}
        results.append((label, status, summary, cities,
                        [{"node": node, "city": cities[node], "response": payload.get(node)}
                         for node in selected]))
        checkpoint(ctx, 0.3 + 0.15 * len(results), f"{label}: {summary}")

    try:
        listed = await api(ctx, "/nodes/hosts", evidence)
        nodes = select_nodes(listed.get("nodes", {}))
    except APIError as exc:
        if "rate limited" in str(exc):
            return result(ctx, "iran.reach", start, note + str(exc) + ". " + QUALIFIER,
                          {"node_cities": FALLBACK, "mode": "domestic" if domestic else "international"},
                          evidence, status=Status.UNKNOWN)

    host = f"[{ip}]" if address.version == 6 else ip
    try:
        async with listeners("::" if address.version == 6 else "0.0.0.0", ports, evidence):
            checkpoint(ctx, 0.25, "Requesting Iranian and control observations")
            await asyncio.gather(check("ping", "Ping", ip),
                                 check("tcp", f"TCP/{ports[1]}", f"{host}:{ports[1]}"),
                                 check("tcp", f"TCP/{ports[0]}", f"{host}:{ports[0]}"),
                                 check("http", f"HTTP/{ports[0]}", f"http://{host}:{ports[0]}/"))
    except OSError as exc:
        return skipped(ctx, "iran.reach", start, note + f"Cannot open a temporary listener: {exc}. " + QUALIFIER)
    rows = []
    for label, status, summary, cities, observations in results:
        city_text = ", ".join(sorted(set(cities.values())))
        rows.extend(result(ctx, "iran.reach", start,
                           f"{label}: {note}{summary}. Node cities: {city_text}. {QUALIFIER}",
                           {"name": label, "ip": ip, "node_cities": cities,
                            "mode": "domestic" if domestic else "international"},
                           evidence + observations, status=status))
    return rows
