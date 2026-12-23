import asyncio
import socket
import ssl
from time import monotonic
from urllib.parse import urljoin, urlsplit

from .detect import classify, non_public
from .model import Status

ATTEMPT_SECONDS = 10
BODY_LIMIT = 16 * 1024
DOWNLOAD_LIMIT = 2 * 1024 * 1024
PORTS = {"http": 80, "https": 443, "smtp": 587, "smtps": 465}
SUCCESS = (Status.OK, Status.SLOW)
NETWORK_ERRORS = (OSError, EOFError, ValueError, asyncio.TimeoutError)


def record_error(evidence: dict, exc: Exception) -> None:
    evidence["error"] = f"{type(exc).__name__}: {exc or 'no further detail'}"


async def request(url: str, evidence: dict, options: dict, limit: int,
                  redirects: int = 2) -> tuple[Status, str]:
    parsed = urlsplit(url)
    port = parsed.port or PORTS[parsed.scheme]
    evidence.update(stage="DNS", host=parsed.hostname, reachable=False)
    start = monotonic()
    system, reference = await asyncio.gather(
        asyncio.wait_for(options["resolve"](parsed.hostname, port), 3),
        asyncio.wait_for(options["doh"](parsed.hostname), 3),
        return_exceptions=True,
    )
    evidence["dns_ms"] = round((monotonic() - start) * 1000)
    if isinstance(reference, Exception):
        evidence["doh_error"] = f"{type(reference).__name__}: {reference}"
        reference = []
    else:
        evidence["doh"] = reference
    if isinstance(system, Exception) or not system:
        if isinstance(system, Exception):
            record_error(evidence, system)
        no_answer = not system or isinstance(system, asyncio.TimeoutError) or (
            isinstance(system, socket.gaierror) and system.errno in

            (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME))
        )
        if no_answer and any(not non_public(ip) for ip in reference):
            return Status.FILTERED, "Likely DNS tampering: system DNS has no answer, DoH resolves"
        return Status.UNKNOWN, "System DNS failed"
    evidence["dns"] = system
    if reference:
        evidence["dns_overlap"] = bool(set(system) & set(reference))
    #
    #
    #
    #
    #
    #
    #
    # if any(map(non_public, system)):
    #     return Status.FILTERED, "System DNS returned a private or non-public address"
    evidence["stage"] = "TCP"
    start = monotonic()
    try:
        body, location = await options["exchange"](parsed, system, port, evidence, limit)
    except (ConnectionResetError, ssl.SSLEOFError, EOFError) as exc:
        record_error(evidence, exc)
        if evidence["stage"] == "TLS" and parsed.scheme == "https":
            comparison = {}
            evidence["without_sni"] = comparison
            try:
                await asyncio.wait_for(options["exchange"](
                    parsed, [evidence["ip"]], port, comparison, limit, use_sni=False), 2)
            except NETWORK_ERRORS as control_error:
                record_error(comparison, control_error)
            else:
                return Status.FILTERED, "Likely TLS/SNI filtering: same IP handshakes without SNI"
        if "code" not in evidence:
            return Status.UNKNOWN, evidence["stage"] + " failed"
        body, location = "", evidence.get("location", "")
    except NETWORK_ERRORS as exc:
        record_error(evidence, exc)
        if "code" not in evidence:
            return Status.UNKNOWN, evidence["stage"] + " failed"
        body, location = "", evidence.get("location", "")
    finally:
        evidence["exchange_ms"] = round((monotonic() - start) * 1000)

    code = evidence["code"]
    if parsed.scheme in ("smtp", "smtps"):
        evidence["reachable"] = code == 220
        return (Status.OK, "SMTP TLS check passed") if code == 220 else (Status.UNKNOWN, "SMTP refused")
    status, reason = classify(code, body, location, options["patterns"],
                              options["domestic"], options["country"])
    evidence["reachable"] = status != Status.FILTERED
    evidence.pop("location", None)
    if status == Status.OK and 300 <= code < 400 and location:
        target = urlsplit(urljoin(url, location))
        permitted = (target.scheme == parsed.scheme and target.port == parsed.port
                     and target.hostname in (parsed.hostname, "www." + parsed.hostname)
                     and target.username is None)
        evidence["redirect_host"] = target.hostname
        if permitted and redirects:
            follow = {}
            evidence["redirect"] = follow
            return await request(target.geturl(), follow, options, limit, redirects - 1)
    return status, reason


async def attempt(item: dict, ctx, seconds: float = ATTEMPT_SECONDS) -> dict:
    start = monotonic()
    evidence = {}
    options = dict(patterns=ctx.config["patterns"], country=ctx.server.country,
                   domestic=item["domestic"], resolve=ctx.resolve, doh=ctx.doh,
                   exchange=ctx.exchange)

    async def run() -> tuple[Status, str]:
        status, reason = await request(item["url"], evidence, options, BODY_LIMIT)
        codes = item.get("expected_codes")
        if codes:
            identity = evidence
            while identity.get("code") not in codes and "redirect" in identity:
                identity = identity["redirect"]
            evidence["identity_match"] = identity.get("code") in codes
            if urlsplit(item["url"]).path == "/v2/" and identity.get("code") == 401:
                evidence["identity_match"] &= identity.get("auth_challenge", False)
        if status == Status.OK and "download_url" in item:
            download = {}
            evidence["download"] = download
            status, reason = await request(item["download_url"], download, options, DOWNLOAD_LIMIT)
            final = download
            while "redirect" in final:
                final = final["redirect"]
            if status == Status.OK and (final.get("code") not in (200, 206) or not final.get("bytes")):
                return Status.UNKNOWN, "Download returned no usable data"
        return status, reason

    try:
        status, reason = await asyncio.wait_for(run(), seconds)
    except asyncio.TimeoutError as exc:
        record_error(evidence, exc)
        status, reason = Status.UNKNOWN, "Attempt reached its time limit"
    elapsed = monotonic() - start
    if status == Status.OK and elapsed > item.get("slow_seconds", 3):
        status, reason = Status.SLOW, f"{reason}, above slow limit"
    leaf = evidence.get("download", evidence)
    while "redirect" in leaf:
        leaf = leaf["redirect"]
    evidence.update(status=status, reason=reason, ms=round(elapsed * 1000))
    if status not in SUCCESS:
        evidence["failure_stage"] = leaf.get("stage", "DNS")
    return evidence


async def check(item: dict, ctx) -> tuple[Status, list[dict]]:
    if ctx.cancel.is_set():
        raise asyncio.CancelledError
    first = await attempt(item, ctx)
    attempts = [first]
    if first["status"] in SUCCESS:
        return first["status"], attempts
    for _ in range(2):
        if ctx.cancel.is_set():
            raise asyncio.CancelledError
        attempts.append(await attempt(item, ctx))
    outcomes = {(e["status"], e.get("failure_stage"), e["reason"]) for e in attempts}
    return (first["status"] if len(outcomes) == 1 else Status.UNSTABLE), attempts
