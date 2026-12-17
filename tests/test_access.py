import asyncio
from pathlib import Path
import socket
import ssl
from unittest.mock import AsyncMock

import pytest

from servercheck.availability import DOWNLOAD_LIMIT, attempt, check
from servercheck.config import load_patterns
from servercheck.detect import classify
from servercheck.model import ServerInfo, Status
from servercheck.registry import Context

ITEM = {"name": "example", "url": "https://example.com", "domestic": False, "critical": False}


@pytest.mark.parametrize("code,body,location,status", [
    (451, "", "", Status.SANCTIONED),
    (403, "Due to sanctions", "", Status.SANCTIONED),
    (200, "Access denied due to sanctions", "", Status.SANCTIONED),
    (403, "Not available in your country", "", Status.SANCTIONED),
    (403, "Forbidden", "", Status.OK),
    (404, "", "", Status.OK),
    (401, "", "", Status.OK),
    (503, "Due to sanctions", "", Status.UNKNOWN),
    (302, "", "http://10.10.34.12/block", Status.FILTERED),
    (307, "", "//peyvandha.ir/", Status.FILTERED),
    (302, "", "https://example.com/10.10.34.1", Status.OK),
])
def test_classification(code, body, location, status):
    assert classify(code, body, location, load_patterns())[0] == status


@pytest.mark.parametrize("domestic,country,status", [
    (True, None, Status.OK),
    (True, "IR", Status.OK),
    (False, "DE", Status.OK),
    (True, "DE", Status.GEO_BLOCKED),
])
def test_geo_requires_country_and_explicit_rejection(domestic, country, status):
    actual, _ = classify(403, "Only available in Iran", "", load_patterns(), domestic, country)
    assert actual == status


@pytest.fixture
def ctx():
    return Context(
        log=lambda *args: None, progress=lambda *args: None, cancel=asyncio.Event(),
        config={"patterns": load_patterns()}, tmpdir=Path("."), is_root=False,
        server=ServerInfo(), slots=asyncio.Semaphore(16),
        resolve=AsyncMock(return_value=["1.1.1.1"]), doh=AsyncMock(return_value=["8.8.8.8"]),
        exchange=AsyncMock(),
    )


def responses(*codes):
    sequence = iter(codes)

    async def fake(url, ips, port, evidence, limit):
        evidence.update(stage="HTTP", code=next(sequence), bytes=10)
        return "", ""
    return fake


def test_expected_code_only_confirms_identity(ctx):
    ctx.exchange.side_effect = responses(403)
    status, evidence = asyncio.run(check(dict(ITEM, expected_codes=[200]), ctx))
    assert status == Status.OK
    assert evidence[0]["reachable"]
    assert not evidence[0]["identity_match"]
    assert len(evidence) == 1


def test_slow_success_stops_early(ctx, monkeypatch):
    import servercheck.availability as availability
    times = iter((100, 100, 100, 100, 100, 104))
    monkeypatch.setattr(availability, "monotonic", lambda: next(times))
    ctx.exchange.side_effect = responses(200)
    status, evidence = asyncio.run(check(ITEM, ctx))
    assert status == Status.SLOW
    assert len(evidence) == 1


@pytest.mark.parametrize("codes,status", [
    ((451, 451, 451), Status.SANCTIONED),
    ((500, 502, 503), Status.UNKNOWN),
    ((451, 200, 200), Status.UNSTABLE),
])
def test_retry_after_failure(ctx, codes, status):
    ctx.exchange.side_effect = responses(*codes)
    result, evidence = asyncio.run(check(ITEM, ctx))
    assert result == status
    assert len(evidence) == 3


@pytest.mark.parametrize("ip", ["10.10.34.255", "192.168.1.1", "100.72.1.1", "::1"])
def test_non_public_dns(ctx, ip):
    ctx.resolve.return_value = [ip]
    evidence = asyncio.run(attempt(ITEM, ctx))
    assert evidence["status"] == Status.FILTERED
    ctx.exchange.assert_not_called()


@pytest.mark.parametrize("error,status", [
    (socket.gaierror(socket.EAI_NONAME, "NXDOMAIN"), Status.FILTERED),
    (asyncio.TimeoutError(), Status.FILTERED),
    (socket.gaierror(socket.EAI_AGAIN, "Temporary resolver failure"), Status.UNKNOWN),
])
def test_dns_comparison(ctx, error, status):
    ctx.resolve.side_effect = error
    evidence = asyncio.run(attempt(ITEM, ctx))
    assert evidence["status"] == status
    if status == Status.FILTERED:
        assert "Likely DNS" in evidence["reason"]


def test_unavailable_doh_does_not_stop_exchange(ctx):
    ctx.doh.side_effect = OSError("Resolver unreachable")
    ctx.exchange.side_effect = responses(401)
    evidence = asyncio.run(attempt(ITEM, ctx))
    assert evidence["status"] == Status.OK
    assert evidence["doh_error"]


@pytest.mark.parametrize("control,status", [
    (True, Status.FILTERED), (False, Status.UNKNOWN),
])
def test_tls_reset_requires_sni_control(ctx, control, status):
    async def exchange(url, ips, port, evidence, limit, use_sni=True):
        evidence.update(stage="TLS", ip=ips[0])
        if use_sni or not control:
            raise ssl.SSLEOFError("Reset")
        return "", ""
    ctx.exchange.side_effect = exchange
    evidence = asyncio.run(attempt(ITEM, ctx))
    assert evidence["status"] == status
    assert "without_sni" in evidence


@pytest.mark.parametrize("error", [ConnectionResetError(), asyncio.TimeoutError()])
def test_tcp_failure_is_ambiguous(ctx, error):
    ctx.exchange.side_effect = error
    evidence = asyncio.run(attempt(ITEM, ctx))
    assert evidence["status"] == Status.UNKNOWN
    assert evidence["stage"] == "TCP"


def test_download_is_bounded_and_checks_response(ctx):
    ctx.exchange.side_effect = responses(200, 451)
    evidence = asyncio.run(attempt(dict(ITEM, download_url="https://example.com/file"), ctx))
    assert evidence["status"] == Status.SANCTIONED
    assert evidence["download"]["code"] == 451
    assert ctx.exchange.call_args.args[-1] == DOWNLOAD_LIMIT


def test_redirect_denial(ctx):
    async def exchange(url, ips, port, evidence, limit):
        evidence["stage"] = "HTTP"
        if url.hostname == "example.com":
            evidence["code"] = 301
            return "", "https://www.example.com/"
        evidence["code"] = 403
        return "Due to sanctions", ""
    ctx.exchange.side_effect = exchange
    evidence = asyncio.run(attempt(ITEM, ctx))
    assert evidence["status"] == Status.SANCTIONED
    assert evidence["redirect"]["code"] == 403
