import asyncio
import hashlib
import json
import socket
import struct
from types import SimpleNamespace
from time import monotonic
from urllib.parse import parse_qs, urlsplit

import pytest

from servercheck import dns_quality, docker_registry, docker_runtime, firewall, iran_reach, throttle, time_sync
from servercheck.avail_tests import build_registry
from servercheck.config import load_thresholds
from servercheck.model import ServerInfo, Status


def context(**overrides):
    return SimpleNamespace(**{
        "progress": lambda *_: None, "cancel": asyncio.Event(),
        "config": {"thresholds": load_thresholds()}, "is_root": False,
        "server": ServerInfo(), **overrides,
    })


def test_p3_registry_has_all_entries_and_disclosure():
    registry = build_registry({})
    assert {test.id for test in registry.values() if test.run.__module__.rsplit(".", 1)[-1] in {
        "dns_quality", "time_sync", "traceroute", "firewall", "docker_registry",
        "docker_runtime", "iran_reach", "throttle",
    }} == {"dns.quality", "time.sync", "net.traceroute", "fw.prereq", "docker.registry",
           "docker.runtime", "iran.reach", "net.throttle"}
    assert registry["fw.prereq"].needs_root
    assert not registry["docker.runtime"].needs_root
    assert "public IP" in registry["iran.reach"].discloses


def dns_response(query, flags, *addresses):
    header = query[:2] + struct.pack("!HHHHH", flags, 1, len(addresses), 0, 0)
    records = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
                       for ip in addresses)
    return header + query[12:] + records


def test_dns_packets():
    query = dns_quality.query_packet("one.one.one.one")
    packet = dns_response(query, 0x8180, "1.0.0.1", "1.1.1.1")
    code, answers = dns_quality.parse_response(packet, query)
    assert dns_quality.integrity("one.one.one.one", code, answers) is False
    assert dns_quality.integrity("dns.google", code, answers) is True
    nxdomain = dns_quality.query_packet("example.invalid")
    assert dns_quality.parse_response(dns_response(nxdomain, 0x8183), nxdomain) == (3, set())
    assert dns_quality.integrity("example.invalid", 0, set()) is True
    with pytest.raises(ValueError, match="transaction"):
        dns_quality.parse_response(bytes([query[0] ^ 1]) + packet[1:], query)


def test_dns_udp_truncation_uses_tcp(monkeypatch):
    async def run():
        sent = []
        loop = asyncio.get_running_loop()

        async def connect(*args):
            return None

        async def send(sock, data):
            sent.append(data)

        async def receive(sock, size):
            return dns_response(sent[0], 0x8380)

        async def open_tcp(ip, port):
            answer = dns_response(sent[0], 0x8180, "8.8.8.8", "8.8.4.4")
            reader = asyncio.StreamReader()
            reader.feed_data(struct.pack("!H", len(answer)) + answer)

            class Writer:
                def write(self, query):
                    assert query[2:] == sent[0]

                async def drain(self):
                    pass

                def close(self):
                    pass

            return reader, Writer()

        monkeypatch.setattr(loop, "sock_connect", connect)
        monkeypatch.setattr(loop, "sock_sendall", send)
        monkeypatch.setattr(loop, "sock_recv", receive)
        monkeypatch.setattr(asyncio, "open_connection", open_tcp)
        evidence = {}
        assert await dns_quality.wire_query("8.8.8.8", "dns.google", evidence) == (
            0, {"8.8.8.8", "8.8.4.4"})
        assert evidence == {"udp": "reply", "transport": "TCP"}

    asyncio.run(run())


def test_ntp_sample_validates_origin_and_computes_offset():
    before = 1700000000.0
    sent, received, transmitted = [time_sync.timestamp(time_sync.EPOCH + before + delta)
                                   for delta in (0, 0.05, 0.06)]
    response = b"\x24\x02" + bytes(22) + sent + received + transmitted
    sample = time_sync.ntp_sample(response, sent, before, before + 0.08)
    assert sample["offset_ms"] == pytest.approx(15, abs=0.001)
    assert sample["rtt_ms"] == pytest.approx(70, abs=0.001)
    with pytest.raises(ValueError, match="Invalid"):
        time_sync.ntp_sample(response, bytes(8), before, before + 0.08)


NODES = {"ir1.node.check-host.net": {"location": ["ir", "Iran", "Tehran"]},
         "de1.node.check-host.net": {"location": ["de", "Germany", "Berlin"]},
         "nl1.node.check-host.net": {"location": ["nl", "Netherlands", "Amsterdam"]}}


@pytest.mark.parametrize(("iran", "control", "api_code", "expected", "text"), [
    (True, True, 200, Status.OK, "Reachable from Iran and control"),
    (False, True, 200, Status.FILTERED, "IP/port likely blocked from Iran"),
    (False, False, 200, Status.UNKNOWN, "Both groups failed"),
    (True, False, 200, Status.UNKNOWN, "Control reachability was unconfirmed"),
    (None, True, 200, Status.UNKNOWN, "Insufficient completed probes"),
    (False, True, 503, Status.UNKNOWN, "Check-Host API HTTP 503"),
    (False, True, 429, Status.UNKNOWN, "rate limited"),
])
def test_mocked_check_host(monkeypatch, iran, control, api_code, expected, text):
    async def request(ctx, url, row, limit, timeout, **options):
        row["code"] = api_code
        if api_code != 200:
            return "", ""
        path = urlsplit(url).path
        if path == "/nodes/hosts":
            payload = {"nodes": NODES}
        elif path.startswith("/check-result/"):
            kind = path.rsplit("-", 1)[-1]
            successes = {"ping": [[["OK", 0.02]]], "tcp": [{"time": 0.02, "address": "8.8.8.8"}],
                         "http": [[1, 0.02, "OK", "200"]]}
            failures = {"ping": [[["TIMEOUT", 3]]], "tcp": [{"error": "Connection timed out"}],
                        "http": [[0, 0.02, "Connection timed out", None]]}
            payload = {node: (None if flag is None else (successes if flag else failures)[kind])
                       for node, flag in zip(NODES, (iran, control, control))}
        else:
            assert options["headers_out"]["Accept"] == "application/json"
            params = parse_qs(urlsplit(url).query)
            assert params["node"] == list(NODES)
            payload = {"request_id": "mock-" + path.rsplit("-", 1)[-1],
                       "nodes": {n: d["location"] for n, d in NODES.items()}}
        return json.dumps(payload), ""

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def no_binds(*args):
        yield

    monkeypatch.setattr(iran_reach, "request", request)
    monkeypatch.setattr(iran_reach, "listeners", no_binds)
    tick = 0

    def clock():
        return tick

    async def advance(delta):
        nonlocal tick
        tick += delta

    monkeypatch.setattr(iran_reach, "monotonic", clock)
    monkeypatch.setattr(iran_reach.asyncio, "sleep", advance)
    rows = asyncio.run(iran_reach.reach(context(server=ServerInfo(ipv4="8.8.8.8", country="US"))))
    assert {row.status for row in rows} == {expected}
    assert all(text in row.summary and "indication, not proof" in row.summary for row in rows)
    if api_code == 200:
        assert len(rows) == 4
        assert all("Tehran" in row.summary and "80/443 were not tested" in row.summary for row in rows)


def test_listener_cleanup_after_cancel_and_expiry():
    async def run():
        records = []
        ready = asyncio.Event()

        async def worker():
            async with iran_reach.listeners("127.0.0.1", (0, 0), records):
                ready.set()
                await asyncio.Future()

        original = asyncio.start_server
        servers = []

        async def track(*args):
            server = await original(*args)
            servers.append(server)
            return server

        from unittest.mock import patch

        with patch.object(asyncio, "start_server", track):
            task = asyncio.create_task(worker())
            await ready.wait()
            assert len(servers) == 2 and all(server.is_serving() for server in servers)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 1)
            assert all(not server.is_serving() for server in servers)
            async with iran_reach.listeners("127.0.0.1", (0, 0), [], lifetime=0.01):
                await asyncio.sleep(0.04)
                assert all(not server.is_serving() for server in servers)

    asyncio.run(run())


def test_firewall_command_outputs():
    observations = [
        {"tool": "iptables", "output": "iptables v1.8.9 (nf_tables)", "exit_code": 0},
        {"tool": "iptables", "output": "-P FORWARD DROP\n-N DOCKER\n-N DOCKER-USER", "exit_code": 0},
        {"tool": "iptables-legacy-save", "output": ":FORWARD ACCEPT [0:0]\n-A FORWARD -j DROP", "exit_code": 0},
        {"tool": "nft", "output": "chain ufw-user-input {\nchain ufw-user-output {\nchain ufw-user-forward {",
         "exit_code": 0},
        {"tool": "systemctl", "output": "ActiveState=inactive", "exit_code": 0},
    ]
    state = firewall.firewall_state(observations)
    assert state == {"iptables_backend": "nft", "backend_mismatch": True, "forward_policy": "DROP",
                     "docker_chains": ["DOCKER", "DOCKER-USER"], "ufw_active": True,
                     "firewalld_active": False}


def test_registry_token_index_config_and_range(monkeypatch):
    config = json.dumps({"os": "linux", "architecture": "amd64"})
    digest = lambda body: "sha256:" + hashlib.sha256(body.encode()).hexdigest()
    layer = "sha256:" + "a" * 64
    child = json.dumps({"config": {"digest": digest(config)},
                        "layers": [{"digest": layer, "size": 2_000_000}]})
    index = json.dumps({"manifests": [{"digest": digest(child),
                                       "platform": {"os": "linux", "architecture": "amd64"}}]})
    calls = []

    async def request(ctx, url, row, limit, timeout, **opts):
        headers = opts.get("headers_out", {})
        calls.append(urlsplit(url).hostname)
        row["code"] = 200
        if "token.example" in url:
            assert parse_qs(urlsplit(url).query)["scope"] == ["repository:org/image:pull"]
            return '{"token":"a-token"}', ""
        if "cdn.example" in url:
            assert "Authorization" not in headers
            assert headers["Range"] == "bytes=0-999999"
            assert limit == 1_000_000
            row.update(code=206, bytes=limit, headers={"content-range": "bytes 0-999999/2000000"})
            return "", ""
        if "Authorization" not in headers:
            row.update(code=401, headers={
                "www-authenticate": 'Bearer realm="https://token.example/token",service="registry.example"'})
            return "", ""
        assert headers["Authorization"] == "Bearer a-token"
        if url.endswith("/latest"):
            return index, ""
        if url.endswith(digest(child)):
            return child, ""
        if url.endswith(digest(config)):
            return config, ""
        assert url.endswith(layer)
        row.update(code=307, location="https://cdn.example/blob?secret=example")
        return "", row["location"]

    monkeypatch.setattr(docker_registry, "request", request)
    row = {"requests": []}
    asyncio.run(docker_registry.pull(context(), {"registry": "registry.example",
                                                  "repository": "org/image", "reference": "latest"}, row))
    assert calls.count("token.example") == 1
    assert row["host"] == "cdn.example" and row["range_honored"]
    assert row["platform"] == "linux/amd64"
    assert "secret" not in str(row)


def test_throttle_samples_and_shared_payload_cap():
    samples = [{"seconds": 1, "mbps": 40 if second < 5 else 10} for second in range(30)]
    summary = throttle.sample_metrics(samples, 50_000_000, 30)
    assert summary["throttle_ratio"] == 0.25
    assert summary["min_mbps"] == 10 and summary["max_mbps"] == 40
    assert summary["average_mbps"] == pytest.approx(13.33333)

    async def run():
        budget = throttle.Budget(101, monotonic())

        class Source:
            async def read(self, size):
                await asyncio.sleep(0)
                return b"a" * size

        sizes = await asyncio.gather(*(budget.read(Source(), 40) for _ in range(4)))
        assert sum(map(len, sizes)) == 101 == sum(budget.bins)
        assert budget.done.is_set()

    asyncio.run(run())


def test_docker_runtime_cancellation_cleans_only_owned_resources(monkeypatch):
    commands = []

    async def run():
        started = asyncio.Event()

        async def command(binary, *args, **kwargs):
            commands.append(args)
            if args[0] == "run":
                started.set()
                await asyncio.Future()
            return 0, "sha256:existing"

        monkeypatch.setattr(docker_runtime, "command", command)
        monkeypatch.setattr(docker_runtime.shutil, "which", lambda name: "/usr/bin/docker")
        task = asyncio.create_task(docker_runtime.runtime(context()))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 1)

    asyncio.run(run())
    assert commands[-2][:2] == ("rm", "-f")
    assert commands[-1][:2] == ("network", "rm")
    assert commands[-2][-1] == commands[-1][-1]
    assert not any(args[:2] == ("image", "rm") for args in commands)


def test_clock_uses_three_https_dates_when_ntp_unavailable(monkeypatch):
    calls = []

    async def no_ntp(ctx, host, row):
        raise OSError("UDP/123 unavailable")

    async def date(ctx, url, row, limit, timeout, **options):
        assert options["method"] == "HEAD"
        calls.append(url)
        row["headers"] = {"date": "Tue, 14 Nov 2023 22:13:20 GMT"}

    async def local():
        return [{"tool": "chronyc", "output": "Leap status : Normal"}]

    monkeypatch.setattr(time_sync, "ntp", no_ntp)
    monkeypatch.setattr(time_sync, "request", date)
    monkeypatch.setattr(time_sync, "local_state", local)
    monkeypatch.setattr(time_sync, "time", lambda: 1700000000)
    row = asyncio.run(time_sync.sync(context()))[0]
    assert len(set(calls)) == 3 and row.status == Status.OK
    assert row.metrics["method"] == "HTTPS Date (+-1 s precision)"
    assert "ntp_offset_ms" not in row.metrics
    assert row.metrics["local_sync"][0]["tool"] == "chronyc"


def test_firewall_prereqs_without_docker(monkeypatch, tmp_path):
    proc = tmp_path / "proc"
    sys = tmp_path / "sys"
    for path, data in {
        "sys/net/ipv4/ip_forward": "1",
        "sys/net/netfilter/nf_conntrack_count": "600",
        "sys/net/netfilter/nf_conntrack_max": "2048",
    }.items():
        file = proc / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(data)
    (sys / "module/br_netfilter").mkdir(parents=True)

    async def inspect(name, *args, lock_path=None):
        if name == "iptables":
            output = "iptables v1.8.9 (nf_tables)" if args == ("--version",) else "-P FORWARD ACCEPT"
            return {"tool": name, "output": output, "exit_code": 0}
        return {"tool": name, "reason": "not installed"}

    monkeypatch.setattr(firewall, "inspect_command", inspect)
    ctx = context(config={"proc_root": proc, "sys_root": sys})
    ctx.tmpdir = tmp_path
    ctx.log = lambda *_: None
    row = asyncio.run(firewall.prereq(ctx))[0]
    assert row.status == Status.OK and row.metrics["ready"]
    assert row.metrics["conntrack_count"] == 600 and row.metrics["conntrack_max"] == 2048
    assert row.metrics["docker_chains"] == []


def test_registry_reports_cdn_host_on_blob_failure(monkeypatch):
    async def fail(ctx, image, row):
        row.update(stage="layer blob", host="cdn.example")
        raise OSError("TLS connection failed")

    monkeypatch.setattr(docker_registry, "pull", fail)
    row = asyncio.run(docker_registry.registry(context()))[0]
    assert row.status == Status.UNKNOWN
    assert all(entry["cdn_failure"] == "cdn.example" for entry in row.evidence)
    assert "CDN failures: cdn.example" in row.summary
