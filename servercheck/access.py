import asyncio
import json
import socket
import ssl
from time import monotonic
from urllib.parse import urlsplit, urlencode

from .detect import non_public
from .dns import resolve

TLS = ssl.create_default_context()


async def smtp_reply(reader=None, sock=None):
    for _ in range(50):
        if reader:
            line = await reader.readline()
        else:
            line = b""
            while len(line) < 1024 and not line.endswith(b"\n"):
                byte = await asyncio.get_running_loop().sock_recv(sock, 1)
                if not byte:
                    raise EOFError("Missing SMTP greeting")
                line += byte
        if len(line) < 4:
            raise EOFError("Missing SMTP reply")
        if line[3:4] != b"-":
            return int(line[:3])
    raise ValueError("Too many SMTP lines")


async def http(reader, writer, url, evidence, limit, download=False, *, method="GET", headers_out=None, budget=None):
    target = url.path or "/"
    if url.query:
        target += "?" + url.query
    request = (f"{method} {target} HTTP/1.1\r\nHost: {url.netloc}\r\n"
               "User-Agent: ServerCheck/1\r\nConnection: close\r\n")
    request += "".join(f"{key}: {value}\r\n" for key, value in (headers_out or {}).items()) + "\r\n"
    writer.write(request.encode("ascii"))
    await writer.drain()
    status = await reader.readline()
    if not status.startswith(b"HTTP/"):
        raise EOFError("Missing HTTP status")
    if len(status.split()) < 2 or not status.split()[1].isdigit():
        raise ValueError("Invalid HTTP status")
    code = int(status.split()[1])
    if not 100 <= code <= 599:
        raise ValueError("Invalid HTTP response code")
    headers = {}
    for _ in range(100):
        line = await reader.readline()
        if line == b"\r\n":
            break
        key, value = line.decode("latin1").split(":", 1)
        headers[key.lower()] = value.strip()
    else:
        raise ValueError("Too many headers")
    evidence.update(code=code, reachable=True)
    if method == "HEAD" or headers_out is not None:
        evidence["headers"] = headers
    if "www-authenticate" in headers:
        evidence["auth_challenge"] = True
    if headers.get("location") and headers_out is None:
        evidence["location"] = headers["location"]
    evidence["stage"] = "download"
    if download and (code not in (200, 206) or
                     "text/html" in headers.get("content-type", "").lower()):
        raise ValueError(f"Unexpected download response (HTTP {code})")
    if download:
        evidence["bytes"] = 0
    body = bytearray()

    async def receive(size, exact=True):
        while size:
            length = min(size, 65536)
            part = (await budget.read(reader, length) if budget else await reader.read(length))
            if budget and budget.done.is_set() and not part:
                break
            if not part:
                if exact:
                    raise EOFError("Incomplete HTTP body")
                break
            size -= len(part)
            if download:
                evidence["bytes"] += len(part)
            else:
                body.extend(part)

    def remaining():
        if budget and budget.done.is_set():
            return 0
        return limit - (evidence["bytes"] if download else len(body))

    if method != "HEAD" and evidence["code"] not in (204, 304):
        if headers.get("transfer-encoding", "").lower() == "chunked":
            while remaining():
                size = int((await reader.readline()).split(b";")[0], 16)
                if size == 0:
                    break
                if size < 0:
                    raise ValueError("Invalid chunk")
                await receive(min(remaining(), size))
                if remaining():
                    await reader.readexactly(2)
        elif "content-length" in headers:
            size = int(headers["content-length"])
            if size < 0:
                raise ValueError("Invalid content length")
            await receive(min(remaining(), size))
        else:
            await receive(remaining(), exact=False)
    if not download:
        evidence["bytes"] = len(body)
    evidence["stage"] = "HTTP"
    return body.decode("utf8", "replace"), headers.get("location", "")


async def exchange(url, ips, port, ev, limit, use_sni=True, download=False, **http_options):
    ev["stage"] = "TCP"
    loop = asyncio.get_running_loop()
    async def connect():
        for ip in ips:
            ev["ip"] = ip
            sock = socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET)
            sock.setblocking(False)
            try:
                await loop.sock_connect(sock, (ip, port))
                return sock
            except BaseException as exc:
                sock.close()
                if not isinstance(exc, OSError) or ip == ips[-1]:
                    raise

    if not ips:
        raise ValueError("No addresses to connect to")
    start = monotonic()
    try:
        sock = await asyncio.wait_for(connect(), 5)
    finally:
        ev["tcp_ms"] = round((monotonic() - start) * 1000)
    writer = None
    try:
        if url.scheme == "smtp":
            ev["stage"] = "SMTP"
            if await smtp_reply(sock=sock) != 220:
                raise ValueError("SMTP greeting refused")
            await loop.sock_sendall(sock, b"EHLO [127.0.0.1]\r\n")
            if await smtp_reply(sock=sock) != 250:
                raise ValueError("EHLO refused")
            await loop.sock_sendall(sock, b"STARTTLS\r\n")
            if await smtp_reply(sock=sock) != 220:
                raise ValueError("STARTTLS refused")
        options = {}
        if url.scheme in ("https", "smtps", "smtp"):
            ev["stage"] = "TLS"
            if use_sni:
                options = dict(ssl=TLS, server_hostname=url.hostname)
            else:
                # Diagnostic handshake only. Send no HTTP without host verification.
                options = dict(ssl=ssl._create_unverified_context(), server_hostname="")

        start = monotonic()
        try:
            reader, writer = await asyncio.open_connection(sock=sock, **options)
        finally:
            if options:
                ev["tls_ms"] = round((monotonic() - start) * 1000)
        if not use_sni:
            return "", ""
        if url.scheme in ("smtp", "smtps"):
            ev["stage"] = "SMTP"
            ev["code"] = 220 if url.scheme == "smtp" else await smtp_reply(reader)
            return "", ""
        ev["stage"] = "HTTP"
        return await http(reader, writer, url, ev, limit, download=download, **http_options)
    finally:
        if writer:
            writer.close()
        else:
            sock.close()


async def doh(host):
    url = urlsplit("https://dns.google/resolve?" + urlencode({"name": host, "type": "A"}))
    ips = await resolve(url.hostname, 443)
    if not ips or any(map(non_public, ips)):
        raise ValueError("DoH resolver blocked")
    ev = {}
    body, _ = await exchange(url, ips, 443, ev, 16384)
    if ev["code"] != 200:
        raise ValueError(f"DoH HTTP {ev['code']}")
    data = json.loads(body)
    return [a["data"] for a in data.get("Answer", []) if a["type"] == 1]

