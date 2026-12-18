"""Bounded HTTP calls for P3, using the existing async HTTP transport."""
import asyncio
from urllib.parse import urlsplit

from .detect import non_public


async def request(ctx, url, evidence, limit, timeout, *, ips=None, **options):
    parts = urlsplit(url)
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or parts.username is not None or any(c.isspace() for c in url)):
        raise ValueError("Invalid HTTP URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)

    async def run():
        addresses = ips if ips is not None else await ctx.resolve(parts.hostname, port)
        addresses = [ip for ip in addresses if not non_public(ip)]
        if not addresses:
            raise OSError("No public address")
        return await ctx.exchange(parts, sorted(addresses, key=lambda ip: ":" in ip),
                                  port, evidence, limit, **options)

    return await asyncio.wait_for(run(), timeout)
