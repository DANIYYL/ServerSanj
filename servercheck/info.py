"""Unprivileged system snapshots."""
import asyncio
from collections import defaultdict
from ipaddress import ip_address
import json
import os
from pathlib import Path
import shutil
import socket
from time import monotonic
from urllib.parse import urlsplit

from .dns import system_lookup
from .linux import ETC, PROC, SYS, cpu_delta, cpu_times, default_routes, fields
from .linux import interface_addresses, mounts, read, storage
from .measure import checkpoint, command, result
from .model import Status
from .registry import Context


def roots(ctx: Context) -> tuple[Path, Path, Path]:
    return tuple(Path(ctx.config.get(key, default)) for key, default in
                 (("proc_root", PROC), ("sys_root", SYS), ("etc_root", ETC)))


async def system(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Reading system information")
    proc, sys, etc = roots(ctx)
    release = dict(line.split("=", 1) for line in read(etc / "os-release").splitlines()
                   if "=" in line and not line.startswith("#"))
    virt = ""
    detect = shutil.which("systemd-detect-virt")
    if detect:
        try:
            _, virt = await command(detect, timeout=0.7)
        except asyncio.TimeoutError:
            pass
    if not virt.strip():
        dmi = " ".join(read(sys / "class/dmi/id" / f) for f in ("sys_vendor", "product_name"))
        for name in ("kvm", "qemu", "virtualbox", "vmware", "microsoft corporation",
                     "xen", "amazon ec2", "google compute engine"):
            if name in dmi.lower():
                virt = name
                break
        if not virt:
            flags = fields(read(proc / "cpuinfo").split("\n\n", 1)[0]).get("flags", "").split()
            virt = "hypervisor (type unknown)" if "hypervisor" in flags else "unknown"
    uptime = read(proc / "uptime").split()
    load = read(proc / "loadavg").split()[:3]
    os_name = release.get("PRETTY_NAME", os.uname().sysname).strip('"')
    kernel = read(proc / "sys/kernel/osrelease") or os.uname().release
    metrics = dict(os=os_name, kernel=kernel, hostname=socket.gethostname(),
                   uptime_s=float(uptime[0]) if uptime else None, load=list(map(float, load)),
                   virtualization=virt.strip())
    return result(ctx, "info.system", start, f"{os_name} | {kernel} | {virt.strip()}", metrics,
                  [{"source": "os-release, kernel, uptime, loadavg, virtualization detection"}])


def cpu_snapshot(proc: Path, sys: Path) -> dict:
    cpus = [fields(block) for block in read(proc / "cpuinfo").split("\n\n") if block]
    first = cpus[0] if cpus else {}
    packages = {cpu["physical id"] for cpu in cpus if "physical id" in cpu}
    cores = {(cpu.get("physical id"), cpu["core id"]) for cpu in cpus if "core id" in cpu}
    flags = set(first.get("flags", first.get("Features", "")).split())
    cache = []
    for path in sorted((sys / "devices/system/cpu/cpu0/cache").glob("index*")):
        cache.append({name: read(path / name) for name in ("level", "type", "size")})
    if not cache and first.get("cache size"):
        cache.append({"size": first["cache size"]})
    return dict(model=first.get("model name", first.get("Processor", "Unknown CPU")),
                sockets=len(packages) or None, cores=len(cores) or None, threads=len(cpus),
                mhz=[float(cpu["cpu MHz"]) for cpu in cpus if "cpu MHz" in cpu],
                caches=cache, flags=sorted(flags),
                features={flag: flag in flags for flag in ("aes", "avx2", "sha_ni", "vmx", "svm")})


async def cpu(ctx: Context):
    start = monotonic()
    proc, sys, _ = roots(ctx)
    metrics = cpu_snapshot(proc, sys)
    checkpoint(ctx, 0, "Sampling CPU usage for one second")
    before = cpu_times(proc)
    for _ in range(2):
        await asyncio.sleep(0.5)
        checkpoint(ctx, (monotonic() - start) / 1.1, "Sampling CPU usage")
    metrics.update(cpu_delta(before, cpu_times(proc)))
    usage = metrics["usage_pct"]
    label = f" | {usage:.1f}% busy" if usage is not None else ""
    return result(ctx, "info.cpu", start, f"{metrics['model']} | {metrics['threads']} threads{label}",
                  metrics, [{"source": "/proc/cpuinfo, /proc/stat, sysfs cache topology"}])


def memory_snapshot(text: str) -> dict:
    values = {k: int(v.split()[0]) * 1024 for k, v in fields(text).items()
              if v.endswith(" kB")}
    total, free = values["MemTotal"], values["MemFree"]
    cache = max(0, values.get("Cached", 0) + values.get("SReclaimable", 0) - values.get("Shmem", 0))
    available = values.get("MemAvailable", min(total, free + cache + values.get("Buffers", 0)))
    swap = values.get("SwapTotal", 0)
    return dict(total_bytes=total, free_bytes=free, available_bytes=available,
                used_bytes=total - available, cache_bytes=max(0, cache), swap_total_bytes=swap,
                swap_used_bytes=swap - values.get("SwapFree", 0))


async def memory(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Reading memory counters")
    metrics = memory_snapshot(read(roots(ctx)[0] / "meminfo"))
    return result(ctx, "info.memory", start,
                  f"{metrics['total_bytes'] / 2**30:.2f} GiB RAM, "
                  f"{metrics['available_bytes'] / 2**30:.2f} GiB available", metrics,
                  [{"source": "/proc/meminfo"}])


async def disks(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Reading devices and mounted filesystems")
    proc, sys, _ = roots(ctx)
    rows, evidence = [], []
    for index, row in enumerate(mounts(proc)):
        if index % 16 == 0:
            await asyncio.sleep(0)
            checkpoint(ctx, 0.5, "Reading mounted filesystems")
        try:
            mount = row["mount"]
            stat = await asyncio.wait_for(system_lookup(lambda path=mount: os.statvfs(path)), 0.35)
        except (OSError, asyncio.TimeoutError) as exc:
            evidence.append({"mount": row["mount"], "error": str(exc) or type(exc).__name__})
        else:
            used = stat.f_blocks - stat.f_bfree
            if not stat.f_blocks:
                continue  # Virtual control mounts have no block capacity.
            usable = used + stat.f_bavail
            row.update(total_bytes=stat.f_blocks * stat.f_frsize, used_bytes=used * stat.f_frsize,
                       free_bytes=stat.f_bavail * stat.f_frsize,
                       used_pct=100 * used / usable if usable else None,
                       inodes_total=stat.f_files, inodes_used=stat.f_files - stat.f_ffree,
                       inodes_used_pct=100 * (1 - stat.f_ffree / stat.f_files)
                       if stat.f_files else None)
        row.update(storage(sys, row["device_id"]))
        rows.append(row)
    mounted = {row["device_id"] for row in rows}
    devices = []
    for path in sorted((sys / "class/block").glob("*")):
        size = read(path / "size")
        if size and int(size):
            dev = read(path / "dev")
            devices.append(dict(device=path.name, size_bytes=int(size) * 512,
                                mounted=dev in mounted, **storage(sys, dev)))
    evidence.insert(0, {"source": "/proc/self/mountinfo, statvfs, sysfs block topology"})
    return result(ctx, "info.disks", start, f"{len(devices)} block devices, {len(rows)} mounts",
                  dict(devices=devices, mounts=rows), evidence)


async def network(ctx: Context):
    start = monotonic()
    checkpoint(ctx, 0, "Reading interface and route counters")
    proc, sys, etc = roots(ctx)
    evidence = [{"source": "sysfs, kernel address dump, /proc/net and resolv.conf"}]
    try:
        addresses = interface_addresses()
    except OSError as exc:
        addresses = {}
        evidence.append({"error": str(exc)})
    ipv6 = defaultdict(list)
    for line in read(proc / "net/if_inet6").splitlines():
        addr, _, prefix, _, _, nic = line.split()
        ipv6[nic].append(f"{ip_address(bytes.fromhex(addr))}/{int(prefix, 16)}")
    counters = {}
    for line in read(proc / "net/dev").splitlines()[2:]:
        nic, _, values = line.rpartition(":")
        columns = values.split()
        counters[nic.strip()] = [int(columns[i]) for i in (0, 8)]
    interfaces = []
    for path in sorted((sys / "class/net").glob("*")):
        ifindex = read(path / "ifindex")
        ips = addresses.get(int(ifindex), []) if ifindex else []
        speed = read(path / "speed")
        mtu = read(path / "mtu")
        driver = path / "device/driver"
        rx, tx = counters.get(path.name, (None, None))
        interfaces.append(dict(name=path.name, state=read(path / "operstate"), mac=read(path / "address"),
                               ipv4=[ip for ip in ips if ":" not in ip], ipv6=ipv6[path.name],
                               mtu=int(mtu) if mtu else None,
                               speed_mbps=int(speed) if speed and int(speed) >= 0 else None,
                               driver=driver.resolve().name if driver.is_symlink() else None,
                               rx_bytes=rx, tx_bytes=tx))
        await asyncio.sleep(0)
        if ctx.cancel.is_set():
            raise asyncio.CancelledError
    nameservers = [line.split()[1] for line in read(etc / "resolv.conf").splitlines()
                   if line.split()[:1] == ["nameserver"] and len(line.split()) > 1]
    routes = default_routes(proc)
    return result(ctx, "info.network", start, f"{len(interfaces)} interfaces, {len(routes)} default routes",
                  dict(interfaces=interfaces, default_routes=routes, resolvers=nameservers), evidence)


GEO_SERVICES = ("https://ipwho.is/", "https://ipinfo.io/json")
IPV6_SERVICE = "https://ipv6.icanhazip.com/"


async def fetch_ip(ctx: Context, source: str, ev: dict, family: int | None = None) -> str:
    url = urlsplit(source)
    addresses = await ctx.resolve(url.hostname, 443)
    addresses = [ip for ip in addresses if ip_address(ip).is_global
                 and (family is None or ip_address(ip).version == family)]
    addresses.sort(key=lambda ip: ":" in ip)
    body, _ = await ctx.exchange(url, addresses, 443, ev, 16384)
    if ev.get("code") != 200:
        raise ValueError(f"HTTP {ev.get('code')}")
    return body


async def public_ip(ctx: Context):
    start = monotonic()
    evidence = []
    metrics = dict(ipv4=None, ipv6=None, country=None, asn=None, organization=None)

    async def geo():
        for index, source in enumerate(GEO_SERVICES):
            ev = {"source": source}
            evidence.append(ev)
            checkpoint(ctx, index / 3, f"Looking up public IP via {urlsplit(source).hostname}")
            try:
                body = await asyncio.wait_for(fetch_ip(ctx, source, ev), 5)
                data = json.loads(body)
                ip = ip_address(data["ip"])
                if not ip.is_global or data.get("success") is False:
                    raise ValueError("Service did not return a public IP")
                country = data.get("country_code", data.get("country"))
                if not isinstance(country, str) or len(country) != 2 or not country.isascii() or not country.isalpha():
                    raise ValueError("Missing country code")
                org = data.get("org", "")
                asn, _, company = org.partition(" ")
                conn = data.get("connection", {})
                metrics.update(country=country.upper(), asn=conn.get("asn") or asn or None,
                               organization=conn.get("org") or company or None)
                metrics[f"ipv{ip.version}"] = str(ip)
                ctx.server.country = metrics["country"]
                break
            except (OSError, ValueError, KeyError, TypeError, EOFError, asyncio.TimeoutError) as exc:
                ev["error"] = str(exc) or type(exc).__name__

    async def ipv6():
        ev = {"source": IPV6_SERVICE, "family": 6}
        evidence.append(ev)
        try:
            body = await asyncio.wait_for(fetch_ip(ctx, IPV6_SERVICE, ev, 6), 5)
            ip = ip_address(body.strip())
            if ip.version != 6 or not ip.is_global:
                raise ValueError("Service did not return a public IPv6")
            metrics["ipv6"] = str(ip)
        except (OSError, ValueError, EOFError, asyncio.TimeoutError) as exc:
            ev["error"] = str(exc) or type(exc).__name__

    await asyncio.gather(geo(), ipv6())
    ctx.server.ipv4 = metrics["ipv4"]
    ctx.server.ipv6 = metrics["ipv6"]

    async def reverse(ip):
        try:
            names = await asyncio.wait_for(system_lookup(lambda: socket.gethostbyaddr(ip)), 4)
            return names[0]
        except (OSError, asyncio.TimeoutError) as exc:
            evidence.append({"ip": ip, "query": "PTR", "error": str(exc) or type(exc).__name__})
            return None

    ips = [ip for ip in (ctx.server.ipv4, ctx.server.ipv6) if ip]
    checkpoint(ctx, 0.75, "Looking up reverse DNS")
    metrics["ptr"] = dict(zip(ips, await asyncio.gather(*(reverse(ip) for ip in ips))))
    ctx.server.asn = metrics["asn"]
    ctx.server.organization = metrics["organization"]
    summary = f"{', '.join(ips)} | {ctx.server.country or 'country unknown'}" if ips else "Public IP unavailable"
    return result(ctx, "info.ip", start, summary, metrics, evidence,
                  status=Status.OK if ips and ctx.server.country else Status.UNKNOWN)
