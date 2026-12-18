"""Linux snapshot readers. Root paths can point to offline fixtures."""
import os
import re
import socket
import struct
from pathlib import Path

PROC = Path("/proc")
SYS = Path("/sys")
ETC = Path("/etc")


def read(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def fields(text: str) -> dict:
    return dict((key.strip(), value.strip()) for line in text.splitlines()
                for key, sep, value in [line.partition(":")] if sep)


def cpu_times(proc: Path) -> list[int]:
    with (proc / "stat").open() as stat:
        # Guest time is already included in user/nice.
        return list(map(int, stat.readline().split()[1:9]))


def cpu_delta(before: list[int], after: list[int]) -> dict:
    delta = [max(0, end - start) for start, end in zip(before, after)]
    delta += [0] * (8 - len(delta))
    total = sum(delta)
    if not total:
        return dict(usage_pct=None, iowait_pct=None, steal_pct=None)
    return dict(usage_pct=100 * (total - delta[3] - delta[4]) / total,
                iowait_pct=100 * delta[4] / total, steal_pct=100 * delta[7] / total)


def mount_path(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def mounts(proc: Path) -> list[dict]:
    rows = []
    for line in read(proc / "self/mountinfo").splitlines():
        left, right = line.split(" - ", 1)
        dev = left.split()
        fs, source, _ = right.split(maxsplit=2)
        rows.append(dict(device_id=dev[2], mount=mount_path(dev[4]),
                         filesystem=fs, device=mount_path(source)))
    return rows


def storage(sys: Path, device_id: str) -> dict:
    path = sys / "dev/block" / device_id
    if not path.exists():
        return {}
    device = path.resolve()
    queue = device.parent if (device / "partition").exists() else device
    rotational = read(queue / "queue/rotational")
    return dict(media={"0": "SSD/non-rotational", "1": "HDD"}.get(rotational),
                transport="NVMe" if queue.name.startswith("nvme") else
                "virtio" if any(p.startswith("virtio") for p in device.parts) else None)


def ipv4(hex_value: str) -> str:
    return socket.inet_ntop(socket.AF_INET, bytes.fromhex(hex_value)[::-1])


def default_routes(proc: Path) -> list[dict]:
    routes = []
    for line in read(proc / "net/route").splitlines()[1:]:
        fields = line.split()
        if fields[1] == "00000000" and int(fields[3], 16) & 1:
            routes.append(dict(interface=fields[0], gateway=ipv4(fields[2]),
                               family=4, metric=int(fields[6])))
    for line in read(proc / "net/ipv6_route").splitlines():
        dest, mask, source, source_mask, gateway, metric, _, _, flags, iface = line.split()
        if int(dest, 16) == 0 and mask == "00" and int(flags, 16) & 1:
            routes.append(dict(interface=iface, family=6, metric=int(metric, 16),
                               gateway=socket.inet_ntop(socket.AF_INET6, bytes.fromhex(gateway)),
                               source=source, source_prefix=int(source_mask, 16)))
    return sorted(routes, key=lambda row: (row["family"], row["metric"]))


def interface_addresses() -> dict:
    # RTM_GETADDR dump includes secondary IPv4 addresses and prefix lengths.
    addresses = {}
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(0.15)
        sock.bind((0, 0))
        sock.send(struct.pack("=IHHIIBBBBI", 24, 22, 0x301, 1, 0, 0, 0, 0, 0, 0))
        for _ in range(64):
            message = sock.recv(65536)
            offset = 0
            while offset + 16 <= len(message):
                size, kind, _, _, _ = struct.unpack_from("=IHHII", message, offset)
                if size < 16:
                    raise OSError("Invalid netlink message")
                data = message[offset + 16:offset + size]
                offset += (size + 3) & ~3
                if kind == 3:
                    return addresses
                if kind == 2:
                    raise OSError("Kernel rejected address dump")
                if kind != 20:
                    continue
                family, prefix, _, _, index = struct.unpack_from("=BBBBI", data)
                attrs = route_attrs(data, 8)
                address = attrs.get(2, attrs.get(1))
                if address and family in (socket.AF_INET, socket.AF_INET6):
                    addresses.setdefault(index, []).append(
                        f"{socket.inet_ntop(family, address)}/{prefix}")
    return addresses


def route_attrs(data: bytes, pos: int) -> dict[int, bytes]:
    attrs = {}
    while pos + 4 <= len(data):
        length, attr = struct.unpack_from("=HH", data, pos)
        if length < 4:
            break
        attrs[attr] = data[pos + 4:pos + length]
        pos += (length + 3) & ~3
    return attrs


def route_interface(host: str) -> str:
    # RTM_GETROUTE evaluates policy routing for this destination and UID.
    route = struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0)
    destination = struct.pack("=HH4s", 8, 1, socket.inet_aton(host))
    uid = struct.pack("=HHI", 8, 25, os.getuid())
    message = route + destination + uid
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.settimeout(0.15)
        sock.bind((0, 0))
        sock.send(struct.pack("=IHHII", 16 + len(message), 26, 1, 1, 0) + message)
        reply = sock.recv(16384)
    size, kind, _, _, _ = struct.unpack_from("=IHHII", reply)
    attrs = route_attrs(reply[:size], 28)
    if kind != 24 or 4 not in attrs:
        raise OSError("Kernel did not return a route interface")
    return socket.if_indextoname(struct.unpack("=I", attrs[4])[0])
