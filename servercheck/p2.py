from . import hardware, info, net_diagnostics, network
from .registry import Registry, Test

NETWORK = "net.latency/ports/ipv6/mtu/dnsbl"


def register(registry: Registry) -> None:
    rows = (
        ("info.system", "info", "System", "Read OS, kernel, uptime, virtualization and load.", 1, info.system, None),
        ("info.cpu", "info", "CPU information", "Read CPU topology, features and one second of usage.", 1, info.cpu, None),
        ("info.memory", "info", "Memory information", "Read RAM, page cache and swap counters.", 0, info.memory, None),
        ("info.disks", "info", "Disk information", "Read devices, mounts, capacities and inode use.", 0, info.disks, None),
        ("info.network", "info", "Network information", "Read interfaces, routes and resolvers.", 0, info.network, None),
        ("info.ip", "info", "Public IP information", "Look up public IP addresses, country, ASN, organization and PTR.", 15,
         info.public_ip, "Sends this server's public IP to third-party lookup services."),
        ("hw.cpu", "hw", "CPU snapshot", "Measure single-thread and all-thread SHA-256 throughput.", 9, hardware.cpu, None),
        ("hw.memory", "hw", "Memory snapshot", "Measure bandwidth while copying a 256 MB buffer.", 2, hardware.memory, None),
        ("hw.disk", "hw", "Disk snapshot", "Measure sequential I/O, random I/O and fsync latency.", 25, hardware.disk, None),
        ("net.latency", NETWORK, "TCP latency", "Measure TCP connect RTT and loss to Iranian and international hosts.",
         30, network.latency, "Contacts the hosts in latency.yaml."),
        ("net.speed", "net.speed", "Download speed", "Download capped test files from Iranian and international sources.",
         40, network.speed, "Downloads from the sources in speed.yaml."),
        ("net.ports", NETWORK, "Outbound ports", "Try TCP ports 22, 25, 465, 587, 80 and 443.",
         6, network.ports, "Contacts the probe hosts in ports.yaml."),
        ("net.ipv6", NETWORK, "IPv6 connectivity", "Measure IPv6 TCP connectivity and RTT.",
         6, network.ipv6, "Contacts public IPv6 HTTPS endpoints."),
        ("net.mtu", NETWORK, "Path MTU", "Read interface MTUs and probe IPv4 with don't-fragment pings.",
         10, net_diagnostics.mtu, "Sends ICMP probes to public endpoints."),
        ("net.dnsbl", NETWORK, "DNS blocklists", "Check public IPv4 against DNS blocklists.",
         10, net_diagnostics.dnsbl, "Sends this server's public IPv4 in DNS blocklist queries."),
    )
    for test_id, group, title, description, seconds, run, discloses in rows:
        registry.register(Test(test_id, group, title, description, False, discloses, seconds,
                               True, group == "info", run))
