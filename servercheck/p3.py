from . import dns_quality, docker_registry, docker_runtime, firewall, iran_reach, throttle, time_sync, traceroute
from .registry import Registry, Test


def register(registry: Registry) -> None:
    tests = (
        Test("dns.quality", "dns/time", "DNS quality", "Measure resolver latency, success and answer integrity.",
             False, "Sends DNS queries to system, public and HTTPS resolvers.", 20, True, False, dns_quality.quality),
        Test("time.sync", "dns/time", "Clock synchronization", "Compare the local clock to NTP or HTTPS Date.",
             False, "Contacts public NTP and HTTPS time sources.", 10, True, False, time_sync.sync),
        Test("net.traceroute", "traceroute", "Traceroute", "Trace paths to Iranian and international targets.",
             False, "Sends probes to the targets in traceroute.yaml.", 40, True, False, traceroute.traceroute),
        Test("fw.prereq", "fw/docker", "Docker firewall prerequisites", "Inspect forwarding and firewall rules.",
             True, None, 3, True, False, firewall.prereq),
        Test("docker.registry", "fw/docker", "Container registry pulls", "Simulate anonymous linux/amd64 pulls.",
             False, "Contacts registry, token and CDN hosts listed or discovered for containers-pull.yaml.",
             20, True, False, docker_registry.registry),
        Test("docker.runtime", "fw/docker", "Docker runtime", "Test DNS, HTTP and gateway access in a temporary container.",
             False, "May pull BusyBox and create a temporary Docker bridge and container.",
             60, True, False, docker_runtime.runtime),
        Test("iran.reach", "iran.reach", "Reachability from Iran", "Compare Iranian and control probe results.",
             False, iran_reach.DISCLOSURE, 45, True, False, iran_reach.reach),
        Test("net.throttle", "net.throttle", "Download throttling", "Compare early and late download throughput.",
             False, "Downloads from sources in speed.yaml. The sampling phase can transfer up to 3 GB.",
             30, True, False, throttle.throttle),
    )
    for test in tests:
        registry.register(test)
