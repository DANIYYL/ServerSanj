"""Read the host firewall and bridge prerequisites without requiring Docker."""
import asyncio
import re
import shutil
from time import monotonic

from .info import roots
from .linux import read
from .measure import checkpoint, command, result
from .model import Status


async def inspect_command(name, *args, lock_path=None):
    binary = shutil.which(name)
    if not binary:
        return {"tool": name, "reason": "not installed"}
    try:
        env = {"XTABLES_LOCKFILE": str(lock_path)} if lock_path else None
        code, output = await command(binary, *args, timeout=1.1, extra_env=env)
        return {"tool": name, "exit_code": code, "output": output.strip()}
    except (OSError, asyncio.TimeoutError) as exc:
        return {"tool": name, "reason": str(exc) or "timeout"}


def firewall_state(observations):
    rules = {row["tool"]: row.get("output", "") for row in observations
             if row.get("exit_code") == 0 and row.get("probe") != "version"}
    version = next((row.get("output", "") for row in observations
                    if row["tool"] == "iptables" and "iptables v" in row.get("output", "")), "")
    backend = "nft" if "nf_tables" in version else "legacy" if version else None
    standard = rules.get("iptables", "") + "\n" + rules.get("iptables-save", "")
    nft = rules.get("iptables-nft-save", "")
    legacy = rules.get("iptables-legacy-save", "")
    native = rules.get("nft", "")
    ufw_chains = set(re.findall(r"(?m)^\s*(?:-N |:|chain )(ufw-user-(?:input|output|forward))\b",
                               "\n".join((standard, nft, legacy, native))))
    rules_read = any(tool in rules for tool in
                     ("iptables", "iptables-save", "iptables-legacy-save", "iptables-nft-save", "nft"))
    chains = sorted(set(re.findall(r"(?m)^\s*(?:-N |:|chain )(DOCKER[\w-]*)\b",
                                   "\n".join((standard, nft, legacy, native)))))
    policy = re.search(r"(?im)^(?:-P FORWARD |:FORWARD )([A-Z]+)", standard)
    native_policy = re.search(r"(?im)hook forward[^;]*;\s*policy\s+(accept|drop)", native)
    def has_rules(table):
        return bool(re.search(r"(?m)^-A |^:[A-Z]+ (?:DROP|REJECT)", table))

    mismatch = ((backend == "nft" and has_rules(legacy)) or
                (backend == "legacy" and (has_rules(nft) or bool(native_policy))))
    return {
        "iptables_backend": backend, "backend_mismatch": mismatch if backend else None,
        "forward_policy": policy[1].upper() if policy else native_policy[1].upper() if native_policy else None,
        "docker_chains": chains,
        "ufw_active": len(ufw_chains) == 3 if rules_read else None,
        "firewalld_active": next((re.search(r"(?m)^ActiveState=(\w+)", row.get("output", ""))[1] == "active"
                                  for row in observations if row["tool"] == "systemctl"
                                  and re.search(r"(?m)^ActiveState=(\w+)", row.get("output", ""))),
                                 rules.get("firewall-cmd") == "running" if "firewall-cmd" in rules else None),
    }


async def prereq(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Reading kernel forwarding, bridge and conntrack state")
    proc, sys, _ = roots(ctx)

    def number(path):
        value = read(proc / path).strip()
        return int(value) if value.isdecimal() else None

    forward = number("sys/net/ipv4/ip_forward")
    bridge = (sys / "module/br_netfilter").is_dir() or (proc / "sys/net/bridge").is_dir()
    count = number("sys/net/netfilter/nf_conntrack_count")
    maximum = number("sys/net/netfilter/nf_conntrack_max")
    checkpoint(ctx, 0.35, "Inspecting firewall backends and active services")

    async def version():
        row = await inspect_command("iptables", "--version")
        return {**row, "probe": "version"}

    lock_path = ctx.tmpdir / "xtables.lock"
    ctx.log("DEBUG", f"iptables lock path: {lock_path}")
    evidence = await asyncio.gather(
        version(), inspect_command("iptables", "-S", lock_path=lock_path),
        inspect_command("iptables-save", lock_path=lock_path),
        inspect_command("iptables-legacy-save", lock_path=lock_path),
        inspect_command("iptables-nft-save", lock_path=lock_path),
        inspect_command("nft", "list", "ruleset"),
        inspect_command("firewall-cmd", "--state"),
        inspect_command("systemctl", "show", "-p", "ActiveState", "firewalld.service"),
    )
    state = firewall_state(evidence)
    state.update(ip_forward=forward, br_netfilter=bridge, conntrack_count=count, conntrack_max=maximum)
    reasons = []
    notes = []
    if forward != 1:
        reasons.append("IPv4 forwarding disabled" if forward == 0 else "IPv4 forwarding state unavailable")
    if not bridge:
        reasons.append("br_netfilter is not loaded")
    if state["backend_mismatch"]:
        reasons.append("Rules detected outside the selected iptables backend")
    if state["forward_policy"] == "DROP" and not state["docker_chains"]:
        reasons.append("FORWARD policy is DROP and Docker chains are absent")
    if maximum and count is not None and count >= maximum:
        reasons.append("Conntrack table is full")
    if state["forward_policy"] is None:
        reasons.append("FORWARD policy could not be verified")
    if not state["docker_chains"]:
        notes.append("Docker chains absent. Docker normally creates them.")
    for service in ("ufw", "firewalld"):
        if state[service + "_active"]:
            notes.append(f"{service} is active. Check its forwarding rules.")
    state.update(ready=not reasons, reasons=reasons, notes=notes)
    return result(ctx, "fw.prereq", start,
                  "Ready for Docker" if not reasons else "Not ready for Docker: " + "; ".join(reasons),
                  state, evidence, status=Status.OK if not reasons else Status.UNKNOWN)
