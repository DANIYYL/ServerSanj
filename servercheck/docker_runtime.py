"""Run a disposable container and remove the resources created by this test."""
import asyncio
import secrets
import shutil
from time import monotonic

from .measure import checkpoint, command, result, skipped
from .model import Status

IMAGE = "busybox:1.37.0"
PROBES = """
gateway=$(ip route | awk '/^default / {print $3; exit}')
ping -c 1 -W 2 "$gateway" >/dev/null 2>&1; echo gateway=$?
timeout 3 nslookup example.com; echo dns=$?
wget -T 4 -q -O /dev/null http://example.com/; echo http=$?
"""


async def runtime(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Checking Docker CLI and daemon access")
    binary = shutil.which("docker")
    if not binary:
        return skipped(ctx, "docker.runtime", start, "Docker not installed")
    evidence = []

    async def docker(phase, *args, timeout):
        row = {"phase": phase}
        evidence.append(row)
        try:
            code, output = await command(binary, *args, timeout=timeout, inherit_env=True)
            row.update(exit_code=code, output=output.strip())
            return code, output.strip()
        except (OSError, asyncio.TimeoutError) as exc:
            row["error"] = str(exc) or "Docker operation timed out"
            return -1, row["error"]

    code, output = await docker("daemon", "info", "--format", "{{.ServerVersion}}", timeout=2.5)
    if code:
        reason = "no permission" if "permission denied" in output.lower() else "Docker daemon unavailable"
        rows = skipped(ctx, "docker.runtime", start, reason)
        rows[0].evidence.extend(evidence)
        return rows

    name = "servercheck-" + secrets.token_hex(12)
    label = "org.servercheck.run=" + name
    created_image = None
    pull_attempted = False
    pull_confirmed = False
    network_attempted = False
    container_attempted = False
    probes = {}
    failure = None

    async def cleanup(remove_image):
        # Named resources use an unpredictable per-run name. Cleanup also covers
        # Docker completing a create after the CLI has started returning output.
        if container_attempted:
            await docker("remove container", "rm", "-f", name, timeout=0.45)
        if network_attempted:
            await docker("remove network", "network", "rm", name, timeout=0.45)
        if remove_image:
            code, current = await docker("check image ownership", "image", "inspect", "--format",
                                         "{{.Id}}", IMAGE, timeout=0.30)
            if code == 0 and (created_image is None or created_image == current):
                await docker("remove pulled image", "image", "rm", IMAGE, timeout=0.45)

    try:
        code, output = await docker("inspect image", "image", "inspect", "--format", "{{.Id}}", IMAGE,
                                    timeout=2)
        was_missing = code != 0 and ("no such" in output.lower() or "not found" in output.lower())
        if code and not was_missing:
            raise ValueError("Could not determine whether the test image already exists")
        if was_missing:
            checkpoint(ctx, 0.2, "Pulling BusyBox")
            pull_attempted = True
            code, output = await docker("pull image", "pull", IMAGE, timeout=32)
            if code:
                raise ValueError(f"Image pull failed: {output.splitlines()[-1] if output else code}")
            pull_confirmed = True
            code, created_image = await docker("identify pulled image", "image", "inspect", "--format",
                                               "{{.Id}}", IMAGE, timeout=1)
            if code:
                created_image = None
                raise ValueError("Could not identify the pulled image")
        checkpoint(ctx, 0.48, "Creating a disposable bridge network")
        network_attempted = True
        code, output = await docker("create network", "network", "create", "--driver", "bridge",
                                    "--label", label, name, timeout=4)
        if code:
            raise ValueError(f"Bridge creation failed: {output}")
        checkpoint(ctx, 0.65, "Testing container gateway, DNS and HTTP")
        container_attempted = True
        code, output = await docker("run probes", "run", "--pull=never", "--name", name, "--label", label,
                                    "--network", name, IMAGE, "sh", "-c", PROBES, timeout=12)
        for line in output.splitlines():
            key, _, value = line.partition("=")
            if key in ("gateway", "dns", "http") and value.isdecimal():
                probes[key] = int(value) == 0
        if code or len(probes) != 3:
            raise ValueError("Container probes did not complete")
    except ValueError as exc:
        failure = str(exc)
    finally:
        # A cancel during otherwise normal cleanup still waits for the bounded removal.
        removals = asyncio.create_task(cleanup(pull_attempted and pull_confirmed))
        try:
            await asyncio.shield(removals)
        except asyncio.CancelledError:
            await removals
            raise
    cleanup_failed = [row["phase"] for row in evidence
                      if row["phase"].startswith("remove") and
                      row.get("exit_code") != 0 and "no such" not in row.get("output", "").lower()
                      and "not found" not in row.get("output", "").lower()]
    summary = failure or ", ".join(f"{key} {'OK' if value else 'failed'}" for key, value in probes.items())
    if cleanup_failed:
        summary += ". Cleanup failed: " + ", ".join(cleanup_failed)
    return result(ctx, "docker.runtime", start, summary,
                  {"probes": probes, "cleanup_failed": cleanup_failed}, evidence,
                  status=Status.OK if not failure and all(probes.values()) and not cleanup_failed else Status.UNKNOWN)
