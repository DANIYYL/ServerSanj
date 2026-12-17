import argparse
import asyncio
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
from time import monotonic

from ruamel.yaml.error import YAMLError

from . import __version__
from .avail_tests import build_registry, counts, summary
from .config import ROOT, load, load_patterns, load_thresholds
from .profiles import PROFILES, select
from .redact import redact
from .runner import execute
from .verify import update_lists


def csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="servercheck", description="ServerCheck diagnostics")
    commands = cli.add_subparsers(dest="command")
    run = commands.add_parser("run", help="Run selected diagnostics")
    run.add_argument("--profile", choices=PROFILES, default="online-shop")
    run.add_argument("--sets", type=csv, default=[])
    run.add_argument("--tests", type=csv, default=[])
    run.add_argument("--no-tui", action="store_true", help="Use plain-text progress and results")
    run.add_argument("--out", type=Path)
    run.add_argument("--disk-path", type=Path, default=Path("/var/tmp"))
    run.add_argument("--redact", action="store_true")
    run.add_argument("--debug", action="store_true")
    commands.add_parser("list-tests", help="List tests and estimated durations")
    commands.add_parser("verify-lists", help="Verify built-in URLs and update positive results")
    return cli


async def run_with_signals(registry, selected, config, log, progress):
    loop = asyncio.get_running_loop()
    cancel = asyncio.Event()
    installed = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        def stop(sig=sig):
            if cancel.is_set():
                raise KeyboardInterrupt
            cancel.set()
            print(f"Received {sig.name}. Cancelling.", flush=True)
        loop.add_signal_handler(sig, stop)
        installed.append(sig)
    try:
        return await execute(registry, selected, config, cancel, log, progress)
    finally:
        for sig in installed:
            loop.remove_signal_handler(sig)


def render_results(selected, results, clean):
    if not results:
        print("No results collected.")
        return
    print(f"\n{'TEST':23} {'SERVICE':26} {'STATUS':12} {'SECONDS':8} DETAILS")
    for test_id in selected:
        rows = [r for r in results if r.test_id == test_id]
        for result in rows:
            name = result.metrics.get("name", "-")
            print(clean(f"{test_id:23} {name:26} {result.status.value:12} "
                        f"{result.duration:<8.3f} {result.summary}"))
        if rows and test_id.startswith("avail."):
            entries = [r for r in rows if "role" in r.metrics]
            print(clean(f"{test_id}  {summary(entries, test_id.removeprefix('avail.'))}"))


def run_cli(args, registry, config):
    selected = select(registry, args.profile, args.sets, args.tests)
    start = datetime.now().astimezone()
    tick = monotonic()
    out = args.out or Path("servercheck-reports") / start.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True, exist_ok=True)
    clean = redact if args.redact else lambda value: value
    needs_root = [t for t in selected if registry[t].needs_root]
    if needs_root and os.geteuid() != 0:
        print("Tests that need root: " + ", ".join(needs_root))

    with (out / "run.log").open("w", encoding="utf-8") as logfile:
        def log(level, test_id, message):
            if level == "DEBUG" and not args.debug:
                return
            timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            print(clean(f"{timestamp} {level} [{test_id}] {message}"), file=logfile, flush=True)

        def progress(test_id, fraction, note):
            line = f"{fraction:>4.0%}  {note}"
            print(clean(f"{test_id:23} {line}"), flush=True)
            log("INFO", test_id, line)

        results, incomplete = asyncio.run(run_with_signals(registry, selected, config, log, progress))
        log("INFO", "run", "Incomplete" if incomplete else "Complete")
    availability = {}
    for test_id in selected:
        if not test_id.startswith("avail."):
            continue
        name = test_id.removeprefix("avail.")
        rows = [r for r in results if r.test_id == test_id and "role" in r.metrics]
        availability[name] = {
            "counts": counts(rows),
            "summary": summary(rows, name),
            "affects_score": config["sets"][name]["scoring"][args.profile],
        }
    report = {
        "schema_version": 1, "tool_version": __version__,
        "run": {"started_at": start.isoformat(), "duration": round(monotonic() - tick, 3),
                "status": "INCOMPLETE" if incomplete else "COMPLETE", "profile": args.profile,
                "tests": selected},
        "system_info": {}, "availability": availability, "results": [asdict(r) for r in results], "verdict": None,
    }
    (out / "report.json").write_text(json.dumps(clean(report), indent=2) + "\n", encoding="utf-8")
    render_results(selected, results, clean)
    print(clean(f"Output: {out}"))
    return 130 if incomplete else 0


def main() -> int:
    cli = parser()
    args = cli.parse_args()
    if args.command is None:
        args = cli.parse_args(["run"])
    try:
        sets = load(ROOT / "lists" if args.command == "verify-lists" else None)
        registry = build_registry(sets)
        if args.command == "list-tests":
            for test in registry.values():
                print(f"{test.id:23} ~{test.est_seconds:2} s  {test.title}")
            return 0
        config = dict(sets=sets, thresholds=load_thresholds(), patterns=load_patterns(),
                      disk_path=getattr(args, "disk_path", None))
        if args.command == "verify-lists":
            results, incomplete = asyncio.run(run_with_signals(
                registry, list(registry), config, lambda *args: None,
                lambda test, fraction, note: print(f"{test}: {fraction:.0%} {note}", flush=True)
                if fraction == 1 else None,
            ))
            verified, updated, unconfirmed = update_lists(ROOT / "lists", sets, results)
            print(f"Verified: {verified}/{verified + len(unconfirmed)} ({updated} newly verified)")
            if unconfirmed:
                print("Entries still to confirm:")
                print("\n".join(unconfirmed))
            return 130 if incomplete else 0
        return run_cli(args, registry, config)
    except (OSError, ValueError, TypeError, KeyError, YAMLError) as exc:
        cli.error(str(exc))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
