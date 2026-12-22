import argparse
import asyncio
import os
from pathlib import Path
import signal
import sys

from ruamel.yaml.error import YAMLError

from .avail_tests import build_registry, summary
from .config import ROOT, load, load_patterns, load_thresholds
from .output import RunOutput
from .profiles import PROFILES, select
from .runner import execute
from .verify import update_lists


def csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="servercheck", description="ServerCheck diagnostics")
    cli.add_argument("--demo", action="store_true", help=argparse.SUPPRESS)
    commands = cli.add_subparsers(dest="command")
    run = commands.add_parser("run", help="Run selected diagnostics")
    run.add_argument("--demo", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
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
    compare = commands.add_parser("compare", help="Compare two JSON reports")
    compare.add_argument("a", type=Path)
    compare.add_argument("b", type=Path)
    return cli


async def run_with_signals(registry, selected, config, log, progress, **callbacks):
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
        return await execute(registry, selected, config, cancel, log, progress, **callbacks)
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
    needs_root = [t for t in selected if registry[t].needs_root]
    if needs_root and os.geteuid() != 0:
        print("Tests that need root: " + ", ".join(needs_root))

    expected = select(registry, args.profile, [], [])
    with RunOutput(args, args.profile, selected, config, expected=expected) as output:
        def progress(test_id, fraction, note):
            line = f"{fraction:>4.0%}  {note}"
            print(output.clean(f"{test_id:23} {line}"), flush=True)
            output.log("INFO", test_id, line)

        results, incomplete = asyncio.run(
            run_with_signals(registry, selected, config, output.log, progress,
                             finished=lambda test_id, _: output.completed.add(test_id))
        )
        report = output.finish(results, incomplete)
    render_results(selected, results, output.clean)
    if report["verdict"]:
        verdict = report["verdict"]
        print(f'{verdict["label"]} · {verdict["score"]}/100 · {verdict["confidence"]} confidence')
    print(output.clean(f"Output: {output.path / 'report.html'}"))
    return 130 if incomplete else 0


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    cli = parser()
    args = cli.parse_args()
    if args.command is None:
        args = cli.parse_args(["run", *(["--demo"] if args.demo else [])])
    try:
        if args.command == "compare":
            from .compare import compare_files
            compare_files(args.a, args.b)
            return 0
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
                registry, [t for t in registry if t.startswith("avail.")], config,
                lambda *args: None,
                lambda test, fraction, note: print(f"{test}: {fraction:.0%} {note}", flush=True)
                if fraction == 1 else None,
            ))
            verified, updated, unconfirmed = update_lists(ROOT / "lists", sets, results)
            print(f"Verified: {verified}/{verified + len(unconfirmed)} ({updated} newly verified)")
            if unconfirmed:
                print("Entries still to confirm:")
                print("\n".join(unconfirmed))
            return 130 if incomplete else 0
        if args.demo:
            from .demo import demo_registry
            registry = demo_registry()
        if not args.no_tui and sys.stdin.isatty() and sys.stdout.isatty():
            from .tui import ServerCheckApp, run_terminal
            return asyncio.run(run_terminal(ServerCheckApp(args, registry, config)))
        return run_cli(args, registry, config)
    except (OSError, ValueError, TypeError, KeyError, YAMLError) as exc:
        message = str(exc)
        if getattr(args, "redact", False):
            from .redact import redact
            message = redact(message)
        cli.error(message)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
