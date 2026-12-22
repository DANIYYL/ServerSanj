from dataclasses import asdict
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
from time import monotonic

from . import __version__
from .avail_tests import connectivity, counts, failure_stages, summary
from .redact import redact
from .scoring import assess
from .report import render_report


class RunOutput:
    def __init__(self, args, profile, selected, config, stream=lambda line: None, *, expected=None):
        self.start = datetime.now().astimezone()
        self.tick = monotonic()
        self.path = args.out or Path("servercheck-reports") / self.start.strftime("%Y%m%d-%H%M%S")
        self.default_path = args.out is None
        self.profile = profile
        self.selected = selected
        self.expected = list(dict.fromkeys([*(expected or []), *selected]))
        self.config = config
        self.debug = args.debug
        self.completed = set()
        self.clean = redact if args.redact else lambda value: value
        self.stream = stream

    def __enter__(self):
        if self.default_path:
            base = self.path
            index = 1
            while True:
                try:
                    self.path.mkdir(parents=True)
                    break
                except FileExistsError:
                    self.path = base.with_name(f"{base.name}-{index}")
                    index += 1
        else:
            self.path.mkdir(parents=True, exist_ok=True)
        self.directory_fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                fcntl.flock(self.directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise OSError(f"Another run is using output directory {self.path}") from exc
            log_path = self.path / "run.log"
            self.logfile = log_path.open("w", encoding="utf-8")
            self.log("DEBUG", "run", f"Output directory: {self.path.resolve()}")
            self.log("DEBUG", "run", f"Writing {log_path.resolve()}")
        except BaseException:
            if hasattr(self, "logfile"):
                self.logfile.close()
            os.close(self.directory_fd)
            raise
        return self

    def __exit__(self, *exc):
        try:
            self.logfile.close()
        finally:
            os.close(self.directory_fd)

    def log(self, level, test_id, message):
        if level == "DEBUG" and not self.debug:
            return
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for part in message.splitlines() or [""]:
            line = self.clean(f"{timestamp} {level} [{test_id}] {part}")
            print(line, file=self.logfile, flush=True)
            self.stream(line)

    def finish(self, results, incomplete):
        completed = self.completed
        if not incomplete:
            completed = completed | {row.test_id for row in results}
        not_run = [test_id for test_id in self.expected if test_id not in completed]
        incomplete = incomplete or bool(not_run)
        self.log("INFO", "run", "Incomplete" if incomplete else "Complete")
        availability = {}
        for name, group in self.config["sets"].items():
            test_id = "avail." + name
            if test_id in self.selected:
                rows = [r for r in results if r.test_id == test_id and "role" in r.metrics]
                availability[name] = {
                    "title": group["title"],
                    "counts": counts(rows),
                    "summary": summary(rows, name),
                    "affects_score": group["scoring"][self.profile],
                }
                if name == "iran-filtering":
                    availability[name]["connectivity"] = {
                        "foreign": connectivity(rows, "foreign"),
                        "domestic": connectivity(rows, "domestic"),
                        "failure_stages": failure_stages(rows),
                    }
        report = {
            "schema_version": 1, "tool_version": __version__,
            "run": {"started_at": self.start.isoformat(),
                    "duration": round(monotonic() - self.tick, 3),
                    "status": "INCOMPLETE" if incomplete else "COMPLETE",
                    "profile": self.profile, "tests": self.selected, "not_run": not_run},
            "system_info": {r.test_id.removeprefix("info."): r.metrics
                            for r in results if r.test_id.startswith("info.")},
            "availability": availability,
            "results": [asdict(r) for r in results], "verdict": assess(results, self.profile, self.config),
        }
        report = self.clean(report)
        json_path = self.path / "report.json"
        html_path = self.path / "report.html"
        self.log("DEBUG", "run", f"Writing {json_path.resolve()}")
        json_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8"
        )
        self.log("DEBUG", "run", f"Writing {html_path.resolve()}")
        html_path.write_text(render_report(report), encoding="utf-8")
        self.report = report
        return report
