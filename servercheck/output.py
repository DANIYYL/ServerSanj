from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
from time import monotonic

from . import __version__
from .avail_tests import counts, summary
from .redact import redact


class RunOutput:
    def __init__(self, args, profile, selected, config, stream=lambda line: None):
        self.start = datetime.now().astimezone()
        self.tick = monotonic()
        self.path = args.out or Path("servercheck-reports") / self.start.strftime("%Y%m%d-%H%M%S-%f")
        self.profile = profile
        self.selected = selected
        self.config = config
        self.debug = args.debug
        self.clean = redact if args.redact else lambda value: value
        self.stream = stream

    def __enter__(self):
        self.path.mkdir(parents=True, exist_ok=True)
        self.logfile = (self.path / "run.log").open("w", encoding="utf-8")
        return self

    def __exit__(self, *exc):
        self.logfile.close()

    def log(self, level, test_id, message):
        if level == "DEBUG" and not self.debug:
            return
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for part in message.splitlines() or [""]:
            line = self.clean(f"{timestamp} {level} [{test_id}] {part}")
            print(line, file=self.logfile, flush=True)
            self.stream(line)

    def finish(self, results, incomplete):
        self.log("INFO", "run", "Incomplete" if incomplete else "Complete")
        availability = {}
        for name, group in self.config["sets"].items():
            test_id = "avail." + name
            if test_id in self.selected:
                rows = [r for r in results if r.test_id == test_id and "role" in r.metrics]
                availability[name] = {
                    "counts": counts(rows),
                    "summary": summary(rows, name),
                    "affects_score": group["scoring"][self.profile],
                }
        report = {
            "schema_version": 1, "tool_version": __version__,
            "run": {"started_at": self.start.isoformat(),
                    "duration": round(monotonic() - self.tick, 3),
                    "status": "INCOMPLETE" if incomplete else "COMPLETE",
                    "profile": self.profile, "tests": self.selected},
            "system_info": {r.test_id.removeprefix("info."): r.metrics
                            for r in results if r.test_id.startswith("info.")},
            "availability": availability,
            "results": [asdict(r) for r in results], "verdict": None,
        }
        (self.path / "report.json").write_text(
            json.dumps(self.clean(report), indent=2) + "\n", encoding="utf-8"
        )
