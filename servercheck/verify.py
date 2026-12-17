"""Developer command for refreshing verification in the built-in source files."""
from datetime import datetime, timezone
from pathlib import Path
import tempfile

from ruamel.yaml import YAML

from .availability import SUCCESS
from .config import read_yaml


def positive(result, item: dict) -> bool:
    if result is None or result.status not in SUCCESS:
        return False
    evidence = result.evidence[0]
    if not evidence.get("reachable"):
        return False
    if item.get("expected_codes"):
        return evidence.get("identity_match", False)
    while "redirect" in evidence:
        evidence = evidence["redirect"]
    # Generic error pages and redirects alone do not confirm a configured endpoint.
    return 200 <= evidence.get("code", 0) < 300


def update_lists(folder: Path, sets: dict, results: list) -> tuple[int, int, list[str]]:
    indexed = {(r.test_id, r.metrics.get("name")): r for r in results}
    date = datetime.now(timezone.utc).isoformat(timespec="seconds")
    updated = verified = 0
    unconfirmed = []
    for name in sets:
        path = folder / (name + ".yaml")
        data = read_yaml(path)
        changed = False
        for item in data["entries"]:
            result = indexed.get(("avail." + name, item["name"]))
            if positive(result, item):
                updated += not item["verified"]
                item["verified"] = True
                item["verified_at"] = date
                changed = True
            if item["verified"]:
                verified += 1
            else:
                unconfirmed.append(f"{name} | {item['name']} | {item['url']}")
        if changed:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=folder, delete=False) as temp:
                temp_path = Path(temp.name)
                try:
                    yaml = YAML(typ="safe", pure=True)
                    yaml.default_flow_style = False
                    yaml.dump(data, temp)
                    temp.flush()
                    temp_path.chmod(path.stat().st_mode & 0o777)
                    temp_path.replace(path)
                finally:
                    temp_path.unlink(missing_ok=True)
    return verified, updated, unconfirmed
