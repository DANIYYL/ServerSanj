from copy import deepcopy
from importlib.resources import files
from pathlib import Path
import sys
from urllib.parse import urlsplit

from ruamel.yaml import YAML

from .profiles import scoring_flags

ROOT = Path(__file__).resolve().parent.parent
AUXILIARY_LISTS = {"sanctions", "latency", "speed", "dnsbl", "ports", "dns", "traceroute", "docker", "containers-pull"}


def read_yaml(path) -> dict:
    data = YAML(typ="safe", pure=True).load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected a YAML mapping in {path}")
    return data


def validate_url(url: str, schemes: tuple[str, ...]) -> None:
    if not isinstance(url, str) or not url.isascii() or any(c.isspace() for c in url):
        raise ValueError("URL must be ASCII without whitespace")
    parsed = urlsplit(url)
    if parsed.scheme not in schemes or not parsed.hostname or parsed.username is not None:
        raise ValueError("Invalid URL scheme, host or credentials")
    if parsed.port == 0:
        raise ValueError("Invalid port")


def validate_entry(entry: dict) -> None:
    validate_url(entry["url"], ("https", "http", "smtp", "smtps"))
    if "download_url" in entry:
        validate_url(entry["download_url"], ("http", "https"))
    for key in ("domestic", "critical", "verified"):
        if type(entry[key]) is not bool:
            raise ValueError(f"{key} must be boolean")
    if "expected_codes" in entry:
        codes = entry["expected_codes"]
        if not isinstance(codes, list) or not all(type(c) is int and 100 <= c <= 599 for c in codes):
            raise ValueError("expected_codes must be a list of response codes")
    slow = entry.get("slow_seconds", 3)
    if type(slow) not in (int, float) or not 0 < slow <= 10:
        raise ValueError("slow_seconds must be greater than 0 and at most 10")


def load(extra: Path | None = None) -> dict:
    builtin = files("lists")
    external = extra if extra is not None else Path(sys.argv[0]).resolve().parent / "lists"
    sets = {}
    folders = [builtin]
    if external.is_dir() and external != builtin:
        folders.append(external)
    for folder in folders:
        for path in sorted(folder.iterdir(), key=lambda p: p.name):
            name = path.name.removesuffix(".yaml")
            if not path.name.endswith(".yaml") or name in AUXILIARY_LISTS:
                continue
            data = read_yaml(path)
            group = sets.setdefault(name, {"title": name, "entries": {}})
            group["title"] = data.get("title", group["title"])
            if data.get("replace"):
                group["entries"].clear()
            for item in data.get("entries", []):
                label = item["name"]
                if not isinstance(label, str) or not label.strip():
                    raise ValueError(f"Invalid entry name in {path}")
                entry = group["entries"].setdefault(label, {"domestic": False, "critical": False,
                                                           "verified": False})
                if any(key in item and item[key] != entry.get(key) for key in ("url", "download_url")):
                    entry["verified"] = False
                    entry.pop("verified_at", None)
                entry.update(item)
                validate_entry(entry)
            group["scoring"] = scoring_flags(name, any(e["critical"] for e in group["entries"].values()))
            if folder == builtin and data.get("scoring") != group["scoring"]:
                raise ValueError(f"Scoring flags do not match the profile rules in {path}")
    return sets


def load_patterns() -> dict:
    return read_yaml(files("lists").joinpath("sanctions.yaml"))


def load_thresholds(path: Path | None = None) -> dict:
    defaults = read_yaml(files("servercheck").joinpath("thresholds.yaml"))
    if path is None:
        sidecar = Path(sys.argv[0]).resolve().parent / "thresholds.yaml"
        path = sidecar if sidecar.is_file() and sidecar != ROOT / "thresholds.yaml" else None
    if path is None:
        return defaults
    thresholds = deepcopy(defaults)
    for metric, values in read_yaml(path).items():
        if metric not in thresholds or not isinstance(values, dict):
            raise ValueError(f"Unknown or invalid threshold group: {metric}")
        for key, value in values.items():
            if key not in defaults[metric] or type(value) is not type(defaults[metric][key]):
                if not (key in defaults[metric] and type(value) in (int, float)
                        and type(defaults[metric][key]) in (int, float)):
                    raise ValueError(f"Invalid threshold: {metric}.{key}")
            thresholds[metric][key] = value
    return thresholds
