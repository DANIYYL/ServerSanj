from ipaddress import ip_address
from urllib.parse import urlsplit

from .model import Status


def non_public(address: str) -> bool:
    ip = ip_address(address)
    return not ip.is_global or ip.is_multicast


def block_redirect(location: str) -> bool:
    host = urlsplit(location).hostname or ""
    if host.rstrip(".") in ("peyvandha.ir", "www.peyvandha.ir"):
        return True
    try:
        return non_public(host)
    except ValueError:
        return False


def classify(code: int, body: str, location: str, patterns: dict,
             domestic: bool = False, country: str | None = None) -> tuple[Status, str]:
    message = body.casefold()
    if 300 <= code < 400 and block_redirect(location):
        return Status.FILTERED, "Redirect to a block page or non-public address"
    if code == 451:
        return Status.SANCTIONED, "HTTP 451"
    if code >= 500:
        return Status.UNKNOWN, "Service-side HTTP error"
    if (domestic and country and country.upper() != "IR" and code >= 400
            and any(p.casefold() in message for p in patterns["iran_only"])):
        return Status.GEO_BLOCKED, "Likely Iran-only access (explicit service rejection)"
    if any(p.casefold() in message for p in patterns["patterns"]):
        return Status.SANCTIONED, "Explicit sanctions or regional restriction"
    return Status.OK, "HTTP service reachable"
