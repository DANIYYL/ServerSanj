from ipaddress import ip_address
import re
import socket

ADDRESSES = re.compile(
    r"(?<![\w:])(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}(?![\w:])"
    r"|(?<![\w.])(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}(?![\w.])"
    r"|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w:])"
    r"|(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])"
    r"|(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\w|\.\d)"
)
MAC = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}")


def redact(value):
    if isinstance(value, dict):
        return {redact(k): redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    if not isinstance(value, str):
        return value

    def mask(match):
        address = match.group()
        if MAC.fullmatch(address):
            return "[MAC]"
        try:
            ip = ip_address(address)
        except ValueError:
            return address
        if ip.version == 4:
            return ".".join(address.split(".")[:2]) + ".x.x"
        return ":".join(ip.exploded.split(":")[:7]) + ":xxxx"

    hostname = socket.gethostname()
    if hostname:
        value = re.sub(r"(?<![\w-])" + re.escape(hostname) + r"(?![\w-])",
                       "[hostname]", value, flags=re.IGNORECASE)
    return ADDRESSES.sub(mask, value)
