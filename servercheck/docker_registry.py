"""Anonymous read-only OCI/Docker Registry v2 pull simulation."""
import asyncio
import hashlib
import json
import re
from time import monotonic
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .measure import checkpoint, result, targets
from .model import Status
from .p3_http import request

ACCEPT = ", ".join(("application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json"))
BLOB_LIMIT = 1_000_000


def token_url(challenge, repository):
    scheme, _, params = challenge.partition(" ")
    if scheme.lower() != "bearer":
        raise ValueError("Unsupported registry authentication challenge")
    values = dict(re.findall(r'(\w+)="([^"]*)"', params))
    realm = urlsplit(values.get("realm", ""))
    if realm.scheme != "https" or not realm.hostname or realm.username is not None:
        raise ValueError("Invalid registry token realm")
    query = dict(parse_qsl(realm.query))
    if values.get("service"):
        query["service"] = values["service"]
    query["scope"] = f"repository:{repository}:pull"
    return urlunsplit(realm._replace(query=urlencode(query)))


def digest_path(value):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("Invalid OCI digest")
    return value


async def pull(ctx, image, row):
    registry = image["registry"]
    base = f"https://{registry}/v2/{image['repository']}"
    token = None

    async def get(url, phase, limit, headers=None):
        nonlocal token
        row.update(stage=phase, host=urlsplit(url).hostname)
        headers = dict(headers or {})
        for _ in range(6):
            parts = urlsplit(url)
            if parts.scheme != "https":
                raise ValueError("Registry redirect must use HTTPS")
            host = parts.hostname
            row["host"] = host
            evidence = {"host": host, "phase": phase}
            row["requests"].append(evidence)
            outgoing = dict(headers)
            if token and parts.netloc == registry:
                outgoing["Authorization"] = "Bearer " + token
            before = monotonic()
            body, location = await request(ctx, url, evidence, limit, 5, headers_out=outgoing)
            code = evidence["code"]
            response_headers = evidence.pop("headers", {})
            if code == 401 and parts.netloc == registry and token is None:
                auth_url = token_url(response_headers.get("www-authenticate", ""), image["repository"])
                auth = {"host": urlsplit(auth_url).hostname, "phase": "anonymous token"}
                row["requests"].append(auth)
                row.update(stage="anonymous token", host=auth["host"])
                answer, _ = await request(ctx, auth_url, auth, 65536, 5)
                if auth["code"] != 200:
                    raise ValueError(f"Anonymous token HTTP {auth['code']}")
                payload = json.loads(answer)
                token = payload.get("token") or payload.get("access_token")
                if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
                    raise ValueError("Invalid anonymous token")
                row["stage"] = phase
                continue
            if code in (301, 302, 303, 307, 308) and location:
                # Do not save signed redirect URLs in reports.
                evidence.pop("location", None)
                url = urljoin(url, location)
                continue
            if code not in (200, 206):
                raise ValueError(f"HTTP {code}")
            if phase == "layer blob":
                if "text/html" in response_headers.get("content-type", "").lower():
                    raise ValueError("Layer response was HTML")
                if code == 206 and not re.fullmatch(r"bytes 0-\d+/(?:\d+|\*)",
                                                    response_headers.get("content-range", "")):
                    raise ValueError("Layer response has an invalid Content-Range")
            evidence["seconds"] = monotonic() - before
            return body, evidence
        raise ValueError("Too many registry redirects")

    def validate_body(body, digest):
        if "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest() != digest:
            raise ValueError("OCI digest mismatch")

    manifest_url = base + "/manifests/"
    blob_url = base + "/blobs/"
    body, _ = await get(manifest_url + image["reference"], "manifest", 1_000_000, {"Accept": ACCEPT})
    manifest = json.loads(body)
    if "manifests" in manifest:
        candidates = [entry for entry in manifest["manifests"]
                      if entry.get("platform", {}).get("os") == "linux"
                      and entry.get("platform", {}).get("architecture") == "amd64"]
        if not candidates:
            raise ValueError("No linux/amd64 manifest")
        digest = digest_path(candidates[0]["digest"])
        body, _ = await get(manifest_url + digest, "linux/amd64 manifest", 1_000_000, {"Accept": ACCEPT})
        validate_body(body, digest)
        manifest = json.loads(body)
    config_digest = digest_path(manifest["config"]["digest"])
    body, _ = await get(blob_url + config_digest, "image configuration", 1_000_000)
    validate_body(body, config_digest)
    config = json.loads(body)
    if (config.get("os"), config.get("architecture")) != ("linux", "amd64"):
        raise ValueError("Image configuration is not linux/amd64")
    row["platform"] = "linux/amd64"
    layers = [layer for layer in manifest["layers"] if layer.get("size", 0) > 0]
    if not layers:
        raise ValueError("Image has no downloadable layers")
    layer = max(layers, key=lambda entry: entry["size"])
    size = min(BLOB_LIMIT, layer["size"])
    _, response = await get(blob_url + digest_path(layer["digest"]), "layer blob", size,
                            {"Range": f"bytes=0-{size - 1}"})
    if not response.get("bytes"):
        raise ValueError("Empty layer response")
    row.update(bytes=response["bytes"], mbps=response["bytes"] * 8 / response["seconds"] / 1e6,
               range_honored=response["code"] == 206)


async def registry(ctx):
    start = monotonic()
    checkpoint(ctx, 0, "Starting anonymous registry pulls")
    images = targets("containers-pull")["images"]
    evidence = []
    completed = 0

    async def simulate(image):
        nonlocal completed
        row = {**image, "requests": []}
        evidence.append(row)
        try:
            await asyncio.wait_for(pull(ctx, image, row), 19)
        except (OSError, EOFError, ValueError, KeyError, TypeError, asyncio.TimeoutError) as exc:
            row["error"] = str(exc) or "Registry time limit reached"
            if row.get("host") != image["registry"] and row.get("stage") in ("image configuration", "layer blob"):
                row["cdn_failure"] = row["host"]
        completed += 1
        checkpoint(ctx, completed / len(images), f"{row['name']}: {row.get('error', 'pull simulation succeeded')}")

    await asyncio.gather(*(simulate(image) for image in images))
    success = sum("mbps" in row for row in evidence)
    cdns = sorted({row["cdn_failure"] for row in evidence if row.get("cdn_failure")})
    summary = f"Pull simulation succeeded for {success}/{len(images)} registries"
    if cdns:
        summary += ". CDN failures: " + ", ".join(cdns)
    return result(ctx, "docker.registry", start, summary, {"registries": evidence}, evidence,
                  status=Status.OK if success == len(images) else Status.UNSTABLE if success else Status.UNKNOWN)
