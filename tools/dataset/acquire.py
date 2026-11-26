"""Acquire only pinned small pilot artifacts with explicit byte budgets."""
import argparse
import fcntl
import hashlib
import json
import lzma
import os
from pathlib import Path
import struct
import tempfile
import time
import urllib.request

from common import sha256, write_json

MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024


def download(artifact, target):
    if target.exists():
        if sha256(target) != artifact["sha256"]:
            raise ValueError("existing artifact differs from pinned digest")
        return
    if not artifact["url"].startswith("https://"):
        raise ValueError("HTTPS sources are required")
    partial = target.with_name(target.name + '.part')
    offset = partial.stat().st_size if partial.exists() else 0
    if offset > artifact["bytes"]:
        raise ValueError("partial artifact exceeds pinned byte budget")
    if offset == artifact["bytes"] and partial.exists():
        if sha256(partial) != artifact["sha256"]:
            partial.unlink()
            raise ValueError("completed partial SHA-256 mismatch")
        os.replace(partial, target)
        return
    request = urllib.request.Request(artifact["url"], headers={"Range": f"bytes={offset}-"} if offset else {})
    deadline = time.monotonic() + 240
    with urllib.request.urlopen(request, timeout=40) as response:
        if response.status == 206:
            expected_range = f"bytes {offset}-{artifact['bytes']-1}/{artifact['bytes']}"
            if response.headers.get("Content-Range") != expected_range:
                raise ValueError("partial response range differs from pinned artifact")
        elif response.status == 200:
            offset = 0  # Server does not support ranges; only incomplete bytes are replaced.
        else:
            raise ValueError("unexpected download HTTP status")
        if int(response.headers.get("Content-Length", 0)) + offset > artifact["bytes"]:
            raise ValueError("remote artifact exceeds pinned byte budget")
        with partial.open("ab" if offset else "wb") as output:
            while block := response.read(1024 * 1024):
                output.write(block)
                if output.tell() > artifact["bytes"]:
                    raise ValueError("download exceeded pinned byte budget")
                if time.monotonic() > deadline:
                    raise TimeoutError("download deadline exceeded; partial retained for resumption")
    if partial.stat().st_size != artifact["bytes"]:
        raise ValueError("incomplete download retained for resumption")
    if sha256(partial) != artifact["sha256"]:
        partial.unlink()
        raise ValueError("artifact SHA-256 mismatch; invalid partial removed")
    os.replace(partial, target)


def expand(source, target):
    if target.exists():
        return
    decoder = lzma.LZMADecompressor(memlimit=128 * 1024 * 1024)
    temporary = None
    try:
        with open(source, "rb") as compressed, tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
            temporary = Path(output.name)
            count = 0
            while not decoder.eof:
                block = compressed.read(1024 * 1024) if decoder.needs_input else b""
                if not block and decoder.needs_input:
                    raise ValueError("incomplete xz stream")
                decoded = decoder.decompress(block, max_length=1024 * 1024)
                count += len(decoded)
                if count > MAX_EXPANDED:
                    raise ValueError("expanded capture exceeds budget")
                output.write(decoded)
            if decoder.unused_data or compressed.read(1):
                raise ValueError("unexpected concatenated/trailing xz data")
        os.replace(temporary, target)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


def inspect_pcap(path):
    with open(path, "rb") as source:
        header = source.read(24)
    if len(header) != 24:
        raise ValueError("incomplete PCAP header")
    magic = header[:4]
    little = magic in (bytes.fromhex("d4c3b2a1"), bytes.fromhex("4d3cb2a1"))
    big = magic in (bytes.fromhex("a1b2c3d4"), bytes.fromhex("a1b23c4d"))
    if not (little or big):
        raise ValueError("classic PCAP required")
    _, major, minor, _, _, snaplen, link = struct.unpack(("<" if little else ">") + "IHHIIII", header)
    if (major, minor) != (2, 4) or link != 1 or not 0 < snaplen <= 262144:
        raise ValueError("unsupported classic PCAP profile")
    return {"format": "classic-PCAP-2.4", "link_type": link, "snaplen": snaplen,
            "precision": "nanoseconds" if magic in (bytes.fromhex("4d3cb2a1"), bytes.fromhex("a1b23c4d")) else "microseconds"}


def acquire(lock_path, output, max_download=MAX_DOWNLOAD):
    lock = json.loads(Path(lock_path).read_text())
    if lock.get("schema") != "sentinel.acquisition-lock.v1":
        raise ValueError("unsupported acquisition lock")
    expected_bytes = sum(a["bytes"] for s in lock["sessions"] for a in s["artifacts"].values())
    if not 0 < max_download <= 1024**3 or expected_bytes > max_download or expected_bytes != lock["total_download_bytes"]:
        raise ValueError("pilot exceeds total byte budget")
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    with open(output / ".acquisition.lock", "a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with urllib.request.urlopen(lock["license"]["metadata_url"], timeout=30) as response:
            metadata = response.read(1024 * 1024)
        record = json.loads(metadata)
        evidence = {"record_id": record["id"], "doi": record["doi"],
                    "title": record["metadata"]["title"], "version": record["metadata"]["version"],
                    "license": record["metadata"]["license"]["id"]}
        if evidence != lock["license"]["canonical_evidence"] or evidence["license"] != "cc-by-4.0":
            raise ValueError("canonical release identity/license changed")
        write_json(output / "license-evidence.json", evidence)
        if "publisher_distribution" in lock["license"]:
            publisher = lock["license"]["publisher_distribution"]
            download(publisher, output / "publisher-README.md")
            if b"https://creativecommons.org/licenses/by/2.0/" not in (output / "publisher-README.md").read_bytes():
                raise ValueError("publisher license evidence missing")
            if any(not a["url"].startswith(publisher["authorized_prefix"])
                   for entry in lock["sessions"] for a in entry["artifacts"].values()):
                raise ValueError("capture is outside the publisher-authorized distribution")
        sessions = []
        for entry in lock["sessions"]:
            if not entry["id"] or Path(entry["id"]).name != entry["id"] or entry["id"] in (".", ".."):
                raise ValueError("invalid session directory name")
            folder = output / entry["id"]
            folder.mkdir(exist_ok=True)
            files = {}
            for kind, artifact in entry["artifacts"].items():
                name = artifact["download_name"]
                if not name or Path(name).name != name or name in (".", ".."):
                    raise ValueError("invalid artifact basename")
                target = folder / name
                download(artifact, target)
                files[kind] = target
            if entry["artifacts"]["pcap"]["compression"] == "xz":
                capture = folder / "capture.pcap"
                expand(files["pcap"], capture)
            else:
                capture = files["pcap"]
            if sha256(capture) != entry["artifacts"]["pcap"]["expanded_sha256"]:
                raise ValueError("expanded capture SHA-256 differs from the pinned content")
            profile = inspect_pcap(capture)
            session = {k: entry[k] for k in ("id", "device_group", "capture_group", "clock_offset_ns", "tolerance_ns")}
            for kind, path in (("pcap", capture), ("labels", files["labels"]), ("readme", files["readme"])):
                session[kind] = {"path": str(path.relative_to(output)), "sha256": sha256(path),
                                 "url": entry["artifacts"][kind]["url"]}
            session["capture_profile"] = profile
            session["clock_evidence"] = "Paired source files, zero offset hypothesis; pipeline reports exact packet/Zeek-start anchors."
            sessions.append(session)
        manifest = {"schema": "sentinel.dataset-manifest.v1", "origin": lock["origin"],
                    "license": lock["license"], "lock_sha256": sha256(lock_path), "sessions": sessions}
        path = output / "manifest.json"
        if path.exists() and json.loads(path.read_text()) != manifest:
            raise ValueError("existing acquisition manifest differs")
        write_json(path, manifest)
        return manifest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--max-download-mib", type=int, default=32)
    args = parser.parse_args()
    result = acquire(args.lock, args.output, args.max_download_mib * 1024**2)
    print(json.dumps({"sessions": len(result["sessions"]), "manifest": str(Path(args.output) / "manifest.json")}))


if __name__ == "__main__":
    main()
