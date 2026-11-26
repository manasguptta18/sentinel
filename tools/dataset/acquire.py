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
import urllib.request

from common import sha256, write_json

MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024


def download(artifact, target):
    if target.exists():
        if sha256(target) != artifact["sha256"]:
            raise ValueError("existing artifact differs from pinned digest")
        return
    if not artifact["url"].startswith("https://"):
        raise ValueError("HTTPS sources are required")
    temporary = None
    try:
        with urllib.request.urlopen(artifact["url"], timeout=40) as response:
            if int(response.headers.get("Content-Length", 0)) > artifact["bytes"]:
                raise ValueError("remote artifact exceeds pinned byte budget")
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as output:
                temporary = Path(output.name)
                size = 0
                digest = hashlib.sha256()
                while block := response.read(1024 * 1024):
                    size += len(block)
                    if size > artifact["bytes"]:
                        raise ValueError("download exceeded pinned byte budget")
                    digest.update(block)
                    output.write(block)
        if size != artifact["bytes"] or digest.hexdigest() != artifact["sha256"]:
            raise ValueError("artifact byte count or SHA-256 mismatch")
        os.replace(temporary, target)
    finally:
        if temporary and temporary.exists():
            temporary.unlink()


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


def acquire(lock_path, output):
    lock = json.loads(Path(lock_path).read_text())
    if lock.get("schema") != "sentinel.acquisition-lock.v1":
        raise ValueError("unsupported acquisition lock")
    expected_bytes = sum(a["bytes"] for s in lock["sessions"] for a in s["artifacts"].values())
    if expected_bytes > MAX_DOWNLOAD or expected_bytes != lock["total_download_bytes"]:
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
    args = parser.parse_args()
    result = acquire(args.lock, args.output)
    print(json.dumps({"sessions": len(result["sessions"]), "manifest": str(Path(args.output) / "manifest.json")}))


if __name__ == "__main__":
    main()
