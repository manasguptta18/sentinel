"""Shared metadata contracts. Feature values are supplied exclusively by C++."""
import hashlib
import ipaddress
import json
from decimal import Decimal
from pathlib import Path

FEATURES = (
    "protocol", "packets", "ip_bytes", "min_ip_bytes", "max_ip_bytes",
    "mean_ip_bytes", "span_ms", "mean_gap_ms", "minor_direction_fraction", "is_bidirectional",
)
ECO = ("protocol", "packets", "ip_bytes", "minor_direction_fraction")


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


def ns(value):
    if len(value) > 128:
        raise ValueError("timestamp/duration text exceeds precision budget")
    number = Decimal(value)
    if not number.is_finite() or number < 0:
        raise ValueError("timestamp/duration must be nonnegative and finite")
    _, digits, exponent = number.as_tuple()
    coefficient = int("".join(map(str, digits)))
    if coefficient == 0:
        return 0
    power = exponent + 9
    if power >= 0:
        if len(str(coefficient)) + power > 19:
            raise ValueError("timestamp/duration exceeds signed 64-bit range")
        result = coefficient * 10**power
    else:
        if -power > len(digits):
            raise ValueError("timestamp/duration has sub-nanosecond precision")
        result, remainder = divmod(coefficient, 10**(-power))
        if remainder:
            raise ValueError("timestamp/duration has sub-nanosecond precision")
    if result > 2**63 - 1:
        raise ValueError("timestamp/duration exceeds signed 64-bit range")
    return result


def address(value):
    parsed = ipaddress.ip_address(value)
    return parsed.version, (parsed.packed + bytes(12) if parsed.version == 4 else parsed.packed).hex()


def key(version, protocol, domain, source, source_port, destination, destination_port):
    if int(version) not in (4, 6) or int(protocol) not in (6, 17) or not 0 <= int(domain) < 2**32:
        raise ValueError("invalid canonical flow metadata")
    if not 0 <= int(source_port) <= 65535 or not 0 <= int(destination_port) <= 65535:
        raise ValueError("invalid transport port")
    first, second = sorted(((source, int(source_port)), (destination, int(destination_port))))
    return json.dumps([int(version), int(protocol), int(domain), first, second], separators=(",", ":"))


def event_key(row):
    return key(row["ip_version"], row["protocol"], row["domain"], row["source"],
               row["source_port"], row["destination"], row["destination_port"])


def feature_key(row):
    return key(row["ip_version"], row["protocol"], row["domain"], row["endpoint_a"],
               row["port_a"], row["endpoint_b"], row["port_b"])


def load_manifest(path):
    path = Path(path).resolve()
    manifest = json.loads(path.read_text())
    if manifest.get("schema") != "sentinel.dataset-manifest.v1":
        raise ValueError("unsupported manifest schema")
    sessions = manifest["sessions"]
    ids = [s["id"] for s in sessions]
    if not sessions or len(ids) != len(set(ids)):
        raise ValueError("session IDs must be unique and nonempty")
    for session in sessions:
        if not session["id"] or not session["device_group"] or not session["capture_group"]:
            raise ValueError("session, device and capture groups are required")
        for name in ("pcap", "labels"):
            artifact = session[name]
            if len(artifact["sha256"]) != 64:
                raise ValueError("artifact SHA-256 is required")
            artifact["resolved_path"] = str((path.parent / artifact["path"]).resolve())
            if sha256(artifact["resolved_path"]) != artifact["sha256"]:
                raise ValueError(f"artifact checksum mismatch for {session['id']} {name}")
        for field in ("clock_offset_ns", "tolerance_ns"):
            if type(session.get(field, 0)) is not int:
                raise ValueError("integer clock policy required")
        if session.get("tolerance_ns", 0) > 1_000_000:
            raise ValueError("label tolerance exceeds 1 ms policy limit")
        if (session.get("clock_offset_ns", 0) != 0 or session.get("tolerance_ns", 0) != 0) and not session.get("clock_evidence"):
            raise ValueError("a nonzero clock offset or tolerance requires alignment evidence")
        if session.get("tolerance_ns", 0) < 0:
            raise ValueError("negative label tolerance")
    return manifest
