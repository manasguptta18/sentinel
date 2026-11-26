"""Small deterministic classic-PCAP fixtures generated in a temporary directory."""
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

binary = sys.argv[1]
enabled = sys.argv[2] == "ON"
checks = 0


def check(condition, message):
    global checks
    checks += 1
    if not condition:
        raise AssertionError(message)


def run(*args):
    return subprocess.run([binary, *map(str, args)], capture_output=True, timeout=10)


def frame(ipv6=False, tcp=False, reverse=False):
    ip = bytearray(40 if ipv6 else 20)
    ip[0] = 0x60 if ipv6 else 0x45
    size = 20 if tcp else 8
    struct.pack_into("!H", ip, 4 if ipv6 else 2, size if ipv6 else len(ip) + size)
    ip[6 if ipv6 else 9] = 6 if tcp else 17
    src, dst = (2, 1) if reverse else (1, 2)
    ip[23 if ipv6 else 15] = src
    ip[39 if ipv6 else 19] = dst
    transport = bytearray(size)
    ports = (2000, 1000) if reverse else (1000, 2000)
    struct.pack_into("!HH", transport, 0, *ports)
    if tcp:
        transport[12] = 0x50
    else:
        struct.pack_into("!H", transport, 4, size)
    return bytes(12) + struct.pack("!H", 0x86DD if ipv6 else 0x0800) + ip + transport


def pcap(records, endian="<", nano=True, link=1, snaplen=65535):
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    data = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, snaplen, link)
    for ns, payload, original in records:
        sec, fractional = divmod(ns, 1_000_000_000)
        if not nano:
            fractional //= 1000
        data += struct.pack(endian + "IIII", sec, fractional, len(payload), original) + payload
    return data


with tempfile.TemporaryDirectory(prefix="sentinel-") as temporary:
    root = Path(temporary)
    capture = root / "golden.pcap"
    packet = frame()
    capture.write_bytes(pcap([(0, packet, len(packet))]))
    if not enabled:
        result = run("--offline", capture)
        check(result.returncode == 1, "disabled adapter succeeded")
        check(b"SENTINEL_ENABLE_PCAP=ON" in result.stderr, "missing dependency advice")
        check(not result.stdout, "disabled adapter emitted features")
    else:
        records = [
            (0, packet, len(packet)),
            (1_100_000_000, packet, len(packet)),
            (1_200_000_000, frame(reverse=True), len(packet)),
            (1_200_000_000, frame(reverse=True), len(packet)),
            (2_000_000_000, packet, len(packet)),
            (3_000_000_000, packet, len(packet)),
        ]
        expected_features = ["17", "3", "84", "28", "28", "28", "100", "50", "0.333333343", "1"]
        golden = None
        for endian in ("<", ">"):
            for nano in (False, True):
                capture.write_bytes(pcap(records, endian=endian, nano=nano))
                first = run("--offline", capture)
                second = run("--offline", capture)
                check(first.returncode == 0, first.stderr.decode())
                check(first.stdout == second.stdout and first.stderr == second.stderr, "nondeterminism")
                rows = list(csv.reader(io.StringIO(first.stdout.decode())))
                check(len(rows) == 5, "wrong row count")
                check(rows[2][8] == "1" and rows[2][9:] == expected_features, "golden features")
                check([row[8] for row in rows[1:]] == ["0", "1", "1", "0"], "coverage")
                summary = json.loads(first.stderr.splitlines()[-1])
                check(summary["records"] == 6 and summary["aggregated"] == 6, "summary")
                if golden is None:
                    golden = first.stdout
                check(first.stdout == golden, "endianness/precision changed golden output")

        # Canonical key ordering within each window, independently of input arrival order.
        other = bytearray(packet)
        struct.pack_into("!H", other, 34, 500)
        capture.write_bytes(pcap([(1_000_000_000, packet, 42), (1_000_000_001, other, 42)]))
        result = run("--offline", capture)
        rows = list(csv.DictReader(io.StringIO(result.stdout.decode())))
        check([row["port_a"] for row in rows] == ["500", "1000"], "canonical row order")

        for ipv6 in (False, True):
            for tcp in (False, True):
                value = frame(ipv6, tcp)
                capture.write_bytes(pcap([(1_000_000_001, value, len(value))]))
                result = run("--offline", capture)
                check(result.returncode == 0, "valid protocol capture failed")
                rows = list(csv.DictReader(io.StringIO(result.stdout.decode())))
                check(rows[0]["ip_version"] == ("6" if ipv6 else "4"), "IP version")
                check(rows[0]["ip_bytes"] == str(len(value) - 14), "IP bytes")
                check(rows[0]["protocol"] == ("6" if tcp else "17"), "transport")
                check(rows[0]["span_ms"] == "0" and rows[0]["mean_gap_ms"] == "0", "singleton")

        capture.write_bytes(pcap([(1_000_000_000, packet[:30], len(packet))]))
        result = run("--offline", capture)
        summary = json.loads(result.stderr.splitlines()[-1])
        check(summary["rejected"]["truncated_header"] == 1 and summary["rows"] == 0, "truncated header")
        payload_packet = bytearray(packet + bytes(16))
        struct.pack_into("!H", payload_packet, 16, 44)
        struct.pack_into("!H", payload_packet, 38, 24)
        capture.write_bytes(pcap([(1_000_000_000, payload_packet[:42], 58)]))
        result = run("--offline", capture)
        summary = json.loads(result.stderr.splitlines()[-1])
        check(summary["capture_truncated"] == 1 and summary["aggregated"] == 1,
              "safe payload truncation accounting")
        fragment = bytearray(packet)
        struct.pack_into("!H", fragment, 20, 0x2000)
        capture.write_bytes(pcap([(0, fragment, 42)]))
        result = run("--offline", capture)
        check(json.loads(result.stderr.splitlines()[-1])["rejected"]["fragmented"] == 1, "fragment counter")

        capture.write_bytes(pcap([(0, packet, 42), (3_000_000_000, packet, 42), (0, packet, 42)]))
        result = run("--offline", capture)
        summary = json.loads(result.stderr.splitlines()[-1])
        check(summary["late"] == 1 and summary["capture_degraded"], "late handling")
        correction = [json.loads(line) for line in result.stderr.splitlines()
                      if json.loads(line)["type"] == "coverage_correction"]
        check(correction[0]["window_start_ns"] == 0, "late correction missing")

        capture.write_bytes(pcap([(1_000_000_000, packet, 42), (1_000_000_001, packet, 42)]))
        result = run("--offline", capture, "--max-reorder", "1")
        check(json.loads(result.stderr.splitlines()[-1])["reorder_dropped"] == 1, "queue capacity")
        capture.write_bytes(pcap([(1_000_000_000, packet, 42), (1_000_000_001, other, 42)]))
        result = run("--offline", capture, "--max-flows", "1")
        check(json.loads(result.stderr.splitlines()[-1])["flow_dropped"] == 1, "table capacity")

        capture.write_bytes(pcap([]))
        result = run("--offline", capture)
        check(result.returncode == 0 and json.loads(result.stderr.splitlines()[-1])["rows"] == 0,
              "empty capture")

        failures = {
            "empty": b"",
            "pcapng": bytes.fromhex("0a0d0d0a") + bytes(24),
            "link": pcap([], link=101),
            "snaplen": pcap([], snaplen=0xFFFFFFFF),
            "bad-version": pcap([])[:4] + struct.pack("<HH", 9, 0) + pcap([])[8:],
            "short-record-header": pcap([]) + bytes(5),
            "short-record-data": pcap([(0, packet, 42)])[:-1],
            "oversized-record": pcap([]) + struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF),
            "bad-time": pcap([]) + struct.pack("<IIII", 0, 1_000_000_000, 42, 42) + packet,
        }
        for label, data in failures.items():
            capture.write_bytes(data)
            result = run("--offline", capture)
            check(result.returncode == 1 and result.stderr, "accepted bad capture " + label)
            if label == "bad-time":
                check(b'"invalid_timestamp":1' in result.stderr, "missing timestamp counter")
            if label in ("short-record-header", "short-record-data", "oversized-record", "bad-time"):
                check(b'"read_complete":false' in result.stderr, "missing read failure " + label)

    for args in [
        ("--offline", capture, "--max-flows", "0"),
        ("--offline", capture, "--max-flows", "-1"),
        ("--offline", capture, "--max-flows", "65537"),
        ("--offline", capture, "--max-flows", "1x"),
        ("--offline", capture, "--unknown", "1"),
        ("--offline", capture, "--max-reorder"),
    ]:
        check(run(*args).returncode == 2, "invalid option accepted")
    check(run("--offline", root / "missing.pcap").returncode == 1, "missing file")
print(f"{checks} integration checks passed")
