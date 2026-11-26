"""Independent wire-format regressions and diagnostic accounting checks."""
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

executable, pcap_mode, observer_executable = sys.argv[1:]
enabled = pcap_mode == "ON"

# Independently encoded from the RFC header layout, without original fixture helpers.
udp = bytes.fromhex(
    "0000000000000000000000000800"
    "4500001c00000000401100000a0000010a000002"
    "04d2003500080000")
reverse = bytearray(udp)
reverse[26:30], reverse[30:34] = udp[30:34], udp[26:30]
reverse[34:36], reverse[36:38] = udp[36:38], udp[34:36]
arp = bytes(12) + bytes.fromhex("0806") + bytes(28)
icmp = bytearray(udp)
icmp[23] = 1
icmp6 = bytes(12) + bytes.fromhex("86dd6000000000083a40") + bytes(32) + bytes(8)


def capture(records, snaplen=65535, endian="<", nano=True):
    output = struct.pack(endian + "IHHIIII", 0xA1B23C4D if nano else 0xA1B2C3D4,
                         2, 4, 0, 0, snaplen, 1)
    for time, frame, wire_size in records:
        sec, fraction = divmod(time, 1_000_000_000)
        output += struct.pack(endian + "IIII", sec, fraction if nano else fraction // 1000,
                              len(frame), wire_size)
        output += frame
    return output


def run(path, *options):
    return subprocess.run([executable, "--offline", str(path), *options],
                          capture_output=True, timeout=10)


def reconcile(result):
    assert result.returncode == 0, result.stderr
    records = [json.loads(line) for line in result.stderr.splitlines()]
    config, summary = records[0], records[-1]
    rows = list(csv.DictReader(io.StringIO(result.stdout.decode())))
    assert summary["records"] == (summary["decoded"] + sum(summary["excluded"].values())
                                  + sum(summary["rejected"].values())), summary
    assert summary["decoded"] == sum(summary[field] for field in
                                     ("aggregated", "late", "flow_dropped", "reorder_dropped", "overflow"))
    assert summary["rows"] == len(rows)
    assert summary["incomplete_rows"] == sum(row["complete"] == "0" for row in rows)
    assert summary["peak_flows"] <= config["flow_slots"]
    assert summary["peak_reorder"] <= config["reorder_slots"]
    assert summary["source_packet_loss"] is None and summary["source_event_loss"] is None
    assert summary["read_complete"] and summary["output_complete"]
    assert config["diagnostics_schema"] == "sentinel.offline-diagnostics.v2"
    return rows, summary


with tempfile.TemporaryDirectory(prefix="sentinel-acceptance-") as temporary:
    path = Path(temporary) / "fixture.pcap"
    if not enabled:
        path.write_bytes(capture([]))
        result = run(path)
        assert result.returncode == 1 and b"SENTINEL_ENABLE_PCAP=ON" in result.stderr
        print("PASS disabled acceptance adapter")
        sys.exit(0)

    # This fixture catches the over-broad invalidation with an independent wire builder.
    supported = [(0, udp, 42), (1_100_000_000, udp, 42), (2_000_000_000, udp, 42),
                 (3_000_000_000, udp, 42)]
    mixed = sorted(supported + [(500_000_000, arp, len(arp)), (1_150_000_000, icmp, len(icmp)),
                                (1_170_000_000, icmp6, len(icmp6))], key=lambda row: row[0])
    path.write_bytes(capture(supported))
    baseline = run(path)
    reconcile(baseline)
    path.write_bytes(capture(mixed))
    result = run(path)
    rows, summary = reconcile(result)
    assert baseline.stdout == result.stdout
    assert sum(summary["excluded"].values()) == 3 and not summary["capture_degraded"]
    assert summary["corrections"] == 0 and [r["complete"] for r in rows] == ["0", "1", "1", "0"]

    # Malformed/uncertain inputs still invalidate potentially affected TCP/UDP coverage.
    fragment = bytearray(udp)
    fragment[20] = 0x20
    malformed = bytearray(udp)
    malformed[14] = 0x44
    chain = bytes(12) + bytes.fromhex("86dd6000000000503c40") + bytes(32)
    chain += (bytes.fromhex("3c00") + bytes(6)) * 8 + bytes.fromhex("1100") + bytes(6) + udp[34:]
    for value in (udp[:30], fragment, malformed, chain):
        records = sorted(supported + [(1_150_000_000, value, max(len(value), 42))],
                         key=lambda row: row[0])
        path.write_bytes(capture(records))
        rows, summary = reconcile(run(path))
        assert sum(summary["rejected"].values()) == 1 and summary["capture_degraded"]
        assert summary["corrections"] == 1 and rows[-2]["complete"] == "0"

    # A late packet requires a retroactive correction even after a complete row was emitted.
    path.write_bytes(capture(supported + [(1_100_000_001, udp, 42)]))
    result = run(path)
    _, summary = reconcile(result)
    assert summary["late"] == 1
    corrections = [json.loads(line) for line in result.stderr.splitlines()
                   if json.loads(line)["type"] == "coverage_correction"]
    assert corrections[0]["window_start_ns"] == 1_000_000_000
    assert corrections[0]["scope"] == "window"

    # Reconcile every terminal disposition, including admission failures.
    another_flow = bytearray(udp)
    another_flow[34:36] = bytes.fromhex("1388")
    path.write_bytes(capture([(1_000_000_000, udp, 42), (1_000_000_001, another_flow, 42)]))
    _, flow_summary = reconcile(run(path, "--max-flows", "1"))
    _, queue_summary = reconcile(run(path, "--max-reorder", "1"))
    assert flow_summary["flow_dropped"] == 1 and queue_summary["reorder_dropped"] == 1

    # libpcap can trim caplen to snaplen and hide malformed on-disk record envelopes.
    for endian in ("<", ">"):
        for nano in (False, True):
            for wire_size in (42, 58):
                path.write_bytes(capture([(0, udp + bytes(16), wire_size)], snaplen=42,
                                         endian=endian, nano=nano))
                result = run(path)
                assert result.returncode == 1, "oversized raw record was silently normalized"
                assert b'"read_complete":false' in result.stderr
            # Invalid timestamp fractions must fail in their native precision.
            prefix = capture([], endian=endian, nano=nano)
            invalid_fraction = 1_000_000_000 if nano else 1_000_000
            path.write_bytes(prefix + struct.pack(endian + "IIII", 0, invalid_fraction, 42, 42) + udp)
            result = run(path)
            assert result.returncode == 1 and b'"invalid_timestamp":1' in result.stderr

    path.write_bytes(capture([(1_300_000_000, udp, 42), (1_310_000_000, arp, 42),
                              (1_250_000_000, reverse, 42), (1_250_000_000, reverse, 42),
                              (0, udp, 42)]))
    observed = subprocess.run([observer_executable, str(path)], capture_output=True, timeout=10)
    assert observed.returncode == 0, observed.stderr

    # A real failed output descriptor must produce an unsuccessful export.
    if Path("/dev/full").exists():
        with open("/dev/full", "wb") as sink:
            result = subprocess.run([executable, "--offline", str(path)], stdout=sink,
                                    stderr=subprocess.PIPE, timeout=10)
        assert result.returncode == 1 and b'"output_complete":false' in result.stderr

    path.write_bytes(capture(mixed))
    first, second = run(path), run(path)
    assert first.stdout == second.stdout and first.stderr == second.stderr
    reconcile(first)
print("PASS exclusion, loss, reconciliation, framing, packet observer, sink and repeatability regressions")
