"""Check the existing ten C++ features on hand-specified synthetic IPv4/IPv6 PCAPs.

Software-contract evidence only: not DIAD/native CSV parity, labels or detection.
No interface is opened. Requires a libpcap-enabled existing sentinel executable.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

FEATURES = ('protocol', 'packets', 'ip_bytes', 'min_ip_bytes', 'max_ip_bytes',
            'mean_ip_bytes', 'span_ms', 'mean_gap_ms',
            'minor_direction_fraction', 'is_bidirectional')


def packet(version, tcp, payload_bytes=0, reverse=False, extension=False):
    """Construct Ethernet/IP headers independently of the production decoder."""
    size = 20 if tcp else 8
    transport = bytearray(size + payload_bytes)
    struct.pack_into('!HH', transport, 0, *((2000, 1000) if reverse else (1000, 2000)))
    if tcp:
        transport[12:16] = bytes((0x50, 0x12, 0x10, 0))
    else:
        struct.pack_into('!H', transport, 4, len(transport))
    protocol = 6 if tcp else 17
    if version == 4:
        ip = bytearray(20)
        ip[0], ip[8], ip[9] = 0x45, 64, protocol
        struct.pack_into('!H', ip, 2, 20 + len(transport))
        ip[12:16], ip[16:20] = (bytes((10, 0, 0, n)) for n in ((2, 1) if reverse else (1, 2)))
        extra = b''
    else:
        ip = bytearray(40)
        ip[0], ip[6], ip[7] = 0x60, 60 if extension else protocol, 64
        ip[8:24], ip[24:40] = (bytes(15) + bytes((n,)) for n in ((2, 1) if reverse else (1, 2)))
        extra = bytes((protocol, 0)) + bytes(6) if extension else b''
        struct.pack_into('!H', ip, 4, len(extra) + len(transport))
    return bytes(12) + struct.pack('!H', 0x0800 if version == 4 else 0x86dd) + ip + extra + transport


def verify(engine):
    results = []
    with tempfile.TemporaryDirectory(prefix='sentinel-ip-contract-') as directory:
        for version, tcp, extension in ((4, False, False), (4, True, False),
                                        (6, False, False), (6, True, False),
                                        (6, False, True), (6, True, True)):
            frames = [packet(version, tcp, n, rev, extension) for n, rev in
                      ((0, False), (0, False), (10, True), (20, True), (0, False), (0, False))]
            times = (0, 1_100_000_000, 1_200_000_000, 1_300_000_000, 2_000_000_000, 3_000_000_000)
            data = struct.pack('<IHHIIII', 0xa1b23c4d, 2, 4, 0, 0, 65535, 1)
            for timestamp, frame in zip(times, frames):
                seconds, nanos = divmod(timestamp, 1_000_000_000)
                data += struct.pack('<IIII', seconds, nanos, len(frame), len(frame)) + frame
            path = Path(directory) / 'input.pcap'
            path.write_bytes(data)
            runs = [subprocess.run([str(engine), '--offline', str(path)], capture_output=True,
                                   timeout=15, check=True) for _ in range(2)]
            if (runs[0].stdout, runs[0].stderr) != (runs[1].stdout, runs[1].stderr):
                raise AssertionError('nondeterministic export')
            rows = list(csv.DictReader(io.StringIO(runs[0].stdout.decode())))
            row = next(r for r in rows if r['window_start_ns'] == '1000000000')
            # Hand-derived expectation: three packets, gaps100/100ms, sizes H,H+10,H+20.
            header = (20 if version == 4 else 40) + (20 if tcp else 8) + (8 if extension else 0)
            expected = (6 if tcp else 17, 3, 3*header+30, header, header+20,
                        header+10, 200, 100, 1/3, 1)
            # The schema explicitly exports float32. Compare after the same numeric representation conversion.
            expected_text = tuple(float(struct.unpack('f', struct.pack('f', x))[0]) for x in expected)
            observed = tuple(float(row[name]) for name in FEATURES)
            for actual, wanted in zip(observed, expected_text):
                if abs(actual-wanted) > max(1e-8, abs(wanted)*5e-9):
                    raise AssertionError((version, tcp, extension, observed, expected_text))
            summary = json.loads(runs[0].stderr.splitlines()[-1])
            if summary['decoded'] != 6 or summary['aggregated'] != 6 or row['complete'] != '1':
                raise AssertionError('unexpected coverage')
            results.append({'ip_version':version, 'protocol':6 if tcp else 17,
                            'ipv6_destination_extension':extension, 'records':6,
                            'pcap_sha256':hashlib.sha256(data).hexdigest(),
                            'feature_csv_sha256':hashlib.sha256(runs[0].stdout).hexdigest(),
                            'expected_main_window':dict(zip(FEATURES, expected_text)),
                            'deterministic_repeats':2, 'result':'pass'})
    return {'schema':'sentinel.ip-contract-probe.v1', 'evidence_kind':'synthetic software contract only',
            'engine_sha256':hashlib.sha256(engine.read_bytes()).hexdigest(),
            'native_diad_parity':False, 'labelled_ipv6_detection_verified':False, 'cases':results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output must be new; existing evidence is preserved')
    result = verify(args.engine.resolve())
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    print('PASS: six IPv4/IPv6 TCP/UDP cases, ten existing features, deterministic repeats')


if __name__ == '__main__':
    main()
