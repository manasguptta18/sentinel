"""Exercise capture-envelope failures and both byte orders through the offline CLI."""
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(data):
    capture.write_bytes(data)
    return subprocess.run([sys.argv[1], str(capture)], capture_output=True, text=True, timeout=10)


with TemporaryDirectory() as directory:
    capture = Path(directory) / "probe.pcap"
    for endian in ("<", ">"):
        header = struct.pack(endian + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 64, 1)
        valid = run(header)
        assert valid.returncode == 0 and "records=0 rows=0" in valid.stderr
        for broken in (
            header + b"\0",
            header + struct.pack(endian + "4I", 0, 1_000_000, 0, 0),
            header + struct.pack(endian + "4I", 0, 0, 65, 65),
            header + struct.pack(endian + "4I", 0, 0, 4, 4) + b"\0",
            b"\x0a\x0d\x0d\x0a" + header,
        ):
            failed = run(broken)
            assert failed.returncode == 2 and "coverage_lost=1" in failed.stderr
