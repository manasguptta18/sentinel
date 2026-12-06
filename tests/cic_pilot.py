"""Replay the existing filtered pilot capture and check every binary64 value."""
import csv
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

binary, capture = sys.argv[1:]
witnesses = Path(__file__).resolve().parents[1] / (
    "docs/research/cicids-live/hf-pilot/feature-witnesses.jsonl"
)
expected = [json.loads(line) for line in witnesses.read_text().splitlines()]
offsets = sorted({offset for witness in expected for offset in witness["packet_offsets"]})
ordinal = {offset: index for index, offset in enumerate(offsets)}
rows = {
    ordinal[witness["packet_offsets"][0]]: witness for witness in expected
}
result = subprocess.run([binary, capture], check=True, capture_output=True, text=True, timeout=30)
seen = set()
checks = 0
for row in csv.DictReader(io.StringIO(result.stdout)):
    key = int(row["first_record"])
    witness = rows[key]
    assert key not in seen and row["schema"] == "sentinel.cic.tcp-segment.v1"
    seen.add(key)
    assert int(row["last_record"]) == ordinal[witness["packet_offsets"][-1]]
    for field, value in witness["features"].items():
        assert struct.pack("d", float(row[field])) == struct.pack("d", value), (
            witness["csv_ordinal"], field, row[field], value
        )
        checks += 1
assert len(seen) == len(expected) == 125 and checks == 1125
assert "records=3856 rows=125 emitted_packets=3856" in result.stderr
assert all(line.endswith("=0") for line in result.stderr.splitlines() if line.startswith("unknown."))
print(f"{len(seen)} segment identities and {checks} binary64 values match")
