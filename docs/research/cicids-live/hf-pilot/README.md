# Reproduce the bounded Hugging Face pilot

Read [the report](../HF_PACKET_VERIFICATION.md) first. This is research verification,not a deployed detector or training pipeline. Python3 standard library is sufficient for packet/CSV checks; a C++20 compiler is needed for the preserved decoder probe. No ML package,PyArrow,VM,privilege or network capture is needed.

The scripts accept only pinned sources and exact bounded ranges. They enforce a128MiB dataset response-body read budget,validate HTTP206/Content-Range,verify cached range hashes,and never fall back to a whole recording. Existing successful chunks are reused. A fresh run transfers about72MiB,extracts a174.7MB Tuesday CSV,and needs roughly400MiB of temporary storage plus Python runtime memory. Discovery used more ranges;the replay uses proven source offsets. Do not delete existing source caches to repeat this task.

## Cached cloud reproduction

The completed task cache is `/workspace/work/hf-cic-parity`. It contains raw source ranges,extracted CSVs,comparisons and packet fixtures. None is a deployable training dataset. Reuse it:

```bash
export SENTINEL_CIC_PILOT_DIR=/workspace/work/hf-cic-parity
research_dir=docs/research/cicids-live/hf-pilot
timeout 180 python3 "$research_dir/run_pilot.py"
python3 "$research_dir/test_pilot.py"
```

## Fresh local replay

From the SENTINEL repository root:

```bash
research_dir=docs/research/cicids-live/hf-pilot
pilot_dir=$(mktemp -d)
export SENTINEL_CIC_PILOT_DIR="$pilot_dir"
timeout 180 python3 "$research_dir/run_pilot.py"
python3 "$research_dir/test_pilot.py"
```

If the outer timeout or a source timeout stops acquisition,rerun with the **same** `SENTINEL_CIC_PILOT_DIR`;verified chunks are retained. A cached identity/hash failure requires investigation,not ignoring the error. A modified mirror/revision must not silently replace the pinned sources. No automatic installation or system configuration occurs.

Expected:125 uniquely matched TCP legacy first-FIN segments,115 BENIGN/10 FTP-Patator-labelled,1,125/1,125 derived-feature values equal,13 research tests. The CSV lookup preserves ambiguous joins as exclusions;counts/features are not used to choose a matching label. The source contains another attack family but this pilot did not verify it.

## Preserved C++ decoder check

The report's3856-packet C++ check used a classic-PCAP **research container** assembled from all admitted EPBs,without changing frame bytes,caplen,wirelen,timestamp precision or packet order. It is stored in the completed cloud cache as `verified-125-segments.pcap`;the two much smaller extracted PCAPng fixtures are recreated by `run_pilot.py`. `run_pilot.py` invokes the committed `make_probe_input.py` to recreate it;bulk capture data stays outside Git.

After either cached or fresh replay,these commands call and verify the unchanged decoder:

```bash
research_dir=docs/research/cicids-live/hf-pilot
c++ -std=c++20 -O2 -I src "$research_dir/decoder_probe.cpp" \
  src/capture/decoder.cpp src/capture/packet.cpp -o "$SENTINEL_CIC_PILOT_DIR/decoder-probe"
python3 "$research_dir/check_decoder.py" --binary "$SENTINEL_CIC_PILOT_DIR/decoder-probe"
```

The decoder emits addresses in its preserved16-byte hex representation. Its `ip_bytes` are intentionally IP-layer bytes,not the new proposed transport-payload measurement. This test does not make the old one-second engine a CIC-compatible aggregator. The native offline reader still rejects PCAPng by design.

Sanitizer verification used the same probe with `-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie -no-pie`;Release and sanitizer output files matched. These flags require local compiler/runtime support. No new model or consumed test is needed.

## Evidence layout

- `results.json`:packet reconciliation,join exclusions,27-column comparison totals and sample provenance.
- `witnesses.jsonl`:per-segment source row hash,tuple/time,all packet byte offsets,layer totals,flag discrepancies and computed values.
- `feature-parity.json`, `feature-witnesses.jsonl`:explicit clean nine-feature adapter parity;not an independent train/test split.
- `ranges.json`:all discovery request ranges,actual body sizes and hashes. Original daily-file hashes are advertised LFS identities,not locally measured full-file hashes.
- Mirror cards/API inventories and `bvsam-schema.json`:provenance/schema evidence. The bvsam viewer is not revision-addressed and its row filter timed out;no converted values were used for parity.
- Test logs,decoder receipt,source ZIP receipt and `verification.json`:measured checks and preservation.

`sentinel-cicids2017-pilot-samples.tar.gz` is a separate9KiB-scale download,containing two raw PCAPng witness segments,paired original row bytes and source manifests. Its checksum is in `sample-download.json`. It is not committed as raw capture data and is not suitable by itself for model training. BENIGN/FTP-Patator are source labels;this tool does not independently establish exploit success or perform attack traffic.
