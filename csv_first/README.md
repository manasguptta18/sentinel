# Known-family v2 local demonstration

[Final v2 report](../docs/research/cicids-csv-first/v2/FINAL_REPORT_V2.md). The new 105-node tree uses **the same nine TCP-flow features** as `sentinel-cic`; no directional extension is needed at runtime. This is an experimental shadow classifier for three supported CICIDS2017 families, not a validated live IDS. The old CSV-first v1 experiment remains documented below.

Run from the repository root on Omarchy/Arch after installing a C++20 compiler, CMake, pkg-config, libpcap and Python 3 (the dashboard server uses only Python standard library modules):

```bash
cmake -S . -B build-v2-local -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON
cmake --build build-v2-local -j2
ctest --test-dir build-v2-local --output-on-failure
python3 -m dashboard.cic_v2_server --binary build-v2-local/sentinel-cic-v2-predict
# Open http://127.0.0.1:8766 on this laptop.
# Optional, with your own authorized classic-PCAP file:
# build-v2-local/sentinel-cic-v2-shadow --offline /path/to/authorized.pcap > /tmp/sentinel-v2.jsonl 2> /tmp/sentinel-v2-summary.jsonl
# python3 -m dashboard.cic_v2_server --binary build-v2-local/sentinel-cic-v2-predict --shadow-summary /tmp/sentinel-v2-summary.jsonl
# Optional passive capture on an interface you are authorized to monitor:
# sudo build-v2-local/sentinel-cic-v2-shadow --authorized-interface YOUR_INTERFACE --seconds 30 --packets 100000 --flow-capacity 4096 > /tmp/sentinel-v2-live.jsonl 2> /tmp/sentinel-v2-live-summary.jsonl
```

The sensor is nonpromiscuous, passive and never blocks traffic. The output is provisional until the final summary. Unsupported, incomplete or loss-affected segments are unknown. A PCAPng file requires an explicit provenance-preserving conversion to classic PCAP for the offline reader. `SENTINEL_ENABLE_PCAP=OFF` supports offline replay and native inference when libpcap headers are unavailable, but cannot capture live traffic. Native inference itself has no Python or ML-library dependency. Research data scripts need the pinned Python requirements and external cached CSVs; they refuse overwriting the frozen experiment. No Friday test rerun is permitted.

---

# CSV-first experimental shadow prototype

This separate experiment classifies CICIDS2017 annotations using nine values derived by the existing C++ finalizer. **Validation targets failed. This is an experimental scoring pipeline, not a validated live detector.** The UNSW model/dashboard remain separate. See ../docs/research/cicids-csv-first/PROTOCOL.md and CHECKPOINT.md.

Native inference needs C++20; optional live input needs Linux/libpcap and pkg-config. Python ML libraries are needed only for dataset preparation/training/reproduction, not deployed scoring. Source CSVs, prepared arrays and trusted joblib artifacts stay outside Git; fitted native coefficients are bundled in generated_selected.hpp. Pickles must only be loaded from your own hash-checked research cache.

```bash
cmake -S . -B build-csv-local -DCMAKE_BUILD_TYPE=Release -DSENTINEL_ENABLE_PCAP=ON
cmake --build build-csv-local -j2
ctest --test-dir build-csv-local --output-on-failure
# Synthetic arithmetic smoke input; this is not detection-quality evidence.
printf '%s\n' 'duration_s,packets,payload_bytes,payload_max,payload_mean,mean_gap_s,minority_packet_fraction,payload_bytes_per_s,packets_per_s' > /tmp/sentinel-nine.csv
printf '3,2,25,5,8\n' | ./build-csv-local/sentinel-cic-features >> /tmp/sentinel-nine.csv
./build-csv-local/sentinel-csv-predict /tmp/sentinel-nine.csv
# Own classic-PCAP recording; PCAPng requires explicit conversion with provenance.
# ./build-csv-local/sentinel-cic-shadow --offline /path/to/authorized.pcap
# Local operator: select an interface you are authorized to monitor. Non-promiscuous, no injection.
# IFACE=enp3s0
# sudo ./build-csv-local/sentinel-cic-shadow --authorized-interface "$IFACE" --seconds 30 --packets 100000 --flow-capacity 4096
```

On Omarchy/Arch, prerequisite package names are base-devel, cmake, pkgconf and libpcap. This procedure does not install packages or grant capabilities automatically. Use PCAP=OFF for dependency-free recorded classic-PCAP/native scoring; that binary rejects live input. The Linux any cooked device, unsupported link types, IPv6/UDP and incomplete/timeout/RST-only sessions are outside the verified live profile. Unknown/lost observations are not normal predictions. Capture errors/nonzero status or coverage_lost invalidate that capture's provisional scores. Source/global packet loss can remain unknown; zero reported drops is not proof of upstream completeness. Loss/capacity conditions require a new session to recover conservatively.

The nominal frozen LR threshold is0.7. Scores within1e-12 of it are unknown (-1 in standalone CSV output). Probabilities are uncalibrated dataset-trained scores. JSON shadow predictions are provisional until the capture summary; stderr contains summary/capture diagnostics. No blocking or enforcement occurs. Whole completed segments are scored at first FIN, not continuously during an ongoing attack. The original CSV's warm-start/appendix/timeout memberships and surplus-byte accounting differ from clean live segments. **Dataset classification scores do not establish live intrusion-detection accuracy.** Offload, observation point, class prevalence and unseen behaviours add domain shift. Actual laptop/live-resource checks remain local; cloud tests use recorded traffic and link-time libpcap fixtures only.

To reproduce research in a NEW cache (never overwrite a consumed experiment): create a Python environment, install requirements.txt, then run python -m csv_first.data --cache CACHE --reuse EXISTING_CSV_CACHE --binary build-csv-local/sentinel-cic-features and python -m csv_first.train --cache CACHE with OPENBLAS_NUM_THREADS=1,OMP_NUM_THREADS=1,MKL_NUM_THREADS=1. Reuse paths are optional caches for original Tuesday/Wednesday/Thursday-morning CSVs; missing members use strict pinned HTTP ranges. Source ZIP directory/CRC/observed SHA receipts are retained. No PCAP campaign is launched. Fit refuses an existing FROZEN.json. Audit duplicates/conflicts before interpreting results. Export with python -m csv_first.export --cache CACHE --out OUT; do not replace a consumed experiment's frozen headers. Freeze/commit artifacts and the numeric policy before calling final_eval exactly once. The exclusive TEST_LEDGER.json prevents reevaluation. See final_eval.py for the explicit gate. Benchmark/parity commands use training/validation only; the test is not a tuning resource.

Optional research test registration: configure with -DSENTINEL_ENABLE_CSV_TESTS=ON after installing Python requirements. The default C++ build does not require scikit-learn. Run python -m unittest csv_first.test_pipeline csv_first.test_live -v with SENTINEL_CSV_BUILD pointing to the chosen build. Four live-adapter tests skip when libpcap fixtures are not built; no test opens a real interface. The recorded125-segment regression is optional when its external cache is absent.
