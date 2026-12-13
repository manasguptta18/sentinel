"""Measure the native sensor on an authorized laptop interface; no traffic generation."""
import argparse
import json
import time
from pathlib import Path

from .live_monitor import LiveMonitor


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="auto")
    parser.add_argument("--sensor", type=Path, default=Path("/usr/local/libexec/sentinel/sentinel-realtime"))
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--packets", type=int, default=100000)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not 5 <= args.seconds <= 300 or not 1 <= args.packets <= 10000000 or args.out.exists():
        parser.error("Choose 5–300 seconds, a bounded packet limit, and a new output path")
    monitor = LiveMonitor(args.sensor, args.interface, args.out.parent / ".sentinel-benchmark-state",
                          seconds=args.seconds, packets=args.packets)
    monitor.start()
    samples = []
    try:
        while True:
            state = monitor.snapshot()
            samples.append({"elapsed_s": time.time() - monitor.started,
                            "cpu_one_core_percent": state["cpu_one_core_percent"],
                            "rss_kib": state["rss_kib"], "records": state["progress"]["records"]})
            if state["phase"] in ("complete", "error"):
                break
            time.sleep(.5)
    except KeyboardInterrupt:
        monitor.stop()
        raise SystemExit("Interrupted; incomplete benchmark was not saved")
    result = {"scope": "passive rule sensor on the resolved local interface; no traffic generation; verify hardware provenance separately",
              "interface": state["interface"], "configured_seconds": args.seconds,
              "configured_packet_limit": args.packets,
              "state": state["phase"], "summary": state["summary"], "resource": state["resource"],
              "error": state["error"], "samples": samples}
    if state["resource"] and state["summary"]:
        wall = state["resource"]["wall_s"]
        result["observed_packets_per_s"] = state["summary"]["records"] / wall if wall > 0 else None
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    args.out.chmod(0o600)
    print(f"Saved {args.out}: {state['phase']}, {state['progress']['records']} packets")
    if state["phase"] != "complete":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
