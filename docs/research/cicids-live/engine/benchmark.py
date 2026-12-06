"""Measure offline replay in fresh Linux child processes on a cached pilot capture."""
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time

binary, capture = map(lambda arg: str(Path(arg).resolve()), sys.argv[1:3])
repetitions = 200
packets = 3856
samples = []
with open(os.devnull, "wb") as quiet:
    for i in range(repetitions + 5):
        before = time.perf_counter()
        pid = os.posix_spawn(binary, [binary, capture], os.environ, file_actions=[
            (os.POSIX_SPAWN_DUP2, quiet.fileno(), 1),
            (os.POSIX_SPAWN_DUP2, quiet.fileno(), 2),
        ])
        _, status, usage = os.wait4(pid, 0)
        if os.waitstatus_to_exitcode(status) != 0:
            raise RuntimeError("replay failed")
        if i >= 5:
            samples.append((time.perf_counter() - before, usage.ru_utime, usage.ru_stime, usage.ru_maxrss))

wall, user, system, memory = zip(*samples)
cpu = sum(user) + sum(system)
print(json.dumps({
    "scope": "Linux fresh child per cached offline replay including startup, input, decode, aggregation, and CSV formatting to /dev/null",
    "machine": platform.machine(),
    "kernel": platform.release(),
    "capture_sha256": hashlib.sha256(Path(capture).read_bytes()).hexdigest(),
    "executable_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
    "replays": repetitions, "warmups": 5, "packets_per_replay": packets,
    "total_packets": packets * repetitions, "total_wall_seconds": sum(wall),
    "total_user_cpu_seconds": sum(user), "total_system_cpu_seconds": sum(system),
    "cpu_percent_of_one_core": 100 * cpu / sum(wall),
    "packets_per_wall_second": packets * repetitions / sum(wall),
    "median_replay_ms": 1000 * statistics.median(wall),
    "median_peak_rss_kib": statistics.median(memory), "max_peak_rss_kib": max(memory)
}, indent=2))
