# Progress

## 2026-11-25 · Phase 1

The C++20 CLI foundation, test harness, dataset comparison and design are complete. No kernel programs were attached, no live capture was opened, and no dataset archives were downloaded. CMake was installed without root in a workspace-local Python virtual environment. No system packages were changed.

## Development environment

| Check | Observed |
| --- | --- |
| Distribution and kernel | Debian GNU/Linux 13.7 (trixie), Linux 6.18.57 |
| CPU | x86_64, AMD EPYC 9V74, three logical CPUs visible, cgroup CPU quota equivalent to two logical CPUs |
| RAM and disk | 9.7 GiB visible RAM, 9.2 GiB available at inspection, 8 GiB cgroup memory limit, zero swap, about 7.5 GiB free in the workspace |
| Build tools | GCC/G++ 14.2.0, GNU Make 4.4.1, Git 2.56.1, Python 3.12.14, pkg-config 1.8.1, GNU readelf 2.44. CMake and CTest 3.31.6 from the workspace venv. |
| Other development tools | ip/tc from iproute2 6.15.0. Clang, Clang++, Ninja, bpftool, tcpdump, ethtool, LLVM objdump and perf absent from PATH. UAPI `linux/bpf.h` present, matching kernel build tree absent from its standard path. |
| eBPF | `CONFIG_BPF=y` and `CONFIG_BPF_SYSCALL=y`. JIT disabled. Effective and bounding capability masks zero. Seccomp filter mode active. `kernel.unprivileged_bpf_disabled=0` alone says little about access to networking hooks. Loading untested. |
| XDP | Two visible Ethernet NICs use virtio-net. Native and generic XDP attachment unverified. AF_XDP sockets disabled by `CONFIG_XDP_SOCKETS`; passive XDP metadata monitoring has separate requirements. |
| TC egress | `CONFIG_NET_SCHED=y`, `CONFIG_NET_XGRESS=y`, `CONFIG_NET_INGRESS=y`, `CONFIG_NET_EGRESS=y`. Legacy BPF classifier/act path unavailable in the visible kernel config (`NET_CLS_BPF` and `NET_CLS_ACT` disabled, ingress qdisc symbol absent). TCX has the upstream config prerequisites and is untested at runtime. |
| BTF and bpffs | `CONFIG_DEBUG_INFO_BTF` disabled. No `/sys/kernel/btf/vmlinux`. The standard running-kernel BTF path for CO-RE is unavailable. `/sys/fs/bpf` is a directory on read-only sysfs, with no bpffs mounted there. |
| libbpf | Runtime `libbpf.so.1`, package 1.5.0-3. Headers and pkg-config metadata absent. |
| libpcap | No loader-cache entry, pkg-config metadata, or standard headers. `CONFIG_PACKET=y`, but this session lacks capture capabilities. Offline parsing will need a libpcap development dependency. |

Evidence came from `uname -srmo`, `/etc/os-release`, `lscpu`, `free -h`, `df -h`, cgroup files, `/proc/self/status`, `/proc/config.gz`, `findmnt`, `pkg-config`, `ldconfig -p`, `dpkg-query`, tool version output, and read-only sysfs inspection. Upstream evidence for TCX build guards and CO-RE/AF_XDP interpretation is linked below. [Linux 6.18 TCX header](https://github.com/torvalds/linux/blob/v6.18/include/net/tcx.h) [Kernel libbpf overview](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) [Kernel AF_XDP documentation](https://docs.kernel.org/networking/af_xdp.html)

## Build and test evidence

From the repository root:

```sh
python3 -m venv /workspace/work/sentinel-build-tools
/workspace/work/sentinel-build-tools/bin/python -m pip install 'cmake==3.31.6'
export PATH="/workspace/work/sentinel-build-tools/bin:$PATH"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/sentinel --version
```

CMake identified GCC 14.2.0. The build used `-std=c++20` and completed with no compiler diagnostics. All five CTest cases passed. They cover default, help and version output, invalid options and extra arguments, checking exit status and both output streams. The version command printed `SENTINEL 0.1.0`.

## Open items and handoff

- Add the offline libpcap dependency, streaming reader, normalized packet interface, and golden synthetic fixtures in Phase 2.
- Select a reference low-resource target. Confirm BTF, XDP attach modes, TC/TCX egress, libpcap duplex visibility, privileges and network pass-through there during their respective milestones.
- Verify file-use terms and exact PCAP/label alignment before accepting an IoT-23 pilot. Audit class and group support, the proposed schema, and resource targets before making claims about detection performance.
