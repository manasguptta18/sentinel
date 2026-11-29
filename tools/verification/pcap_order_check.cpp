// Independent offline QC utility. Not SENTINEL's capture/feature engine.
// Never opens a network interface. Destination must not already exist.
#include <pcap/pcap.h>
#include <array>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>

int main(int argc, char** argv) try {
    if (argc != 3) return 2;
    if (std::filesystem::exists(argv[2]) ||
        std::filesystem::file_size(argv[1]) > 128ULL * 1024 * 1024) return 2;
    std::array<char, PCAP_ERRBUF_SIZE> error{};
    using Capture = std::unique_ptr<pcap_t, decltype(&pcap_close)>;
    Capture p(pcap_open_offline_with_tstamp_precision(
                  argv[1], PCAP_TSTAMP_PRECISION_NANO, error.data()), &pcap_close);
    if (!p) { std::cerr << error.data(); return 1; }
    using Dump = std::unique_ptr<pcap_dumper_t, decltype(&pcap_dump_close)>;
    Dump d(pcap_dump_open(p.get(), argv[2]), &pcap_dump_close);
    if (!d) { std::cerr << pcap_geterr(p.get()); return 1; }
    std::uint64_t n = 0, truncated = 0, regressions = 0;
    std::int64_t previous = -1, first = 0, last = 0;
    for (;;) {
        pcap_pkthdr* h = nullptr;
        const unsigned char* data = nullptr;
        const int result = pcap_next_ex(p.get(), &h, &data);
        if (result == -2) break;
        if (result != 1) { std::cerr << pcap_geterr(p.get()); return 1; }
        if (h->caplen > h->len || h->caplen > 262144 || n >= 1000000 ||
            h->ts.tv_sec < 0 || h->ts.tv_usec < 0 ||
            h->ts.tv_usec >= 1000000000LL) return 1;
        const auto sec = static_cast<std::int64_t>(h->ts.tv_sec);
        if (sec > (std::numeric_limits<std::int64_t>::max() - h->ts.tv_usec) /
                      1000000000LL) return 1;
        const std::int64_t ts = sec * 1000000000LL + h->ts.tv_usec;
        if (n == 0) first = ts;
        last = ts;
        if (previous > ts) ++regressions;
        previous = ts;
        truncated += h->caplen < h->len;
        ++n;
        pcap_dump(reinterpret_cast<unsigned char*>(d.get()), h, data);
    }
    if (pcap_dump_flush(d.get()) != 0) return 1;
    std::cout << "{\"reader\":\"" << pcap_lib_version()
              << "\",\"packets\":" << n
              << ",\"capture_truncated\":" << truncated
              << ",\"timestamp_regressions\":" << regressions
              << ",\"first_ns\":" << first << ",\"last_ns\":" << last
              << ",\"linktype\":" << pcap_datalink(p.get()) << "}\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
