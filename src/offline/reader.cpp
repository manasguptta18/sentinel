#include "offline/engine.hpp"

#include <array>
#include <cstdio>
#include <limits>
#include <memory>
#include <stdexcept>

#ifdef SENTINEL_HAS_PCAP
#include <pcap/pcap.h>
#endif

namespace sentinel::offline {
void process_file(const char* path, Limits limits, std::ostream& csv, std::ostream& diagnostics,
                  const PacketObserver& observer, features::Plan plan) {
#ifndef SENTINEL_HAS_PCAP
    (void)path;
    (void)limits;
    (void)csv;
    (void)diagnostics;
    (void)observer;
    (void)plan;
    throw std::runtime_error("offline capture requires a build with -DSENTINEL_ENABLE_PCAP=ON and libpcap development files");
#else
    // Whitelist classic PCAP and cap snaplen before libpcap allocates its packet buffer.
    const auto close_file = [](std::FILE* file) { std::fclose(file); };
    using File = std::unique_ptr<std::FILE, decltype(close_file)>;
    File input(std::fopen(path, "rb"), close_file);
    std::array<unsigned char, 24> global{};
    if (!input || std::fread(global.data(), 1, global.size(), input.get()) != global.size())
        throw std::runtime_error("cannot read classic PCAP global header");
    const std::array<unsigned char, 4> magic{global[0], global[1], global[2], global[3]};
    const bool little = magic == std::array<unsigned char, 4>{0xd4, 0xc3, 0xb2, 0xa1} ||
                        magic == std::array<unsigned char, 4>{0x4d, 0x3c, 0xb2, 0xa1};
    const bool big = magic == std::array<unsigned char, 4>{0xa1, 0xb2, 0xc3, 0xd4} ||
                     magic == std::array<unsigned char, 4>{0xa1, 0xb2, 0x3c, 0x4d};
    if (!little && !big) throw std::runtime_error("unsupported capture format; classic PCAP required");
    const auto read32 = [&](const auto& bytes, std::size_t at) {
        std::uint32_t value = 0;
        for (std::size_t i = 0; i < 4; ++i)
            value |= static_cast<std::uint32_t>(bytes[at + i]) << ((little ? i : 3 - i) * 8);
        return value;
    };
    if (global[little ? 4 : 5] != 2 || global[little ? 5 : 4] != 0 ||
        global[little ? 6 : 7] != 4 || global[little ? 7 : 6] != 0)
        throw std::runtime_error("only classic PCAP version 2.4 is supported");
    const auto snaplen = read32(global, 16);
    if (snaplen == 0 || snaplen > 262144)
        throw std::runtime_error("PCAP snaplen must be 1..262144 bytes");
    if ((read32(global, 20) & 0xffffU) != 1 || (read32(global, 20) & 0xffff0000U) != 0)
        throw std::runtime_error("only plain Ethernet PCAP without FCS flags is supported");
    if (std::fseek(input.get(), 0, SEEK_SET) != 0)
        throw std::runtime_error("offline input must be seekable");

    std::array<char, PCAP_ERRBUF_SIZE> error{};
    using Handle = std::unique_ptr<pcap_t, decltype(&pcap_close)>;
    Handle handle(pcap_fopen_offline_with_tstamp_precision(input.get(), PCAP_TSTAMP_PRECISION_NANO, error.data()),
                  &pcap_close);
    if (!handle) throw std::runtime_error(error.data());
    // pcap_close owns and closes the same validated file descriptor from this point.
    (void)input.release();
    Engine engine(limits, csv, diagnostics, plan);
    std::uint64_t sequence = 0;
    try {
        for (;;) {
            // Inspect the on-disk envelope before libpcap can trim caplen to snaplen.
            // Rewind only this small header on the same seekable, buffered FILE.
            std::fpos_t position{};
            auto* file = pcap_file(handle.get());
            if (std::fgetpos(file, &position) != 0)
                throw std::runtime_error("cannot read PCAP record position");
            std::array<unsigned char, 16> record{};
            const auto read = std::fread(record.data(), 1, record.size(), file);
            if (read == 0 && std::feof(file) && !std::ferror(file)) break;
            if (read != record.size())
                throw std::runtime_error("cannot read complete PCAP record header");
            const bool nano = magic == std::array<unsigned char, 4>{0x4d, 0x3c, 0xb2, 0xa1} ||
                              magic == std::array<unsigned char, 4>{0xa1, 0xb2, 0x3c, 0x4d};
            const auto seconds = read32(record, 0);
            const auto fraction = read32(record, 4);
            const auto caplen = read32(record, 8);
            const auto wirelen = read32(record, 12);
            if (fraction >= (nano ? 1'000'000'000U : 1'000'000U)) {
                engine.ingest(-1, {std::nullopt, capture::Rejection::invalid_timestamp});
                throw std::runtime_error("invalid raw PCAP timestamp fraction");
            }
            const auto raw_timestamp = static_cast<std::int64_t>(seconds) * window_ns +
                                      static_cast<std::int64_t>(fraction) * (nano ? 1 : 1000);
            if (caplen > snaplen || caplen > wirelen) {
                engine.ingest(raw_timestamp, {std::nullopt, capture::Rejection::malformed_length});
                throw std::runtime_error("raw PCAP record length exceeds snaplen or original length");
            }
            if (std::fsetpos(file, &position) != 0)
                throw std::runtime_error("cannot restore PCAP record position");
            if (sequence == std::numeric_limits<std::uint64_t>::max())
                throw std::runtime_error("PCAP source sequence exhausted");
            pcap_pkthdr* header = nullptr;
            const unsigned char* data = nullptr;
            const int status = pcap_next_ex(handle.get(), &header, &data);
            if (status != 1) throw std::runtime_error(pcap_geterr(handle.get()));
            if (header->caplen != caplen || header->len != wirelen)
                throw std::runtime_error("libpcap changed validated record lengths");
            if (header->ts.tv_sec < 0 || header->ts.tv_sec >
                    (std::numeric_limits<std::int64_t>::max() - window_ns) / window_ns ||
                header->ts.tv_usec < 0 || header->ts.tv_usec >= window_ns) {
                engine.ingest(-1, {std::nullopt, capture::Rejection::invalid_timestamp});
                throw std::runtime_error("invalid PCAP timestamp");
            }
            const auto timestamp = static_cast<std::int64_t>(header->ts.tv_sec) * window_ns +
                                   static_cast<std::int64_t>(header->ts.tv_usec);
            if (timestamp != raw_timestamp)
                throw std::runtime_error("libpcap changed validated record timestamp");
            const auto packet = capture::decode({data, header->caplen}, header->len,
                                                pcap_datalink(handle.get()), timestamp, sequence++, plan.needs_flags());
            if (packet.packet && observer) observer(*packet.packet);
            engine.ingest(timestamp, packet);
        }
    } catch (...) {
        engine.finish(false);
        throw;
    }
    engine.finish();
#endif
}
}  // namespace sentinel::offline
