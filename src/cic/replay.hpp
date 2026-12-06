#pragma once
#include "cic/engine.hpp"
#include <array>
#include <istream>
#include <stdexcept>
#include <vector>
namespace sentinel::cic {
inline std::uint32_t replay_u32(const unsigned char* p, bool little) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value = (value << 8U) | p[little ? 3 - i : i];
    return value;
}

inline void replay(std::istream& in, sentinel::cic::Engine& engine) {
    std::array<unsigned char, 24> h{};
    if (!in.read(reinterpret_cast<char*>(h.data()), h.size()))
        throw std::runtime_error("incomplete classic PCAP header");
    const auto magic = replay_u32(h.data(), false);
    const bool little = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
    const bool nano = magic == 0x4d3cb2a1 || magic == 0xa1b23c4d;
    if ((!little && !nano && magic != 0xa1b2c3d4) ||
        replay_u32(h.data() + 4, little) != (little ? 0x00040002U : 0x00020004U))
        throw std::runtime_error("expected classic PCAP 2.4 (convert PCAPng with provenance first)");
    const auto snaplen = replay_u32(h.data() + 16, little);
    if (!snaplen || snaplen > 262144 || replay_u32(h.data() + 20, little) != 1)
        throw std::runtime_error("unsupported PCAP link type or snaplen");
    std::vector<std::uint8_t> frame(snaplen);
    for (;;) {
        std::array<unsigned char, 16> record{};
        if (!in.read(reinterpret_cast<char*>(record.data()), record.size())) {
            if (in.eof() && !in.bad() && in.gcount() == 0) break;
            throw std::runtime_error("incomplete PCAP record header");
        }
        const auto seconds = replay_u32(record.data(), little);
        const auto fraction = replay_u32(record.data() + 4, little);
        const auto captured = replay_u32(record.data() + 8, little);
        const auto wire = replay_u32(record.data() + 12, little);
        if (captured > snaplen || captured > wire || fraction >= (nano ? 1'000'000'000U : 1'000'000U))
            throw std::runtime_error("invalid PCAP record envelope");
        if (!in.read(reinterpret_cast<char*>(frame.data()), captured))
            throw std::runtime_error("incomplete PCAP frame");
        const auto ns = static_cast<std::int64_t>(seconds) * 1'000'000'000 +
                        static_cast<std::int64_t>(fraction) * (nano ? 1 : 1000);
        engine.ingest({frame.data(), captured}, wire, 1, ns);
    }
}

}
