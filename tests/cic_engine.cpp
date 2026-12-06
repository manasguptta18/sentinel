#include "cic/engine.hpp"

#include <cstdlib>
#include <iostream>
#include <vector>

using namespace sentinel;

namespace {
void check(bool ok, const char* message) {
    if (!ok) { std::cerr << message << '\n'; std::exit(1); }
}

std::vector<std::uint8_t> frame(unsigned flags, bool reverse = false, unsigned host = 2,
                                unsigned sequence = 10, unsigned ack = 0) {
    // IPv4 and TCP options, five payload bytes, plus Ethernet padding.
    std::vector<std::uint8_t> b(80);
    b[12] = 8;
    b[14] = 0x46;
    b[17] = 53;
    b[23] = 6;
    b[26] = static_cast<std::uint8_t>(reverse ? host : 1);
    b[30] = static_cast<std::uint8_t>(reverse ? 1 : host);
    b[39] = static_cast<std::uint8_t>(reverse ? 80 : 90);
    b[41] = static_cast<std::uint8_t>(reverse ? 90 : 80);
    b[45] = static_cast<std::uint8_t>(sequence);
    b[49] = static_cast<std::uint8_t>(ack);
    b[50] = 0x60;
    b[51] = static_cast<std::uint8_t>(flags);
    return b;
}
void put(cic::Engine& e, const std::vector<std::uint8_t>& b, std::int64_t us) {
    e.ingest(b, static_cast<std::uint32_t>(b.size()), 1, us * 1000 + 999);
}
void handshake(cic::Engine& e, std::int64_t start = 1) {
    put(e, frame(2), start);
    put(e, frame(18, true, 2, 30, 11), start + 1);
    put(e, frame(16, false, 2, 11, 31), start + 2);
}
std::uint64_t unknown(const cic::Engine& e, cic::Unknown reason) {
    return e.counters().unknown_packets[static_cast<std::size_t>(reason)];
}
}

int main() {
    unsigned rows = 0;
    auto sink = [&](const cic::Row&) { ++rows; };
    {
        cic::Engine e(2, [&](const cic::Row& r) {
            ++rows;
            check(r.first_us == 1 && r.last_us == 9, "timestamp endpoints");
            check(r.features == *cic::finalize({3, 2, 25, 5, 8}), "feature values");
        });
        const auto b = frame(2);
        capture::TransportDetails details;
        const auto decoded = capture::decode(b, 80, 1, 1999, 0, true, &details);
        check(decoded.packet && decoded.packet->ip_bytes == 53 &&
              details.payload_bytes == 5 && details.tcp_sequence == 10, "payload excludes options and padding");
        handshake(e);
        put(e, frame(4), 4);
        put(e, frame(17, true), 9);
        put(e, frame(16), 10);
        e.finish();
        check(rows == 1 && unknown(e, cic::Unknown::missing_start) == 1, "first FIN, RST and appendix");
    }
    {
        cic::Engine e(2, sink);
        put(e, frame(2), 1);
        put(e, frame(17, true), 2);
        handshake(e, 3);
        e.finish();
        check(rows == 1 && unknown(e, cic::Unknown::incomplete) == 5, "unfinished or missing handshake");
    }
    {
        cic::Engine e(2, sink);
        handshake(e);
        put(e, frame(17), 120000002);
        e.finish();
        check(rows == 1 && unknown(e, cic::Unknown::timeout) == 3 &&
              unknown(e, cic::Unknown::missing_start) == 1, "expired segment");
    }
    {
        cic::Engine e(2, sink);
        handshake(e);
        e.report_loss(5);
        put(e, frame(17), 8);
        e.finish();
        check(rows == 1 && e.counters().reported_lost == 5 &&
              unknown(e, cic::Unknown::coverage) == 4, "packet gap invalidates coverage");
    }
    {
        cic::Engine e(1, sink);
        handshake(e);
        put(e, frame(2, false, 3), 4);
        put(e, frame(17), 9);
        put(e, frame(2, false, 3), 10);
        e.finish();
        check(rows == 2 && e.counters().peak_flows == 1 &&
              unknown(e, cic::Unknown::capacity) == 2, "bounded admission");
    }
    {
        cic::Engine e(2, sink);
        handshake(e);
        auto bad = frame(16);
        bad[50] = 0;
        put(e, bad, 4);
        put(e, frame(17), 5);
        e.finish();
        check(rows == 2 && unknown(e, cic::Unknown::malformed) == 1 &&
              unknown(e, cic::Unknown::coverage) == 4, "malformed packet cannot leak features");
    }
    {
        cic::Engine e(2, sink);
        auto unsupported = frame(2);
        unsupported[23] = 1;
        handshake(e);
        put(e, unsupported, 4);
        put(e, frame(17), 5);
        e.finish();
        check(rows == 3 && unknown(e, cic::Unknown::unsupported) == 1, "unsupported traffic remains unknown");
    }
    {
        cic::Engine e(2, sink);
        handshake(e);
        put(e, frame(16), 2);
        put(e, frame(17), 6);
        e.finish();
        check(rows == 3 && unknown(e, cic::Unknown::out_of_order) == 1, "per-flow timestamp regression");
    }
    {
        cic::Engine e(2, sink);
        handshake(e);
        const auto b = frame(17);
        e.ingest({b.data(), b.size() - 1}, 80, 1, 9000);
        e.finish();
        check(rows == 3 && unknown(e, cic::Unknown::truncated) == 1, "capture truncation");
    }
    check(!cic::finalize({1, 1, 0, 0, 0}) &&
          !cic::finalize({UINT64_MAX, 1, 0, 0, 1}), "invalid finalizer inputs");
}
