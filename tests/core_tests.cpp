#include "offline/engine.hpp"

#include <algorithm>
#include <cfenv>
#include <cstdint>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>
#include <vector>

using namespace sentinel;
using Bytes = std::vector<std::uint8_t>;
constexpr std::int64_t second = offline::window_ns;
unsigned checks = 0;

void require(bool condition, const char* message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}
void put16(Bytes& bytes, std::size_t at, unsigned value) {
    bytes.at(at) = static_cast<std::uint8_t>(value >> 8U);
    bytes.at(at + 1) = static_cast<std::uint8_t>(value);
}
Bytes frame(bool ipv6 = false, bool tcp = false) {
    const std::size_t ip_length = ipv6 ? 40 : 20;
    const std::size_t transport_length = tcp ? 20 : 8;
    Bytes bytes(14 + ip_length + transport_length, 0);
    put16(bytes, 12, ipv6 ? 0x86dd : 0x0800);
    bytes[14] = ipv6 ? 0x60 : 0x45;
    put16(bytes, ipv6 ? 18 : 16, static_cast<unsigned>(ipv6 ? transport_length : ip_length + transport_length));
    bytes[ipv6 ? 20 : 23] = tcp ? 6 : 17;
    bytes[ipv6 ? 37 : 29] = 1;
    bytes[ipv6 ? 53 : 33] = 2;
    const auto transport = 14 + ip_length;
    put16(bytes, transport, 1000);
    put16(bytes, transport + 2, 2000);
    if (tcp) bytes[transport + 12] = 0x50;
    else put16(bytes, transport + 4, 8);
    return bytes;
}
capture::DecodeResult decode(const Bytes& bytes, std::uint32_t wire = 0) {
    return capture::decode(bytes, wire ? wire : static_cast<std::uint32_t>(bytes.size()), 1, second, 0);
}
capture::NormalizedPacket packet(std::int64_t timestamp, std::uint64_t sequence = 0) {
    auto result = decode(frame());
    auto value = result.packet.value();
    value.timestamp_ns = timestamp;
    value.source_sequence = sequence;
    return value;
}
void feed(offline::Engine& engine, capture::NormalizedPacket value) {
    engine.ingest(value.timestamp_ns, {value, capture::Rejection::none});
}
void rejection(const Bytes& bytes, capture::Rejection expected) {
    require(decode(bytes).rejection == expected, "wrong rejection");
}
void decoder_cases() {
    for (const bool ipv6 : {false, true}) {
        for (const bool tcp : {false, true}) {
            const auto bytes = frame(ipv6, tcp);
            const auto result = decode(bytes);
            require(result.packet.has_value(), "valid packet rejected");
            require(result.packet->ip_bytes == bytes.size() - 14, "IP byte units");
            require(result.packet->source.port == 1000 && result.packet->destination.port == 2000, "ports");
            require(result.packet->direction == capture::Direction::Unknown, "direction inference");
            for (std::size_t cut = 0; cut < bytes.size(); ++cut) {
                const auto partial = capture::decode(std::span(bytes).first(cut),
                    static_cast<std::uint32_t>(bytes.size()), 1, second, 0);
                require(!partial.packet, "header truncation accepted");
            }
        }
    }
    auto bytes = frame();
    bytes.resize(bytes.size() + 16);
    put16(bytes, 16, 44);
    put16(bytes, 38, 24);
    const auto truncated_payload = capture::decode(std::span(bytes).first(42),
        static_cast<std::uint32_t>(bytes.size()), 1, second, 0);
    require(truncated_payload.packet.has_value(), "valid payload truncation rejected");
    require(truncated_payload.capture_truncated, "payload truncation metadata");
    require(truncated_payload.packet->ip_bytes == 44, "truncated packet length changed");
    auto bad = frame();
    bad[14] = 0x44;
    rejection(bad, capture::Rejection::malformed_length);
    bad = frame();
    put16(bad, 16, 27);
    rejection(bad, capture::Rejection::malformed_length);
    bad = frame();
    put16(bad, 20, 0x2000);
    rejection(bad, capture::Rejection::fragmented);
    bad = frame();
    put16(bad, 20, 1);
    rejection(bad, capture::Rejection::fragmented);
    bad = frame();
    put16(bad, 38, 7);
    rejection(bad, capture::Rejection::malformed_length);
    bad = frame();
    put16(bad, 38, 9);
    rejection(bad, capture::Rejection::malformed_length);
    bad = frame(false, true);
    bad[46] = 0x40;
    rejection(bad, capture::Rejection::malformed_length);
    bad[46] = 0xf0;
    rejection(bad, capture::Rejection::malformed_length);
    bad = frame();
    bad[23] = 1;
    rejection(bad, capture::Rejection::unsupported_transport);
    bad = frame(true);
    bad[20] = 44;
    rejection(bad, capture::Rejection::fragmented);
    bad = frame(true);
    put16(bad, 18, 0);
    rejection(bad, capture::Rejection::malformed_length);
    bad = frame(true);
    put16(bad, 12, 0x0800);
    rejection(bad, capture::Rejection::malformed_length);

    // IPv4 options and IPv6 extension chains are part of validated headers.
    auto options = frame();
    options.insert(options.begin() + 34, 4, 0);
    options[14] = 0x46;
    put16(options, 16, 32);
    require(decode(options).packet.has_value(), "IPv4 options");
    auto extensions = frame(true);
    extensions.insert(extensions.begin() + 54, 8, 0);
    extensions[20] = 0;
    extensions[54] = 17;
    put16(extensions, 18, 16);
    require(decode(extensions).packet.has_value(), "IPv6 extension");
    extensions[55] = 2;
    rejection(extensions, capture::Rejection::malformed_length);
    auto chain = frame(true);
    chain.insert(chain.begin() + 54, 8 * 8, 0);
    chain[20] = 60;
    for (unsigned i = 0; i < 8; ++i) chain[54 + i * 8] = i == 7 ? 17 : 60;
    put16(chain, 18, 8 + 8 * 8);
    require(decode(chain).packet.has_value(), "eight extensions");
    chain.insert(chain.begin() + 54, 8, 0);
    chain[54] = 60;
    put16(chain, 18, 8 + 9 * 8);
    rejection(chain, capture::Rejection::unsupported_protocol);
    auto ah = frame(true);
    ah.insert(ah.begin() + 54, 12, 0);
    ah[20] = 51;
    ah[54] = 17;
    ah[55] = 1;
    put16(ah, 18, 20);
    require(decode(ah).packet.has_value(), "AH structure");
    ah[55] = 0;
    rejection(ah, capture::Rejection::malformed_length);
    auto vlan = frame();
    vlan.insert(vlan.begin() + 14, 4, 0);
    put16(vlan, 12, 0x8100);
    put16(vlan, 16, 0x0800);
    require(decode(vlan).packet.has_value(), "VLAN");
    auto tagged = vlan;
    tagged.insert(tagged.begin() + 14, 4, 0);
    put16(tagged, 12, 0x88a8);
    put16(tagged, 16, 0x8100);
    require(decode(tagged).packet.has_value(), "QinQ");
    require(capture::decode(frame(), 42, 101, second, 0).rejection == capture::Rejection::unsupported_link,
            "unsupported link");
    require(capture::decode(frame(), 41, 1, second, 0).rejection == capture::Rejection::malformed_length,
            "captured exceeds wire");
    require(capture::decode(frame(), 42, 1, -1, 0).rejection == capture::Rejection::invalid_timestamp,
            "negative time");
    require(capture::decode(frame(), 42, 1, std::numeric_limits<std::int64_t>::max(), 0).rejection ==
            capture::Rejection::invalid_timestamp, "time overflow");

    std::mt19937 generator(1234);
    for (unsigned i = 0; i < 5000; ++i) {
        auto mutated = frame((i & 1U) != 0, (i & 2U) != 0);
        mutated[generator() % mutated.size()] = static_cast<std::uint8_t>(generator());
        const auto result = decode(mutated);
        require(result.packet.has_value() != (result.rejection != capture::Rejection::none),
                "mutated decoder outcome invariant");
    }
    for (unsigned i = 0; i < 10000; ++i) {
        Bytes random(generator() % 256);
        for (auto& byte : random) byte = static_cast<std::uint8_t>(generator());
        const auto result = capture::decode(random, static_cast<std::uint32_t>(random.size()), 1, second, i);
        require(result.packet.has_value() != (result.rejection != capture::Rejection::none),
                "decoder outcome invariant");
    }
}
void engine_cases() {
    auto a = packet(second);
    auto reverse = a;
    std::swap(reverse.source, reverse.destination);
    require(capture::flow_key(a) == capture::flow_key(reverse), "bidirectional key");
    reverse.observation_domain = 1;
    require(capture::flow_key(a) != capture::flow_key(reverse), "observation domain isolation");
    reverse = a;
    reverse.protocol = capture::Protocol::TCP;
    require(capture::flow_key(a) != capture::flow_key(reverse), "transport key isolation");

    offline::Aggregate overflow;
    overflow.packets = std::numeric_limits<std::uint64_t>::max();
    require(!overflow.add(a, true), "packet overflow accepted");
    require(overflow.bytes == 0, "overflow modified aggregate");
    overflow.packets = 0;
    overflow.bytes = std::numeric_limits<std::uint64_t>::max() - 10;
    require(!overflow.add(a, true) && overflow.packets == 0, "byte overflow accepted");

    std::ostringstream csv, diagnostics;
    offline::Engine engine({}, csv, diagnostics);
    feed(engine, packet(0));
    a = packet(second + 100'000'000, 1);
    feed(engine, a);
    reverse = packet(second + 200'000'000, 2);
    std::swap(reverse.source, reverse.destination);
    feed(engine, reverse);
    feed(engine, reverse);  // Duplicate observations remain counted.
    feed(engine, packet(2 * second, 3));
    feed(engine, packet(3 * second, 4));
    engine.finish();
    require(engine.counters().aggregated == 6, "packet count");
    require(engine.counters().rows == 4 && engine.counters().incomplete_rows == 2, "EOF coverage");
    require(csv.str().find(",1,17,3,84,28,28,28,100,50,0.333333343,1\n") != std::string::npos,
            "golden feature vector and float32 rounding");
    require(csv.str().find("sentinel.flow-window.v1,2000000000,") != std::string::npos, "boundary");
    require(diagnostics.str().find("\"source_packet_loss\":null") != std::string::npos, "unknown loss");

    auto ordered_output = [](bool swapped) {
        std::ostringstream output, log;
        offline::Engine ordered({}, output, log);
        auto first = packet(second, 1);
        auto second_packet = packet(second + 50'000'000, 2);
        feed(ordered, swapped ? second_packet : first);
        feed(ordered, swapped ? first : second_packet);
        ordered.finish();
        return output.str();
    };
    require(ordered_output(true) == ordered_output(false), "bounded reorder changed features");

    std::ostringstream late_csv, late_log;
    offline::Engine late({}, late_csv, late_log);
    feed(late, packet(second));
    feed(late, packet(second + 80'000'000, 2));
    feed(late, packet(second + 40'000'000, 1)); // Out of order within tolerance.
    feed(late, packet(3 * second, 3));
    feed(late, packet(second, 4));
    late.finish();
    require(late.counters().late == 1 && late.counters().aggregated == 4, "late exclusion");
    require(late_log.str().find("\"window_start_ns\":1000000000") != std::string::npos, "correction interval");

    std::ostringstream cap_csv, cap_log;
    offline::Engine bounded({1, 1, 0}, cap_csv, cap_log);
    feed(bounded, packet(second));
    a = packet(second + 1);
    a.source.port = 3000;
    feed(bounded, a);
    feed(bounded, packet(2 * second)); // Old slot must expire before new admission.
    bounded.finish();
    require(bounded.counters().flow_dropped == 1, "flow cap");
    require(bounded.counters().peak_flows == 1 && bounded.counters().aggregated == 2, "flow expiration");

    std::ostringstream reorder_csv, reorder_log;
    offline::Engine reorder({1, 1, 100'000'000}, reorder_csv, reorder_log);
    feed(reorder, packet(second));
    feed(reorder, packet(second + 1, 1));
    reorder.finish();
    require(reorder.counters().reorder_dropped == 1 && reorder.counters().peak_reorder == 1, "reorder cap");

    std::ostringstream reject_csv, reject_log;
    offline::Engine rejected({}, reject_csv, reject_log);
    rejected.ingest(second, {std::nullopt, capture::Rejection::fragmented});
    rejected.ingest(-1, {std::nullopt, capture::Rejection::invalid_timestamp});
    feed(rejected, packet(second + 1));
    rejected.finish(false);
    require(rejected.counters().corrections == 3 && rejected.counters().incomplete_rows == 1,
            "rejected and fatal-read coverage");
    require(reject_log.str().find("\"read_complete\":false") != std::string::npos, "read failure summary");

    std::ostringstream empty_csv, empty_log;
    offline::Engine empty({}, empty_csv, empty_log);
    empty.finish();
    require(empty.counters().rows == 0, "empty input");
    bool failed = false;
    try { feed(empty, packet(0)); } catch (const std::logic_error&) { failed = true; }
    require(failed, "finished engine accepted input");
    failed = false;
    try { offline::Engine invalid({0, 1, 0}, empty_csv, empty_log); }
    catch (const std::invalid_argument&) { failed = true; }
    require(failed, "invalid cap");
    std::ostringstream failed_stream, failed_log;
    offline::Engine sink({}, failed_stream, failed_log);
    failed_stream.setstate(std::ios::badbit);
    failed = false;
    try { sink.finish(); } catch (const std::runtime_error&) { failed = true; }
    require(failed, "output error ignored");
    std::fesetround(FE_DOWNWARD);
    failed = false;
    try { offline::Engine wrong_round({}, empty_csv, empty_log); }
    catch (const std::runtime_error&) { failed = true; }
    std::fesetround(FE_TONEAREST);
    require(failed, "wrong floating-point rounding mode");
}
int main() {
    try {
        decoder_cases();
        engine_cases();
        std::cout << checks << " checks passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
