#include "offline/engine.hpp"

#include <algorithm>
#include <iomanip>
#include <iostream>
#include <limits>
#include <locale>
#include <sstream>
#include <stdexcept>
#include <vector>

using namespace sentinel;
using Bytes = std::vector<std::uint8_t>;
constexpr std::int64_t billion = 1'000'000'000;

void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

// Independent Ethernet/IPv4 UDP fixture. Source 10.0.0.1:1234, destination 10.0.0.2:53.
Bytes datagram() {
    Bytes bytes(42);
    bytes[12] = 8;
    bytes[14] = 0x45;
    bytes[17] = 28;
    bytes[22] = 64;
    bytes[23] = 17;
    bytes[26] = 10;
    bytes[29] = 1;
    bytes[30] = 10;
    bytes[33] = 2;
    bytes[34] = 4;
    bytes[35] = 0xd2;
    bytes[37] = 53;
    bytes[39] = 8;
    return bytes;
}
capture::DecodeResult event(const Bytes& bytes, std::int64_t time, std::uint64_t sequence = 0) {
    return capture::decode(bytes, static_cast<std::uint32_t>(bytes.size()), 1, time, sequence);
}
void send(offline::Engine& engine, std::int64_t time) {
    engine.ingest(time, event(datagram(), time));
}
void exclusions() {
    std::ostringstream csv, log;
    offline::Engine engine({}, csv, log);
    send(engine, 0);
    Bytes arp(42);
    arp[12] = 8;
    arp[13] = 6;
    engine.ingest(500'000'000, event(arp, 500'000'000));
    send(engine, billion + 100'000'000);
    auto icmp = datagram();
    icmp[23] = 1;
    engine.ingest(billion + 150'000'000, event(icmp, billion + 150'000'000));
    Bytes icmp6(62);
    icmp6[12] = 0x86;
    icmp6[13] = 0xdd;
    icmp6[14] = 0x60;
    icmp6[19] = 8;
    icmp6[20] = 58;
    engine.ingest(billion + 170'000'000, event(icmp6, billion + 170'000'000));
    send(engine, 2 * billion);
    send(engine, 3 * billion);
    engine.finish();
    check(engine.counters().incomplete_rows == 2, "ARP/ICMP invalidated supported windows");
    check(engine.counters().corrections == 0, "intentional exclusion produced loss correction");
    icmp6.resize(54);
    icmp6[19] = 0;
    icmp6[20] = 59;
    check(event(icmp6, billion).rejection == capture::Rejection::unsupported_transport,
          "empty IPv6 no-next-header misclassified");
}
struct Grouped : std::numpunct<char> {
    char do_thousands_sep() const override { return '_'; }
    std::string do_grouping() const override { return "\3"; }
};
void vlan_isolation() {
    auto vlan = datagram();
    vlan.insert(vlan.begin() + 14, 4, 0);
    vlan[12] = 0x81;
    vlan[13] = 0;
    vlan[15] = 100;
    vlan[16] = 8;
    auto other_vlan = vlan;
    other_vlan[15] = 200;
    const auto first = event(vlan, billion);
    const auto second = event(other_vlan, billion + 1);
    check(first.packet && second.packet, "VLAN fixture rejected");
    check(capture::flow_key(*first.packet) != capture::flow_key(*second.packet),
          "identical tuples on different VLANs merged");
    auto priority = vlan;
    priority[14] = 0xa0;
    check(capture::flow_key(*first.packet) == capture::flow_key(*event(priority, billion).packet),
          "VLAN priority split a flow");
    std::ostringstream csv, log;
    offline::Engine engine({}, csv, log);
    engine.ingest(billion, first);
    engine.ingest(billion + 1, second);
    engine.finish();
    check(engine.counters().rows == 2, "VLAN flow isolation failed");
    auto stacked = vlan;
    stacked.insert(stacked.begin() + 14, 4, 0);
    stacked[12] = 0x88;
    stacked[13] = 0xa8;
    stacked[15] = 50;
    stacked[16] = 0x81;
    check(event(stacked, billion).packet->observation_domain != first.packet->observation_domain,
          "single and stacked VLAN domains collided");
}
void formatting() {
    std::ostringstream baseline, baseline_log, csv, log;
    offline::Engine normal({}, baseline, baseline_log);
    send(normal, billion);
    normal.finish();
    csv << std::hex << std::showpos << std::showbase << std::scientific;
    log << std::hex << std::showpos << std::showbase;
    const std::locale grouped(std::locale::classic(), new Grouped);
    csv.imbue(grouped);
    log.imbue(grouped);
    offline::Engine formatted({}, csv, log);
    send(formatted, billion);
    formatted.finish();
    check(csv.str() == baseline.str(), "caller formatting changed CSV");
    check(log.str() == baseline_log.str(), "caller formatting/locale broke diagnostics");
}
void invalid_input_transaction() {
    std::ostringstream csv, log;
    offline::Engine engine({}, csv, log);
    auto decoded = event(datagram(), billion);
    bool failed = false;
    try { engine.ingest(4 * billion, decoded); }
    catch (const std::invalid_argument&) { failed = true; }
    check(failed && engine.counters().records == 0, "invalid event modified counters/watermark");
    const auto invalid = [&](capture::DecodeResult result) {
        bool threw = false;
        try { engine.ingest(billion, result); }
        catch (const std::invalid_argument&) { threw = true; }
        check(threw && engine.counters().records == 0, "invalid normalized outcome mutated state");
    };
    auto bad = decoded;
    bad.packet->ip_bytes = 0;
    invalid(bad);
    bad = decoded;
    bad.packet->source.address[15] = 1;
    invalid(bad);
    bad = decoded;
    bad.packet->protocol = static_cast<capture::Protocol>(1);
    invalid(bad);
    bad = decoded;
    bad.rejection = capture::Rejection::fragmented;
    invalid(bad);
    invalid({std::nullopt, capture::Rejection::none});
    send(engine, 0);
    send(engine, billion);
    engine.finish();
    check(engine.counters().late == 0, "invalid event advanced watermark");
}
void sink_failure() {
    std::ostringstream csv, log;
    offline::Engine engine({}, csv, log);
    send(engine, billion);
    csv.setstate(std::ios::badbit);
    bool failed = false;
    try { engine.finish(); }
    catch (const std::runtime_error&) { failed = true; }
    check(failed, "sink failure accepted");
    check(log.str().find("\"output_complete\":false") != std::string::npos,
          "summary omitted output failure");
}
void ordering_and_bounds() {
    std::ostringstream csv, log;
    offline::Engine engine({2, 2, 100'000'000}, csv, log);
    send(engine, 0);
    send(engine, 2 * billion);
    send(engine, 1'900'000'000);  // Exactly at the current watermark.
    send(engine, 1'899'999'999);  // One nanosecond too late.
    engine.finish();
    check(engine.counters().late == 1 && engine.counters().aggregated == 3,
          "watermark boundary mismatch");
    check(engine.counters().peak_flows <= 2 && engine.counters().peak_reorder <= 2,
          "resource bound exceeded");
    std::ostringstream edge_csv, edge_log;
    offline::Engine edge({}, edge_csv, edge_log);
    send(edge, std::numeric_limits<std::int64_t>::max() - billion);
    edge.finish();
    check(edge.counters().aggregated == 1, "upper timestamp bound");
    offline::Aggregate sum;
    auto high = event(datagram(), 2 * billion).packet.value();
    auto low = high;
    low.timestamp_ns = billion;
    check(sum.add(high, true) && sum.add(low, false), "aggregate admission failed");
    check(sum.first_ts == billion && sum.last_ts == 2 * billion &&
          sum.min_bytes == 28 && sum.max_bytes == 28, "aggregate time extrema/initialization");
}
class DiscardBuffer : public std::streambuf {
    int_type overflow(int_type character) override { return traits_type::not_eof(character); }
    std::streamsize xsputn(const char*, std::streamsize count) override { return count; }
};
void sustained_bounds() {
    DiscardBuffer discard;
    std::ostream output(&discard), diagnostics(&discard);
    offline::Engine engine({4, 8, 100'000'000}, output, diagnostics);
    const auto bytes = datagram();
    for (std::uint64_t i = 0; i < 50000; ++i) {
        const auto timestamp = static_cast<std::int64_t>(i) * 1'000'000;
        auto decoded = event(bytes, timestamp, i);
        decoded.packet->source.port = static_cast<std::uint16_t>(i % 65536);
        engine.ingest(timestamp, decoded);
    }
    engine.finish();
    const auto& counts = engine.counters();
    check(counts.records == 50000 && counts.peak_flows <= 4 && counts.peak_reorder <= 8,
          "sustained resource bound exceeded");
    check(counts.decoded == counts.aggregated + counts.late + counts.flow_dropped +
          counts.reorder_dropped + counts.overflow, "sustained disposition accounting");
    check(counts.reorder_dropped > 0 && counts.flow_dropped > 0, "stress did not exhaust both stores");
}
void reader_alignment(const char* path) {
    std::vector<capture::NormalizedPacket> observed;
    std::ostringstream csv, log;
    offline::process_file(path, {}, csv, log, [&](const auto& packet) { observed.push_back(packet); });
    check(observed.size() == 4, "packet observer count");
    check(observed[0].source_sequence == 0 && observed[1].source_sequence == 2 &&
          observed[2].source_sequence == 3 && observed[3].source_sequence == 4,
          "source record identities changed");
    check(observed[0].timestamp_ns == 1'300'000'000 &&
          observed[1].timestamp_ns == 1'250'000'000 &&
          observed[2].timestamp_ns == 1'250'000'000 && observed[3].timestamp_ns == 0,
          "observer reordered/rounded capture time");
    check(observed[0].source.port == 1234 && observed[1].source.port == 53 &&
          observed[1].destination.port == 1234, "original packet orientation lost");
    check(capture::flow_key(observed[0]) == capture::flow_key(observed[1]),
          "canonical and original tuple disagree");
    check(observed[0].ip_bytes == 28 && observed[0].observation_domain == 0,
          "packet metadata incorrect");
    std::ostringstream partial_csv, partial_log;
    unsigned calls = 0;
    bool failed = false;
    try {
        offline::process_file(path, {}, partial_csv, partial_log, [&](const auto&) {
            if (++calls == 2) throw std::runtime_error("observer failed");
        });
    } catch (const std::runtime_error&) { failed = true; }
    check(failed && partial_log.str().find("\"read_complete\":false") != std::string::npos,
          "observer exception failed to invalidate capture");
}
int main(int argc, char* argv[]) {
    if (argc == 2) {
        try {
            reader_alignment(argv[1]);
            std::cout << "PASS reader packet alignment and failure\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << error.what() << '\n';
            return 1;
        }
    }
    unsigned failed = 0;
    for (const auto& [name, test] : std::vector<std::pair<const char*, void(*)()>>{
            {"ordinary exclusions", exclusions}, {"VLAN isolation", vlan_isolation},
            {"stream formatting", formatting},
            {"invalid input transaction", invalid_input_transaction},
            {"sink failure", sink_failure}, {"ordering and bounds", ordering_and_bounds},
            {"sustained bounds", sustained_bounds}}) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
            ++failed;
        }
    }
    return failed ? 1 : 0;
}
