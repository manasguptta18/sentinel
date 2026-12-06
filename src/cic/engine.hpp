#pragma once

#include "capture/decoder.hpp"

#include <array>
#include <functional>
#include <map>

namespace sentinel::cic {
inline constexpr std::string_view schema = "sentinel.cic.tcp-segment.v1";
inline constexpr std::int64_t timeout_us = 120'000'000;
inline constexpr std::array<std::string_view, 9> names{
    "duration_s", "packets", "payload_bytes", "payload_max", "payload_mean",
    "mean_gap_s", "minority_packet_fraction", "payload_bytes_per_s", "packets_per_s"
};

struct Stats {
    std::uint64_t forward{}, backward{}, bytes{};
    std::uint32_t maximum{};
    std::int64_t duration_us{};
};

using Features = std::array<double, names.size()>;
[[nodiscard]] std::optional<Features> finalize(const Stats& stats);

enum class Unknown : std::size_t {
    unsupported, malformed, truncated, out_of_order,
    missing_start, timeout, capacity, incomplete, ambiguous, coverage, invalid_stats, count
};
inline constexpr std::array<std::string_view, static_cast<std::size_t>(Unknown::count)> unknown_names{
    "unsupported", "malformed", "truncated", "out_of_order",
    "missing_start", "timeout", "capacity", "incomplete", "ambiguous", "coverage", "invalid_stats"
};
struct Row {
    std::uint64_t first_record{}, last_record{};
    std::int64_t first_us{}, last_us{};
    capture::Endpoint forward{}, reverse{};
    Features features{};
};
struct Counters {
    std::uint64_t records{}, rows{}, emitted_packets{}, loss_events{}, reported_lost{};
    std::array<std::uint64_t, unknown_names.size()> unknown_packets{};
    std::size_t peak_flows{};
    bool coverage_lost{};
};

class Engine {
public:
    using Sink = std::function<void(const Row&)>;
    explicit Engine(std::size_t capacity, Sink sink);
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    void ingest(std::span<const std::uint8_t> frame, std::uint32_t wire_bytes,
                int link_type, std::int64_t timestamp_ns);
    // An adapter reports a known gap before ingesting any subsequent packets.
    void report_loss(std::uint64_t lost);
    void finish();
    [[nodiscard]] const Counters& counters() const { return counters_; }

private:
    using Order = std::map<std::pair<std::int64_t, std::uint64_t>, capture::FlowKey>;
    struct Flow {
        Order::iterator order;
        capture::Endpoint source;
        std::int64_t start_us, last_us;
        std::uint64_t first_record;
        std::uint32_t initiator_seq;
        std::optional<std::uint32_t> responder_seq{};
        bool established{};
        Stats stats{};
    };
    using Flows = std::map<capture::FlowKey, Flow>;
    void unknown(Unknown reason, std::uint64_t packets = 1);
    void discard(Flows::iterator it, Unknown reason);
    void lose_coverage();
    const std::size_t capacity_;
    Sink sink_;
    Order order_;
    Flows flows_;
    Counters counters_{};
    std::int64_t high_us_{-1};
    bool saturated_{}, finished_{};
};
}  // namespace sentinel::cic
