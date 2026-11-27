#pragma once

#include "capture/decoder.hpp"
#include "offline/features.hpp"

#include <functional>
#include <iosfwd>
#include <map>
#include <vector>

namespace sentinel::offline {

inline constexpr std::int64_t window_ns = 1'000'000'000;
inline std::int64_t window_start(std::int64_t timestamp_ns) {
    return timestamp_ns / window_ns * window_ns;
}
inline constexpr std::string_view feature_schema = "sentinel.flow-window.v1";

struct Limits {
    std::size_t flow_slots{4096};
    std::size_t reorder_slots{4096};
    std::int64_t lateness_ns{100'000'000};
};
struct Counters {
    std::uint64_t records{}, decoded{}, capture_truncated{}, aggregated{}, late{}, reorder_dropped{},
        flow_dropped{}, overflow{}, rows{}, incomplete_rows{}, corrections{};
    std::array<std::uint64_t, static_cast<std::size_t>(capture::Rejection::count)> rejected{}, excluded{};
    std::size_t peak_flows{}, peak_reorder{};
};
struct WindowKey {
    std::int64_t start{};
    capture::FlowKey flow;
    auto operator<=>(const WindowKey&) const = default;
};
struct Aggregate {
    std::uint64_t packets{}, bytes{}, first_direction{};
    std::uint32_t min_bytes{}, max_bytes{};
    std::int64_t first_ts{}, last_ts{};
    std::size_t feature_slot{};
    bool add(const capture::NormalizedPacket& packet, bool first_direction_packet);
};

class Engine {
public:
    Engine(Limits limits, std::ostream& csv, std::ostream& diagnostics, features::Plan plan = {});
    void ingest(std::int64_t timestamp, capture::DecodeResult result);
    void finish(bool read_complete = true);
    const Counters& counters() const { return counters_; }
    const features::Storage& feature_storage() const { return storage_; }

private:
    void drain(std::int64_t watermark);
    void aggregate(const capture::NormalizedPacket& packet);
    void close(std::int64_t watermark, bool eof);
    void correction(std::int64_t start, std::string_view reason);
    void emit(const WindowKey& key, const Aggregate& value, bool complete);
    double feature_value(features::Id id, const WindowKey& key, const Aggregate& value) const;

    Limits limits_;
    features::Plan plan_;
    features::Storage storage_;
    std::ostream& csv_;
    std::ostream& diagnostics_;
    Counters counters_;
    std::vector<capture::NormalizedPacket> reorder_;
    std::map<WindowKey, Aggregate> flows_;
    std::int64_t max_seen_{-1}, first_window_{-1}, watermark_{-1};
    bool degraded_{false}, finished_{false};
};

// Called in capture order for each successfully decoded packet, before aggregation,
// lateness or capacity admission. Capture identity belongs to the caller's context.
// References expire at return. Exceptions abort processing and invalidate the capture.
using PacketObserver = std::function<void(const capture::NormalizedPacket&)>;

// Throws for unsupported/unreadable files, observer errors and failed output streams.
void process_file(const char* path, Limits limits, std::ostream& csv, std::ostream& diagnostics,
                  const PacketObserver& observer = {}, features::Plan plan = {});

}  // namespace sentinel::offline
