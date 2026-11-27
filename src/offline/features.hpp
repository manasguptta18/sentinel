#pragma once
#include "capture/packet.hpp"
#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel::features {
// Stable IDs follow the researched48-feature catalogue. Deferred IDs remain reserved.
enum class Id : unsigned {
    protocol=0, packets=1, ip_bytes=2, min_ip_bytes=3, max_ip_bytes=4, mean_ip_bytes=5,
    span_ms=6, mean_gap_ms=7, minor_direction_fraction=8, is_bidirectional=9,
    ip_version=10, packets_a=11, packets_b=12, ip_bytes_a=13, ip_bytes_b=14,
    ip_bytes_stddev=15, gap_stddev_ms=20, gap_min_ms=21, gap_max_ms=22,
    syn_count=34, ack_count=35, fin_count=36, rst_count=37, psh_count=38,
    urg_count=39, ece_count=40, cwr_count=41, syn_without_ack_count=42
};
struct Descriptor { Id id; std::string_view name, units; };
std::span<const Descriptor> catalogue();
const Descriptor& describe(Id id);
class Plan {
public:
    Plan(); // The byte-compatible legacy default.
    static Plan parse(std::string_view names); // all, legacy or ordered comma-separated names.
    static Plan select(std::span<const Id> ids);
    bool legacy() const { return legacy_; }
    bool has(Id id) const { const auto index=static_cast<unsigned>(id); return index<64 && (mask_ & (std::uint64_t{1} << index)) != 0; }
    bool needs_flags() const { return flag_bits_ || has(Id::syn_without_ack_count); }
    unsigned flag_bits() const { return flag_bits_; }
    std::span<const Id> outputs() const { return {order_.data(), count_}; }
    std::string_view identity() const { return legacy_ ? "sentinel.features.v1" : std::string_view(identity_); }
private:
    std::string identity_;
    bool legacy_{true};
    unsigned flag_bits_{};
    std::uint64_t mask_{};
    std::array<Id,28> order_{};
    std::size_t count_{};
};

// Optional bounded statistic columns. A column is allocated only when needed.
// Counts/checked byte sum and timestamps live in the mandatory engine aggregate.
struct Moments {
    double mean{}, m2{};
    bool add(double value, std::uint64_t count);
    double stddev(std::uint64_t count) const;
};
class Storage {
public:
    Storage(const Plan& plan, std::size_t capacity);
    std::size_t acquire();
    void release(std::size_t slot);
    bool add(std::size_t slot, const capture::NormalizedPacket& packet, bool a,
             std::uint64_t previous_count, std::int64_t last_timestamp);
    double value(Id id, std::size_t slot, std::uint64_t count) const;
    std::size_t allocated_bytes() const;
    struct Work { std::uint64_t size_moments{}, gap_moments{}, gap_min{}, gap_max{},
                  direction_bytes{}, flag_counters{}, syn_without_ack{}; };
    const Work& work() const { return work_; }
private:
    Plan plan_;
    bool has_columns_{};
    std::size_t capacity_;
    std::vector<std::size_t> free_;
    std::vector<Moments> sizes_, gaps_;
    // Allocated scalar columns have stable small indices; no per-packet lookup by name.
    enum Scalar : std::size_t { bytes_a, bytes_b, gap_min, gap_max, syn_no_ack, scalar_count };
    std::array<std::vector<std::uint64_t>,scalar_count> scalars_;
    std::array<std::vector<std::uint64_t>,8> flags_;
    Work work_;
};
} // namespace sentinel::features
