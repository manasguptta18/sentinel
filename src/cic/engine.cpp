#include "cic/engine.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace sentinel::cic {
namespace {
constexpr unsigned fin = 0x01, syn = 0x02, rst = 0x04, ack = 0x10;
std::uint64_t count(const Stats& s) { return s.forward + s.backward; }
}

std::optional<Features> finalize(const Stats& s) {
    if (s.forward > UINT64_MAX - s.backward || !s.forward || !s.backward ||
        s.duration_us <= 0 || s.duration_us > timeout_us ||
        s.maximum > 65495 || s.maximum > s.bytes || (s.maximum == 0 && s.bytes != 0))
        return {};
    const auto n = count(s);
    // Keep base counters exactly representable in the output's binary64 format.
    constexpr std::uint64_t exact_limit = std::uint64_t{1} << 53U;
    if (n > exact_limit || s.bytes > exact_limit ||
        (s.maximum && n <= UINT64_MAX / s.maximum && s.bytes > n * s.maximum))
        return {};
    const auto seconds = static_cast<double>(s.duration_us) / 1e6;
    const auto packets = static_cast<double>(n);
    const auto bytes = static_cast<double>(s.bytes);
    return Features{seconds, packets, bytes, static_cast<double>(s.maximum), bytes / packets,
                    seconds / static_cast<double>(n - 1),
                    static_cast<double>(std::min(s.forward, s.backward)) / packets,
                    bytes / seconds, packets / seconds};
}

Engine::Engine(std::size_t capacity, Sink sink) : capacity_(capacity), sink_(std::move(sink)) {
    if (!capacity || capacity > 65536 || !sink_) throw std::invalid_argument("invalid CIC engine configuration");
}

void Engine::unknown(Unknown reason, std::uint64_t packets) {
    counters_.unknown_packets[static_cast<std::size_t>(reason)] += packets;
}

void Engine::discard(Flows::iterator it, Unknown reason) {
    unknown(reason, count(it->second.stats));
    order_.erase(it->second.order);
    flows_.erase(it);
}

void Engine::lose_coverage() {
    counters_.coverage_lost = true;
    while (!flows_.empty()) discard(flows_.begin(), Unknown::coverage);
}

void Engine::report_loss(std::uint64_t lost) {
    if (finished_) throw std::logic_error("CIC engine already finished");
    if (counters_.reported_lost > UINT64_MAX - lost) throw std::overflow_error("CIC loss counter overflow");
    counters_.reported_lost += lost;
    ++counters_.loss_events;
    lose_coverage();
}

void Engine::ingest(std::span<const std::uint8_t> frame, std::uint32_t wire_bytes,
                    int link_type, std::int64_t timestamp_ns) {
    if (finished_) throw std::logic_error("CIC engine already finished");
    if (counters_.records == UINT64_MAX) throw std::overflow_error("CIC record counter overflow");
    const auto record = counters_.records++;
    capture::TransportDetails details;
    const auto decoded = capture::decode(frame, wire_bytes, link_type, timestamp_ns, record, true, &details);
    if (!decoded.packet) {
        const bool outside_profile = capture::intentional_exclusion(decoded.rejection) ||
                                     decoded.rejection == capture::Rejection::unsupported_link;
        unknown(outside_profile ? Unknown::unsupported : Unknown::malformed);
        if (!capture::intentional_exclusion(decoded.rejection)) lose_coverage();
        return;
    }
    const auto& p = *decoded.packet;
    if (p.ip_version != capture::IpVersion::IPv4 || p.protocol != capture::Protocol::TCP ||
        p.observation_domain != 0 || p.source == p.destination) {
        unknown(Unknown::unsupported);
        return;
    }
    if (decoded.capture_truncated) {
        unknown(Unknown::truncated);
        lose_coverage();
        return;
    }
    const auto time = timestamp_ns / 1000;
    constexpr std::int64_t cross_flow_lag_us = 100000;
    if (time < high_us_ - cross_flow_lag_us) {
        unknown(Unknown::out_of_order);
        lose_coverage();
        return;
    }
    high_us_ = std::max(high_us_, time);
    if (counters_.coverage_lost) {
        unknown(Unknown::coverage);
        return;
    }

    while (!order_.empty()) {
        const auto oldest = flows_.find(order_.begin()->second);
        if (high_us_ - cross_flow_lag_us - oldest->second.start_us <= timeout_us) break;
        discard(oldest, Unknown::timeout);
    }

    const auto key = capture::flow_key(p);
    const auto flags = *p.tcp_flags;
    const bool initial = (flags & (syn | ack | fin | rst)) == syn;
    auto it = flows_.find(key);
    if (it != flows_.end() && time - it->second.start_us > timeout_us) {
        discard(it, Unknown::timeout);
        it = flows_.end();
    }
    if (it == flows_.end()) {
        if (!initial) {
            unknown(Unknown::missing_start);
            return;
        }
        if (saturated_ || flows_.size() == capacity_) {
            // A later retransmitted SYN may belong to an admission that was missed.
            saturated_ = true;
            unknown(Unknown::capacity);
            return;
        }
        const auto order = order_.emplace(std::pair{time, record}, key).first;
        try {
            it = flows_.emplace(key, Flow{order, p.source, time, time, record,
                                         details.tcp_sequence}).first;
        } catch (...) {
            order_.erase(order);
            throw;
        }
        counters_.peak_flows = std::max(counters_.peak_flows, flows_.size());
    }
    auto& flow = it->second;
    if (time < flow.last_us) {
        unknown(Unknown::out_of_order);
        lose_coverage();
        return;
    }
    flow.last_us = time;
    const bool forward = p.source == flow.source;
    if (initial && (!forward || details.tcp_sequence != flow.initiator_seq)) {
        unknown(Unknown::ambiguous);
        discard(it, Unknown::ambiguous);
        // Continued observations on this tuple cannot establish its missing history.
        saturated_ = true;
        return;
    }
    if (!forward && (flags & (syn | ack)) == (syn | ack) &&
        details.tcp_acknowledgement == flow.initiator_seq + 1U) {
        flow.responder_seq = details.tcp_sequence;
    }
    if (forward && !(flags & syn) && (flags & ack) && flow.responder_seq &&
        details.tcp_acknowledgement == *flow.responder_seq + 1U) {
        flow.established = true;
    }
    auto& stats = flow.stats;
    if (count(stats) == UINT64_MAX || stats.bytes > UINT64_MAX - details.payload_bytes) {
        unknown(Unknown::invalid_stats);
        discard(it, Unknown::invalid_stats);
        saturated_ = true;
        return;
    }
    ++(forward ? stats.forward : stats.backward);
    stats.bytes += details.payload_bytes;
    stats.maximum = std::max(stats.maximum, details.payload_bytes);
    if (!(flags & fin)) return;
    stats.duration_us = time - flow.start_us;
    const auto features = finalize(stats);
    if (!flow.established || !features) {
        discard(it, flow.established ? Unknown::invalid_stats : Unknown::incomplete);
        return;
    }
    const Row row{flow.first_record, record, flow.start_us, time, flow.source,
                  forward ? p.destination : p.source, *features};
    order_.erase(flow.order);
    flows_.erase(it);
    ++counters_.rows;
    counters_.emitted_packets += static_cast<std::uint64_t>(row.features[1]);
    sink_(row);
}

void Engine::finish() {
    if (finished_) return;
    while (!flows_.empty()) discard(flows_.begin(), Unknown::incomplete);
    finished_ = true;
}
}  // namespace sentinel::cic
