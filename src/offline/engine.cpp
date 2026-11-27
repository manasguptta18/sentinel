#include "offline/engine.hpp"

#include <algorithm>
#include <cfenv>
#include <cmath>
#include <iomanip>
#include <limits>
#include <locale>
#include <ostream>
#include <stdexcept>
#include <tuple>

namespace sentinel::offline {
static_assert(sizeof(float) == 4 && std::numeric_limits<float>::is_iec559);
static_assert(sizeof(double) == 8 && std::numeric_limits<double>::is_iec559);
namespace {
bool later(const capture::NormalizedPacket& a, const capture::NormalizedPacket& b) {
    return std::tie(a.timestamp_ns, a.source_sequence) > std::tie(b.timestamp_ns, b.source_sequence);
}
void canonical_stream(std::ostream& out) {
    out.imbue(std::locale::classic());
    out.setf(std::ios::dec, std::ios::basefield);
    out.setf(std::ios::fmtflags(0), std::ios::floatfield);
    out.unsetf(std::ios::showbase | std::ios::showpos | std::ios::showpoint | std::ios::uppercase);
    out.width(0);
}

}

Engine::Engine(Limits limits, std::ostream& csv, std::ostream& diagnostics, features::Plan plan)
    : limits_(limits), plan_(plan), storage_(plan,limits.flow_slots), csv_(csv), diagnostics_(diagnostics) {
    if (limits.flow_slots == 0 || limits.flow_slots > 65536 ||
        limits.reorder_slots == 0 || limits.reorder_slots > 65536 ||
        limits.lateness_ns < 0 || limits.lateness_ns > window_ns)
        throw std::invalid_argument("capacities must be 1..65536 and lateness 0..1000000000 ns");
    if (std::fegetround() != FE_TONEAREST)
        throw std::runtime_error("feature conversion requires round-to-nearest mode");
    reorder_.reserve(limits.reorder_slots);
    canonical_stream(csv_);
    canonical_stream(diagnostics_);
    if (plan_.legacy()) {
        csv_ << "schema,window_start_ns,domain,ip_version,endpoint_a,port_a,endpoint_b,port_b,complete,"
                "protocol,packets,ip_bytes,min_ip_bytes,max_ip_bytes,mean_ip_bytes,span_ms,mean_gap_ms,"
                "minor_direction_fraction,is_bidirectional\n";
        diagnostics_ << "{\"type\":\"config\",\"diagnostics_schema\":\"sentinel.offline-diagnostics.v2\","
            "\"packet_schema\":\"sentinel.packet.v1\","
            "\"feature_schema\":\"sentinel.flow-window.v1\",\"window_ns\":" << window_ns
            << ",\"lateness_ns\":" << limits_.lateness_ns << ",\"flow_slots\":" << limits_.flow_slots
            << ",\"reorder_slots\":" << limits_.reorder_slots
            << ",\"config_id\":\"sentinel.offline.v2/w1000000000/l" << limits_.lateness_ns
            << "/f" << limits_.flow_slots << "/r" << limits_.reorder_slots << "\""
            << ",\"capture_profile\":\"classic-pcap.ethernet.ip-length.v2\"}\n";
    } else {
        csv_ << "schema,window_start_ns,domain,flow_ip_version,endpoint_a,port_a,endpoint_b,port_b,complete,plan_id";
        for (const auto id: plan_.outputs()) csv_ << ',' << features::describe(id).name;
        csv_ << '\n';
        diagnostics_ << "{\"type\":\"config\",\"diagnostics_schema\":\"sentinel.offline-diagnostics.v2\","
            "\"packet_schema\":\"sentinel.packet.v2\",\"feature_schema\":\"sentinel.flow-window.v2\","
            "\"window_ns\":" << window_ns << ",\"lateness_ns\":" << limits_.lateness_ns
            << ",\"flow_slots\":" << limits_.flow_slots << ",\"reorder_slots\":" << limits_.reorder_slots
            << ",\"plan_id\":\"" << plan_.identity() << "\",\"capture_profile\":\"classic-pcap.ethernet.ip-length.v2\","
            << "\"feature_state_bytes\":" << storage_.allocated_bytes() << ",\"features\":[";
        bool first=true;
        for (const auto id: plan_.outputs()) {
            if (!first) diagnostics_ << ',';
            first=false;diagnostics_ << "{\"id\":" << static_cast<unsigned>(id)
                << ",\"name\":\"" << features::describe(id).name << "\",\"units\":\""
                << features::describe(id).units << "\"}";
    }
        diagnostics_ << "]}\n";
    }
}

void Engine::correction(std::int64_t start, std::string_view reason) {
    degraded_ = true;
    if (counters_.corrections == std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("coverage correction counter exhausted");
    ++counters_.corrections;
    diagnostics_ << "{\"type\":\"coverage_correction\",\"window_start_ns\":" << start
        << ",\"window_end_ns\":" << start + window_ns
        << ",\"reason\":\"" << reason << "\",\"scope\":\""
        << (reason == "invalid_timestamp" || reason == "capture_read_error" ? "capture" : "window")
        << "\",\"subsequent_rows_incomplete\":true}\n";
}

void Engine::ingest(std::int64_t timestamp, capture::DecodeResult result) {
    if (finished_) throw std::logic_error("input after finish");
    const auto reason = static_cast<std::size_t>(result.rejection);
    if (reason >= counters_.rejected.size() || result.packet.has_value() != (reason == 0))
        throw std::invalid_argument("inconsistent decode outcome");
    if (result.packet) {
        const auto& packet = *result.packet;
        if (packet.timestamp_ns != timestamp)
            throw std::invalid_argument("packet and observation timestamp differ");
        if ((packet.ip_version != capture::IpVersion::IPv4 && packet.ip_version != capture::IpVersion::IPv6) ||
            (packet.protocol != capture::Protocol::TCP && packet.protocol != capture::Protocol::UDP))
            throw std::invalid_argument("unsupported normalized packet version/protocol");
        const std::uint32_t base = packet.ip_version == capture::IpVersion::IPv4 ? 20 : 40;
        const std::uint32_t transport = packet.protocol == capture::Protocol::TCP ? 20 : 8;
        if ((packet.protocol==capture::Protocol::UDP && packet.tcp_flags) ||
            (plan_.needs_flags() && packet.protocol==capture::Protocol::TCP && !packet.tcp_flags))
            throw std::invalid_argument("normalized TCP flags do not match protocol/feature plan");
        if (packet.ip_bytes < base + transport || packet.ip_bytes > (base == 20 ? 65535U : 65575U))
            throw std::invalid_argument("invalid normalized IP length");
        if (base == 20 &&
            (!std::all_of(packet.source.address.begin() + 4, packet.source.address.end(), [](auto b) { return b == 0; }) ||
             !std::all_of(packet.destination.address.begin() + 4, packet.destination.address.end(), [](auto b) { return b == 0; })))
            throw std::invalid_argument("invalid normalized IPv4 padding");
    }
    if (counters_.records == std::numeric_limits<std::uint64_t>::max())
        throw std::overflow_error("input record counter exhausted");
    ++counters_.records;
    if (timestamp < 0 || timestamp > std::numeric_limits<std::int64_t>::max() - window_ns) {
        ++counters_.rejected[static_cast<std::size_t>(capture::Rejection::invalid_timestamp)];
        correction(0, "invalid_timestamp");
        return;
    }
    const auto start = window_start(timestamp);
    if (first_window_ < 0 || start < first_window_) first_window_ = start;
    max_seen_ = std::max(max_seen_, timestamp);
    const auto next_watermark = std::max<std::int64_t>(-1, max_seen_ - limits_.lateness_ns);
    if (!result.packet) {
        if (capture::intentional_exclusion(result.rejection)) {
            ++counters_.excluded[reason];
        } else {
            ++counters_.rejected[reason];
            correction(start, capture::rejection_names[reason]);
        }
    } else {
        ++counters_.decoded;
        counters_.capture_truncated += static_cast<unsigned>(result.capture_truncated);
        if (timestamp < watermark_) {
            ++counters_.late;
            correction(start, "late_packet");
        } else {
            drain(next_watermark);
            if (timestamp <= next_watermark) {
                aggregate(*result.packet);
            } else if (reorder_.size() == limits_.reorder_slots) {
                ++counters_.reorder_dropped;
                correction(start, "reorder_capacity");
            } else {
                reorder_.push_back(*result.packet);
                std::push_heap(reorder_.begin(), reorder_.end(), later);
                counters_.peak_reorder = std::max(counters_.peak_reorder, reorder_.size());
            }
        }
    }
    drain(next_watermark);
    close(next_watermark, false);
    watermark_ = next_watermark;
}

void Engine::drain(std::int64_t watermark) {
    while (!reorder_.empty() && reorder_.front().timestamp_ns <= watermark) {
        std::pop_heap(reorder_.begin(), reorder_.end(), later);
        const auto packet = reorder_.back();
        reorder_.pop_back();
        aggregate(packet);
    }
}

void Engine::aggregate(const capture::NormalizedPacket& packet) {
    close(packet.timestamp_ns, false);
    const WindowKey key{window_start(packet.timestamp_ns), capture::flow_key(packet)};
    auto it = flows_.find(key);
    if (it == flows_.end()) {
        if (flows_.size() == limits_.flow_slots) {
            ++counters_.flow_dropped;
            correction(key.start, "flow_capacity");
            return;
        }
        it = flows_.emplace(key, Aggregate{0, 0, 0, packet.ip_bytes, packet.ip_bytes,
                                         packet.timestamp_ns, packet.timestamp_ns}).first;
        if (!plan_.legacy()) it->second.feature_slot=storage_.acquire();
        counters_.peak_flows = std::max(counters_.peak_flows, flows_.size());
    }
    auto& value = it->second;
    bool ok=true;
    if (plan_.legacy()) ok=value.add(packet,packet.source==key.flow.first);
    else {
        if (value.packets==std::numeric_limits<std::uint64_t>::max() ||
            value.bytes>std::numeric_limits<std::uint64_t>::max()-packet.ip_bytes) ok=false;
        else if (!storage_.add(value.feature_slot,packet,packet.source==key.flow.first,value.packets,value.last_ts)) ok=false;
        else {
            const bool first=value.packets==0;
            if (first) value.first_ts=packet.timestamp_ns;
            value.last_ts=packet.timestamp_ns;
            if (plan_.has(features::Id::min_ip_bytes)) value.min_bytes=first ? packet.ip_bytes : std::min(value.min_bytes,packet.ip_bytes);
            if (plan_.has(features::Id::max_ip_bytes)) value.max_bytes=first ? packet.ip_bytes : std::max(value.max_bytes,packet.ip_bytes);
            if (plan_.has(features::Id::packets_a) || plan_.has(features::Id::packets_b) ||
                plan_.has(features::Id::minor_direction_fraction) || plan_.has(features::Id::is_bidirectional))
                value.first_direction+=static_cast<unsigned>(packet.source==key.flow.first);
            ++value.packets;value.bytes+=packet.ip_bytes;
        }
    }
    if (!ok) {
        ++counters_.overflow;
        correction(key.start, "arithmetic_overflow");
        return;
    }
    ++counters_.aggregated;
}

bool Aggregate::add(const capture::NormalizedPacket& packet, bool first_direction_packet) {
    if (packets == std::numeric_limits<std::uint64_t>::max() ||
        bytes > std::numeric_limits<std::uint64_t>::max() - packet.ip_bytes)
        return false;
    if (packets == 0) {
        min_bytes = max_bytes = packet.ip_bytes;
        first_ts = last_ts = packet.timestamp_ns;
    } else {
        min_bytes = std::min(min_bytes, packet.ip_bytes);
        max_bytes = std::max(max_bytes, packet.ip_bytes);
        first_ts = std::min(first_ts, packet.timestamp_ns);
        last_ts = std::max(last_ts, packet.timestamp_ns);
    }
    ++packets;
    bytes += packet.ip_bytes;
    first_direction += static_cast<unsigned>(first_direction_packet);
    return true;
}

void Engine::close(std::int64_t watermark, bool eof) {
    while (!flows_.empty()) {
        const auto it = flows_.begin();
        if (!eof && it->first.start + window_ns > watermark) break;
        const bool complete = !degraded_ && it->first.start > first_window_ &&
                              it->first.start + window_ns <= max_seen_;
        emit(it->first, it->second, complete);
        if (!plan_.legacy()) storage_.release(it->second.feature_slot);
        flows_.erase(it);
    }
}

double Engine::feature_value(features::Id id,const WindowKey& key,const Aggregate& value) const {
    using features::Id;
    switch (id) {
    case Id::protocol:return static_cast<unsigned>(key.flow.protocol);
    case Id::ip_version:return static_cast<unsigned>(key.flow.ip_version);
    case Id::packets:return static_cast<double>(value.packets);
    case Id::ip_bytes:return static_cast<double>(value.bytes);
    case Id::min_ip_bytes:return value.min_bytes;
    case Id::max_ip_bytes:return value.max_bytes;
    case Id::mean_ip_bytes:return static_cast<double>(value.bytes)/static_cast<double>(value.packets);
    case Id::span_ms:return static_cast<double>(value.last_ts-value.first_ts)/1e6;
    case Id::mean_gap_ms:return value.packets>1 ? static_cast<double>(value.last_ts-value.first_ts)/1e6/static_cast<double>(value.packets-1) : 0;
    case Id::minor_direction_fraction:return static_cast<double>(std::min(value.first_direction,value.packets-value.first_direction))/static_cast<double>(value.packets);
    case Id::is_bidirectional:return value.first_direction && value.first_direction<value.packets ? 1 : 0;
    case Id::packets_a:return static_cast<double>(value.first_direction);
    case Id::packets_b:return static_cast<double>(value.packets-value.first_direction);
    default:return storage_.value(id,value.feature_slot,value.packets);
    }
}

void Engine::emit(const WindowKey& key,const Aggregate& value,bool complete) {
    csv_ << (plan_.legacy() ? feature_schema : "sentinel.flow-window.v2") << ',' << key.start << ','
         << key.flow.observation_domain << ',' << static_cast<unsigned>(key.flow.ip_version) << ',';
    capture::write_address(csv_,key.flow.first);csv_ << ',' << key.flow.first.port << ',';
    capture::write_address(csv_,key.flow.second);csv_ << ',' << key.flow.second.port << ',' << static_cast<unsigned>(complete);
    if (!plan_.legacy()) csv_ << ',' << plan_.identity();
    csv_ << std::setprecision(std::numeric_limits<float>::max_digits10);
    if (plan_.legacy()) {
        // Fixed-size legacy export allows constant-ID specialization while sharing formulas.
        using features::Id;
        const std::array<double,10> values{
            feature_value(Id::protocol,key,value),feature_value(Id::packets,key,value),
            feature_value(Id::ip_bytes,key,value),feature_value(Id::min_ip_bytes,key,value),
            feature_value(Id::max_ip_bytes,key,value),feature_value(Id::mean_ip_bytes,key,value),
            feature_value(Id::span_ms,key,value),feature_value(Id::mean_gap_ms,key,value),
            feature_value(Id::minor_direction_fraction,key,value),feature_value(Id::is_bidirectional,key,value)};
        for (const auto x:values) csv_ << ',' << static_cast<float>(x);
    } else for (const auto id:plan_.outputs()) {
        const auto x=feature_value(id,key,value);
        if (!std::isfinite(x) || !std::isfinite(static_cast<float>(x))) throw std::overflow_error("nonfinite feature export");
        csv_ << ',' << static_cast<float>(x);
    }
    csv_ << '\n';
    ++counters_.rows;
    if (!complete) ++counters_.incomplete_rows;
}

void Engine::finish(bool read_complete) {
    if (finished_) throw std::logic_error("duplicate finish");
    if (!read_complete) correction(0, "capture_read_error");
    drain(std::numeric_limits<std::int64_t>::max());
    close(std::numeric_limits<std::int64_t>::max(), true);
    finished_ = true;
    csv_.flush();
    const bool output_complete = static_cast<bool>(csv_);
    diagnostics_ << "{\"type\":\"summary\",\"records\":" << counters_.records
        << ",\"decoded\":" << counters_.decoded << ",\"capture_truncated\":" << counters_.capture_truncated
        << ",\"aggregated\":" << counters_.aggregated
        << ",\"late\":" << counters_.late << ",\"reorder_dropped\":" << counters_.reorder_dropped
        << ",\"flow_dropped\":" << counters_.flow_dropped << ",\"overflow\":" << counters_.overflow
        << ",\"rows\":" << counters_.rows << ",\"incomplete_rows\":" << counters_.incomplete_rows
        << ",\"corrections\":" << counters_.corrections << ",\"peak_flows\":" << counters_.peak_flows
        << ",\"peak_reorder\":" << counters_.peak_reorder
        << ",\"source_packet_loss\":null,\"source_event_loss\":null,\"read_complete\":"
        << (read_complete ? "true" : "false") << ",\"output_complete\":"
        << (output_complete ? "true" : "false") << ",\"capture_degraded\":"
        << (degraded_ ? "true" : "false") << ",\"rejected\":{";
    for (std::size_t i = 1; i < counters_.rejected.size(); ++i) {
        if (capture::intentional_exclusion(static_cast<capture::Rejection>(i))) continue;
        if (i != 1) diagnostics_ << ',';
        diagnostics_ << '"' << capture::rejection_names[i] << "\":" << counters_.rejected[i];
    }
    diagnostics_ << "},\"excluded\":{";
    bool first = true;
    for (std::size_t i = 1; i < counters_.excluded.size(); ++i) {
        if (!capture::intentional_exclusion(static_cast<capture::Rejection>(i))) continue;
        if (!first) diagnostics_ << ',';
        first = false;
        diagnostics_ << '"' << capture::rejection_names[i] << "\":" << counters_.excluded[i];
    }
    diagnostics_ << "}}\n";
    if (!plan_.legacy()) {
        const auto& w=storage_.work();
        diagnostics_ << "{\"type\":\"feature_work\",\"state_bytes\":" << storage_.allocated_bytes()
            << ",\"size_moments\":" << w.size_moments << ",\"gap_moments\":" << w.gap_moments
            << ",\"gap_min\":" << w.gap_min << ",\"gap_max\":" << w.gap_max
            << ",\"direction_bytes\":" << w.direction_bytes << ",\"flag_counters\":" << w.flag_counters
            << ",\"syn_without_ack\":" << w.syn_without_ack << "}\n";
    }
    diagnostics_.flush();
    if (!csv_ || !diagnostics_) throw std::runtime_error("output stream failed");
}
}  // namespace sentinel::offline
