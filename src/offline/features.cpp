#include "offline/features.hpp"
#include <algorithm>
#include <cmath>
#include <limits>
#include <stdexcept>

namespace sentinel::features {
namespace {
constexpr std::array<Descriptor,28> entries{{
 {Id::protocol,"protocol","IANA"},{Id::packets,"packets","packets"},
 {Id::ip_bytes,"ip_bytes","IP bytes"},{Id::min_ip_bytes,"min_ip_bytes","IP bytes"},
 {Id::max_ip_bytes,"max_ip_bytes","IP bytes"},{Id::mean_ip_bytes,"mean_ip_bytes","IP bytes"},
 {Id::span_ms,"span_ms","ms"},{Id::mean_gap_ms,"mean_gap_ms","ms"},
 {Id::minor_direction_fraction,"minor_direction_fraction","fraction"},{Id::is_bidirectional,"is_bidirectional","boolean"},
 {Id::ip_version,"ip_version","integer"},{Id::packets_a,"packets_a","packets"},
 {Id::packets_b,"packets_b","packets"},{Id::ip_bytes_a,"ip_bytes_a","IP bytes"},
 {Id::ip_bytes_b,"ip_bytes_b","IP bytes"},{Id::ip_bytes_stddev,"ip_bytes_stddev","IP bytes"},
 {Id::gap_stddev_ms,"gap_stddev_ms","ms"},{Id::gap_min_ms,"gap_min_ms","ms"},
 {Id::gap_max_ms,"gap_max_ms","ms"},{Id::syn_count,"syn_count","packets"},
 {Id::ack_count,"ack_count","packets"},{Id::fin_count,"fin_count","packets"},
 {Id::rst_count,"rst_count","packets"},{Id::psh_count,"psh_count","packets"},
 {Id::urg_count,"urg_count","packets"},{Id::ece_count,"ece_count","packets"},
 {Id::cwr_count,"cwr_count","packets"},{Id::syn_without_ack_count,"syn_without_ack_count","packets"}
}};
void bump(std::uint64_t& value) {
    if (value==std::numeric_limits<std::uint64_t>::max()) throw std::overflow_error("feature work counter exhausted");
    ++value;
}
constexpr std::array<Id,8> flag_ids{Id::fin_count,Id::syn_count,Id::rst_count,Id::psh_count,
                                 Id::ack_count,Id::urg_count,Id::ece_count,Id::cwr_count};
}
std::span<const Descriptor> catalogue() { return entries; }
const Descriptor& describe(Id id) {
    for (const auto& e: entries) if (e.id==id) return e;
    throw std::invalid_argument("unknown or deferred feature ID");
}
Plan::Plan() {
    for (std::size_t i=0;i<10;++i) {order_[i]=entries[i].id;mask_|=std::uint64_t{1}<<i;}
    count_=10;
}
Plan Plan::select(std::span<const Id> ids) {
    if (ids.empty() || ids.size()>28) throw std::invalid_argument("select 1..28 unique features");
    Plan p;p.legacy_=false;p.count_=0;p.mask_=0;
    for (const auto id: ids) {
        (void)describe(id); // Validate before shifting; arbitrary enum values must be safe.
        if (p.has(id)) throw std::invalid_argument("duplicate feature");
        p.order_[p.count_++]=id;p.mask_|=std::uint64_t{1}<<static_cast<unsigned>(id);
    }
    for (std::size_t i=0;i<8;++i) if (p.has(flag_ids[i])) p.flag_bits_|=1U<<i;
    p.identity_.reserve(128);
    p.identity_="sentinel.features.v2";
    for (const auto id:p.outputs()) p.identity_+="/"+std::to_string(static_cast<unsigned>(id));
    return p;
}
Plan Plan::parse(std::string_view names) {
    if (names.empty() || names.size()>1024) throw std::invalid_argument("feature selection must be 1..1024 characters");
    std::array<Id,28> ids{};std::size_t n=0;
    if (names=="all" || names=="legacy") {
        const auto count=names=="all" ? entries.size() : 10;
        for (;n<count;++n) ids[n]=entries[n].id;
    } else {
        for (;;) {
            const auto comma=names.find(',');const auto token=names.substr(0,comma);
            const auto it=std::find_if(entries.begin(),entries.end(),[&](const auto& e){return e.name==token;});
            if (it==entries.end() || n==28) throw std::invalid_argument("unknown, empty or excessive feature selection");
            ids[n++]=it->id;
            if (comma==std::string_view::npos) break;
            names.remove_prefix(comma+1);
        }
    }
    return select({ids.data(),n});
}
bool Moments::add(double x, std::uint64_t count) {
    if (!count || !std::isfinite(x)) return false;
    const double delta=x-mean;
    const double next=mean+delta/static_cast<double>(count);
    const double m=m2+delta*(x-next);
    if (!std::isfinite(next) || !std::isfinite(m) || m<0) return false;
    mean=next;m2=m;return true;
}
double Moments::stddev(std::uint64_t count) const {
    return count ? std::sqrt(m2/static_cast<double>(count)) : 0;
}
Storage::Storage(const Plan& plan,std::size_t capacity):plan_(plan),capacity_(capacity) {
    if (!capacity || capacity>65536) throw std::invalid_argument("feature slots must be1..65536");
    if (plan.legacy()) return;
    // The fixed capacity cap makes every product below <= several MiB.
    if (plan.has(Id::ip_bytes_stddev)) sizes_.resize(capacity);
    if (plan.has(Id::gap_stddev_ms)) gaps_.resize(capacity);
    if (plan.has(Id::ip_bytes_a)) scalars_[bytes_a].resize(capacity);
    if (plan.has(Id::ip_bytes_b)) scalars_[bytes_b].resize(capacity);
    if (plan.has(Id::gap_min_ms)) scalars_[gap_min].resize(capacity);
    if (plan.has(Id::gap_max_ms)) scalars_[gap_max].resize(capacity);
    if (plan.has(Id::syn_without_ack_count)) scalars_[syn_no_ack].resize(capacity);
    for (std::size_t i=0;i<8;++i) if ((plan.flag_bits()&(1U<<i))!=0) flags_[i].resize(capacity);
    has_columns_=allocated_bytes()!=0;
    if (has_columns_) {
        free_.reserve(capacity);
        for (std::size_t i=capacity;i>0;--i) free_.push_back(i-1);
    }
}
std::size_t Storage::acquire() {
    if (!has_columns_) return 0;
    if (free_.empty()) throw std::logic_error("feature slot exhausted");
    const auto slot=free_.back();free_.pop_back();
    if (!sizes_.empty()) sizes_[slot]={};
    if (!gaps_.empty()) gaps_[slot]={};
    for (auto& v: scalars_) if (!v.empty()) v[slot]=0;
    for (auto& v: flags_) if (!v.empty()) v[slot]=0;
    return slot;
}
void Storage::release(std::size_t slot) {
    if (!has_columns_) return;
    if (slot>=capacity_ || free_.size()>=capacity_) throw std::logic_error("invalid feature slot release");
    free_.push_back(slot);
}
bool Storage::add(std::size_t slot,const capture::NormalizedPacket& p,bool a,
                  std::uint64_t previous,std::int64_t last) {
    if (slot>=capacity_ || p.timestamp_ns<0 || last<0) throw std::invalid_argument("invalid feature slot/timestamp");
    if (previous==std::numeric_limits<std::uint64_t>::max()) return false;
    if (previous && p.timestamp_ns<last) throw std::logic_error("feature packets must be event-time sorted");
    if (!has_columns_) return true;
    Moments size_next{},gap_next{};
    if (!sizes_.empty()) {bump(work_.size_moments);size_next=sizes_[slot];if (!size_next.add(p.ip_bytes,previous+1)) return false;}
    const auto ns=previous ? static_cast<std::uint64_t>(p.timestamp_ns-last) : 0;
    if (previous && !gaps_.empty()) {bump(work_.gap_moments);gap_next=gaps_[slot];if (!gap_next.add(static_cast<double>(ns)/1e6,previous)) return false;}
    if (!sizes_.empty()) sizes_[slot]=size_next;
    if (previous) {
        if (!gaps_.empty()) gaps_[slot]=gap_next;
        auto& minimum=scalars_[gap_min];
        if (!minimum.empty()) {bump(work_.gap_min);minimum[slot]=previous==1 ? ns : std::min(minimum[slot],ns);}
        auto& maximum=scalars_[gap_max];
        if (!maximum.empty()) {bump(work_.gap_max);maximum[slot]=std::max(maximum[slot],ns);}
    }
    auto& bytes=scalars_[a ? bytes_a : bytes_b];
    if (!bytes.empty()) {bump(work_.direction_bytes);bytes[slot]+=p.ip_bytes;} // <= checked total bytes.
    if (p.protocol==capture::Protocol::TCP && plan_.needs_flags()) {
        if (!p.tcp_flags) throw std::invalid_argument("selected flag features require normalized TCP flags");
        for (std::size_t i=0;i<8;++i) if (!flags_[i].empty()) {
            bump(work_.flag_counters);flags_[i][slot]+=((*p.tcp_flags&(1U<<i))!=0);
        }
        if (!scalars_[syn_no_ack].empty()) {
            bump(work_.syn_without_ack);scalars_[syn_no_ack][slot]+=((*p.tcp_flags&0x12U)==0x02U);
        }
    }
    return true;
}
double Storage::value(Id id,std::size_t slot,std::uint64_t count) const {
    switch (id) {
    case Id::ip_bytes_a:return static_cast<double>(scalars_[bytes_a][slot]);
    case Id::ip_bytes_b:return static_cast<double>(scalars_[bytes_b][slot]);
    case Id::ip_bytes_stddev:return sizes_[slot].stddev(count);
    case Id::gap_stddev_ms:return gaps_[slot].stddev(count-1);
    case Id::gap_min_ms:return static_cast<double>(scalars_[gap_min][slot])/1e6;
    case Id::gap_max_ms:return static_cast<double>(scalars_[gap_max][slot])/1e6;
    case Id::syn_without_ack_count:return static_cast<double>(scalars_[syn_no_ack][slot]);
    default:
        for (std::size_t i=0;i<8;++i) if (id==flag_ids[i]) return static_cast<double>(flags_[i][slot]);
        throw std::logic_error("not a stored feature");
    }
}
std::size_t Storage::allocated_bytes() const {
    std::size_t bytes=free_.capacity()*sizeof(std::size_t)+(sizes_.capacity()+gaps_.capacity())*sizeof(Moments);
    for (const auto& v: scalars_) bytes+=v.capacity()*sizeof(std::uint64_t);
    for (const auto& v: flags_) bytes+=v.capacity()*sizeof(std::uint64_t);
    return bytes;
}
} // namespace sentinel::features
