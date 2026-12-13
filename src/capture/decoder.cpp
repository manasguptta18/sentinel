#include "capture/decoder.hpp"

#include <algorithm>
#include <limits>

namespace sentinel::capture {
namespace {
std::uint16_t be16(std::span<const std::uint8_t> data, std::size_t at) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(data[at]) << 8U) | data[at + 1]);
}
DecodeResult reject(Rejection reason) { return {std::nullopt, reason}; }
}

DecodeResult decode(std::span<const std::uint8_t> data, std::uint32_t wire_bytes,
                    int link_type, std::int64_t timestamp_ns, std::uint64_t sequence, bool retain_tcp_flags,
                    TransportDetails* details, bool allow_icmp) {
    if (details) *details = {};
    if (timestamp_ns < 0 || timestamp_ns > std::numeric_limits<std::int64_t>::max() - 1'000'000'000)
        return reject(Rejection::invalid_timestamp);
    if (link_type != 1) return reject(Rejection::unsupported_link);
    if (data.size() > wire_bytes) return reject(Rejection::malformed_length);
    if (data.size() < 14) return reject(Rejection::truncated_header);
    std::size_t ip = 14;
    auto type = be16(data, 12);
    unsigned tags = 0;
    std::uint32_t vlan_domain = 0;
    for (; type == 0x8100 || type == 0x88a8; ++tags) {
        if (tags == 2) return reject(Rejection::unsupported_protocol);
        if (data.size() < ip + 4) return reject(Rejection::truncated_header);
        // Literal VLAN stack identity, excluding priority and drop-eligibility bits.
        vlan_domain |= static_cast<std::uint32_t>(be16(data, ip) & 0x0fffU) << (tags == 0 ? 12 : 0);
        if (type == 0x88a8) vlan_domain |= 1U << (tags == 0 ? 25 : 24);
        type = be16(data, ip + 2);
        ip += 4;
    }

    NormalizedPacket packet;
    packet.observation_domain = vlan_domain | (tags << 26U);
    packet.timestamp_ns = timestamp_ns;
    packet.source_sequence = sequence;
    std::size_t transport = 0;
    std::size_t end = 0;
    std::uint8_t protocol = 0;
    if (type == 0x0800) {
        if (data.size() < ip + 20) return reject(Rejection::truncated_header);
        const std::size_t header = (data[ip] & 0x0fU) * 4U;
        const auto total = be16(data, ip + 2);
        if ((data[ip] >> 4U) != 4 || header < 20 || total < header ||
            total > wire_bytes - ip || (be16(data, ip + 6) & 0x8000U) != 0)
            return reject(Rejection::malformed_length);
        if (data.size() < ip + header) return reject(Rejection::truncated_header);
        if (data[ip + 9] != 6 && data[ip + 9] != 17 && !(allow_icmp && data[ip + 9] == 1))
            return reject(Rejection::unsupported_transport);
        if ((be16(data, ip + 6) & 0x3fffU) != 0) return reject(Rejection::fragmented);
        packet.ip_version = IpVersion::IPv4;
        packet.ip_bytes = total;
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(ip + 12), 4, packet.source.address.begin());
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(ip + 16), 4, packet.destination.address.begin());
        transport = ip + header;
        end = ip + total;
        protocol = data[ip + 9];
    } else if (type == 0x86dd) {
        if (data.size() < ip + 40) return reject(Rejection::truncated_header);
        const auto payload = be16(data, ip + 4);
        if ((data[ip] >> 4U) != 6 || 40U + payload > wire_bytes - ip)
            return reject(Rejection::malformed_length);
        if (payload == 0 && data[ip + 6] == 59)
            return reject(Rejection::unsupported_transport);
        if (payload == 0) return reject(Rejection::malformed_length);
        packet.ip_version = IpVersion::IPv6;
        packet.ip_bytes = 40U + payload;
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(ip + 8), 16, packet.source.address.begin());
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(ip + 24), 16, packet.destination.address.begin());
        transport = ip + 40;
        end = ip + packet.ip_bytes;
        protocol = data[ip + 6];
        unsigned extensions = 0;
        while (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 51) {
            if (++extensions > 8) return reject(Rejection::unsupported_protocol);
            if (transport + 2 > end) return reject(Rejection::malformed_length);
            if (transport + 2 > data.size()) return reject(Rejection::truncated_header);
            const std::size_t length = protocol == 51
                ? (static_cast<std::size_t>(data[transport + 1]) + 2) * 4
                : (static_cast<std::size_t>(data[transport + 1]) + 1) * 8;
            if (protocol == 51 && length < 12) return reject(Rejection::malformed_length);
            if (protocol == 0 && transport != ip + 40) return reject(Rejection::malformed_length);
            if (transport + length > end) return reject(Rejection::malformed_length);
            if (transport + length > data.size()) return reject(Rejection::truncated_header);
            protocol = data[transport];
            transport += length;
        }
        if (protocol == 44) return reject(Rejection::fragmented);
    } else {
        return reject(Rejection::unsupported_ethertype);
    }

    std::size_t header = 0;
    if (protocol == 6) {
        packet.protocol = Protocol::TCP;
        if (end - transport < 20) return reject(Rejection::malformed_length);
        if (data.size() < transport + 20) return reject(Rejection::truncated_header);
        header = (data[transport + 12] >> 4U) * 4U;
        if (header < 20 || header > end - transport) return reject(Rejection::malformed_length);
    } else if (protocol == 17) {
        packet.protocol = Protocol::UDP;
        header = 8;
        if (end - transport < header) return reject(Rejection::malformed_length);
        if (data.size() < transport + header) return reject(Rejection::truncated_header);
        const auto length = be16(data, transport + 4);
        if (length < 8 || length != end - transport) return reject(Rejection::malformed_length);
    } else if (allow_icmp && ((packet.ip_version == IpVersion::IPv4 && protocol == 1) ||
                              (packet.ip_version == IpVersion::IPv6 && protocol == 58))) {
        packet.protocol = protocol == 1 ? Protocol::ICMP : Protocol::ICMPv6;
        header = 4;
        if (end - transport < header) return reject(Rejection::malformed_length);
        if (data.size() < transport + header) return reject(Rejection::truncated_header);
    } else {
        return reject(Rejection::unsupported_transport);
    }
    if (data.size() < transport + header) return reject(Rejection::truncated_header);
    if (retain_tcp_flags && packet.protocol == Protocol::TCP) packet.tcp_flags = data[transport + 13];
    if (packet.protocol == Protocol::TCP || packet.protocol == Protocol::UDP) {
        packet.source.port = be16(data, transport);
        packet.destination.port = be16(data, transport + 2);
    }
    if (details) {
        details->payload_bytes = static_cast<std::uint32_t>(end - transport - header);
        if (packet.protocol == Protocol::ICMP || packet.protocol == Protocol::ICMPv6) {
            details->icmp_type = data[transport];
            details->icmp_code = data[transport + 1];
        }
        if (packet.protocol == Protocol::TCP) {
            const auto read32 = [&](std::size_t offset) {
                return (static_cast<std::uint32_t>(be16(data, offset)) << 16U) |
                       be16(data, offset + 2);
            };
            details->tcp_sequence = read32(transport + 4);
            details->tcp_acknowledgement = read32(transport + 8);
        }
    }
    return {packet, Rejection::none, data.size() < wire_bytes};
}
}  // namespace sentinel::capture
