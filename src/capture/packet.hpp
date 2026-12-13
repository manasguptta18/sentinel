#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string_view>

namespace sentinel::capture {

inline constexpr std::string_view packet_schema = "sentinel.packet.v1";
inline constexpr std::string_view extended_packet_schema = "sentinel.packet.v2";
enum class IpVersion : std::uint8_t { IPv4 = 4, IPv6 = 6 };
enum class Protocol : std::uint8_t { ICMP = 1, TCP = 6, UDP = 17, ICMPv6 = 58 };
enum class Direction : std::uint8_t { Unknown, Ingress, Egress };

struct Endpoint {
    // IPv4 occupies the first four bytes, with twelve trailing zero bytes.
    std::array<std::uint8_t, 16> address{};
    std::uint16_t port{};
    auto operator<=>(const Endpoint&) const = default;
};

void write_address(std::ostream& out, const Endpoint& endpoint);

struct NormalizedPacket {
    std::int64_t timestamp_ns{};
    std::uint64_t source_sequence{};
    std::uint32_t observation_domain{};
    IpVersion ip_version{};
    Protocol protocol{};
    Endpoint source{};
    Endpoint destination{};
    std::uint32_t ip_bytes{};
    Direction direction{Direction::Unknown};
    // Only populated when the immutable feature plan requests TCP flag fields.
    std::optional<std::uint8_t> tcp_flags;
};

struct FlowKey {
    std::uint32_t observation_domain{};
    IpVersion ip_version{};
    Protocol protocol{};
    Endpoint first{};
    Endpoint second{};
    auto operator<=>(const FlowKey&) const = default;
};

inline FlowKey flow_key(const NormalizedPacket& packet) {
    const bool reversed = packet.destination < packet.source;
    return {packet.observation_domain, packet.ip_version, packet.protocol,
            reversed ? packet.destination : packet.source,
            reversed ? packet.source : packet.destination};
}

}  // namespace sentinel::capture
