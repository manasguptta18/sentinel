#pragma once

#include <array>
#include <cstdint>

namespace sentinel::capture {

enum class IpVersion : std::uint8_t {
    IPv4 = 4,
    IPv6 = 6
};

enum class Protocol : std::uint8_t {
    TCP = 6,
    UDP = 17
};

enum class Direction : std::uint8_t {
    Unknown,
    Ingress,
    Egress
};

struct Endpoint {
    std::array<std::uint8_t, 16> address{};
    std::uint16_t port{};
};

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
};

}
