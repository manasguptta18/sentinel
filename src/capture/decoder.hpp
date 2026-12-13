#pragma once

#include "capture/packet.hpp"

#include <cstddef>
#include <optional>
#include <span>

namespace sentinel::capture {

enum class Rejection : std::size_t {
    none, unsupported_link, truncated_header, malformed_length, fragmented,
    unsupported_protocol, invalid_timestamp, unsupported_ethertype, unsupported_transport, count
};
inline constexpr std::array<std::string_view, static_cast<std::size_t>(Rejection::count)>
    rejection_names = {"none", "unsupported_link", "truncated_header", "malformed_length",
                       "fragmented", "unsupported_protocol", "invalid_timestamp",
                       "unsupported_ethertype", "unsupported_transport"};

// These outcomes identify traffic definitively outside the direct TCP/UDP profile.
// Decoder traversal limits and unknown/missing supported headers remain rejections.
inline bool intentional_exclusion(Rejection reason) {
    return reason == Rejection::unsupported_ethertype || reason == Rejection::unsupported_transport;
}

struct DecodeResult {
    std::optional<NormalizedPacket> packet;
    Rejection rejection{Rejection::none};
    bool capture_truncated{false};
};

// Optional checked transport metadata for consumers that need payload or handshake data.
struct TransportDetails {
    std::uint32_t payload_bytes{};
    std::uint32_t tcp_sequence{};
    std::uint32_t tcp_acknowledgement{};
    std::uint8_t icmp_type{};
    std::uint8_t icmp_code{};
};

// Ethernet link type is 1. wire_bytes is the original frame size, excluding FCS.
DecodeResult decode(std::span<const std::uint8_t> bytes, std::uint32_t wire_bytes,
                    int link_type, std::int64_t timestamp_ns, std::uint64_t sequence,
                    bool retain_tcp_flags = false, TransportDetails* details = nullptr,
                    bool allow_icmp = false);

}  // namespace sentinel::capture
