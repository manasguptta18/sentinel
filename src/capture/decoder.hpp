#pragma once

#include "capture/packet.hpp"

#include <cstddef>
#include <optional>
#include <span>

namespace sentinel::capture {

enum class Rejection : std::size_t {
    none, unsupported_link, truncated_header, malformed_length, fragmented,
    unsupported_protocol, invalid_timestamp, count
};
inline constexpr std::array<std::string_view, static_cast<std::size_t>(Rejection::count)>
    rejection_names = {"none", "unsupported_link", "truncated_header", "malformed_length",
                       "fragmented", "unsupported_protocol", "invalid_timestamp"};

struct DecodeResult {
    std::optional<NormalizedPacket> packet;
    Rejection rejection{Rejection::none};
    bool capture_truncated{false};
};

// Ethernet link type is 1. wire_bytes is the original frame size, excluding FCS.
DecodeResult decode(std::span<const std::uint8_t> bytes, std::uint32_t wire_bytes,
                    int link_type, std::int64_t timestamp_ns, std::uint64_t sequence);

}  // namespace sentinel::capture
