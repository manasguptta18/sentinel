#include "capture/packet.hpp"

#include <ostream>

namespace sentinel::capture {
void write_address(std::ostream& out, const Endpoint& endpoint) {
    constexpr char digits[] = "0123456789abcdef";
    for (const auto byte : endpoint.address) out << digits[byte >> 4U] << digits[byte & 15U];
}
}
