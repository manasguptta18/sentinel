#include "cic/engine.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <locale>
#include <stdexcept>
#include <vector>

namespace {
std::uint32_t u32(const unsigned char* p, bool little) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value = (value << 8U) | p[little ? 3 - i : i];
    return value;
}

void replay(std::istream& in, sentinel::cic::Engine& engine) {
    std::array<unsigned char, 24> h{};
    if (!in.read(reinterpret_cast<char*>(h.data()), h.size()))
        throw std::runtime_error("incomplete classic PCAP header");
    const auto magic = u32(h.data(), false);
    const bool little = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
    const bool nano = magic == 0x4d3cb2a1 || magic == 0xa1b23c4d;
    if ((!little && !nano && magic != 0xa1b2c3d4) ||
        u32(h.data() + 4, little) != (little ? 0x00040002U : 0x00020004U))
        throw std::runtime_error("expected classic PCAP 2.4 (convert PCAPng with provenance first)");
    const auto snaplen = u32(h.data() + 16, little);
    if (!snaplen || snaplen > 262144 || u32(h.data() + 20, little) != 1)
        throw std::runtime_error("unsupported PCAP link type or snaplen");
    std::vector<std::uint8_t> frame(snaplen);
    for (;;) {
        std::array<unsigned char, 16> record{};
        if (!in.read(reinterpret_cast<char*>(record.data()), record.size())) {
            if (in.eof() && !in.bad() && in.gcount() == 0) break;
            throw std::runtime_error("incomplete PCAP record header");
        }
        const auto seconds = u32(record.data(), little);
        const auto fraction = u32(record.data() + 4, little);
        const auto captured = u32(record.data() + 8, little);
        const auto wire = u32(record.data() + 12, little);
        if (captured > snaplen || captured > wire || fraction >= (nano ? 1'000'000'000U : 1'000'000U))
            throw std::runtime_error("invalid PCAP record envelope");
        if (!in.read(reinterpret_cast<char*>(frame.data()), captured))
            throw std::runtime_error("incomplete PCAP frame");
        const auto ns = static_cast<std::int64_t>(seconds) * 1'000'000'000 +
                        static_cast<std::int64_t>(fraction) * (nano ? 1 : 1000);
        engine.ingest({frame.data(), captured}, wire, 1, ns);
    }
}

void print_summary(const sentinel::cic::Counters& counters) {
    std::cerr << "records=" << counters.records << " rows=" << counters.rows
              << " emitted_packets=" << counters.emitted_packets
              << " peak_flows=" << counters.peak_flows
              << " coverage_lost=" << counters.coverage_lost
              << " loss_events=" << counters.loss_events
              << " reported_lost=" << counters.reported_lost << '\n';
    for (std::size_t i = 0; i < sentinel::cic::unknown_names.size(); ++i)
        std::cerr << "unknown." << sentinel::cic::unknown_names[i] << '='
                  << counters.unknown_packets[i] << '\n';
}
}

int main(int argc, char** argv) {
    using namespace sentinel;
    try {
        if (argc < 2 || argc > 3)
            throw std::invalid_argument("usage: sentinel-cic PCAP [flow-capacity]");
        std::size_t capacity = 4096;
        if (argc == 3) {
            const std::string_view arg(argv[2]);
            const auto number = std::from_chars(arg.data(), arg.data() + arg.size(), capacity);
            if (number.ec != std::errc{} || number.ptr != arg.data() + arg.size())
                throw std::invalid_argument("invalid flow capacity");
        }
        std::ifstream in(argv[1], std::ios::binary);
        if (!in) throw std::runtime_error("cannot open capture");
        std::cout.imbue(std::locale::classic());
        cic::Engine engine(capacity, [](const cic::Row& row) {
            std::cout << cic::schema << ',' << row.first_record << ',' << row.last_record << ','
                      << row.first_us << ',' << row.last_us;
            std::cout << ',';
            capture::write_address(std::cout, row.forward);
            std::cout << ',' << row.forward.port << ',';
            capture::write_address(std::cout, row.reverse);
            std::cout << ',' << row.reverse.port;
            for (auto value : row.features) std::cout << ',' << value;
            std::cout << '\n';
            if (!std::cout) throw std::runtime_error("cannot write result");
        });
        std::cout << std::setprecision(17)
                  << "schema,first_record,last_record,first_us,last_us,forward_address,forward_port,reverse_address,reverse_port";
        for (auto name : cic::names) std::cout << ',' << name;
        std::cout << '\n';
        try {
            replay(in, engine);
            engine.finish();
        } catch (...) {
            engine.report_loss(0);
            engine.finish();
            print_summary(engine.counters());
            throw;
        }
        print_summary(engine.counters());
        if (!std::cout.flush()) throw std::runtime_error("cannot flush result");
        return engine.counters().coverage_lost ? 2 : 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 2;
    }
}
