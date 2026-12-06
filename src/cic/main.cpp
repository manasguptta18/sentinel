#include "cic/engine.hpp"
#include "cic/replay.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <locale>
#include <stdexcept>
#include <vector>

namespace {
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
            cic::replay(in, engine);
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
