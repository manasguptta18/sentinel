#include "offline/engine.hpp"

#include <charconv>
#include <cstdio>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <exception>
#include <iostream>
#include <span>
#include <string_view>

namespace {

constexpr std::string_view usage = "Usage: sentinel [--help | --version]\n";

int run(std::span<char*> arguments) {
    const std::string_view option = arguments.empty() ? "" : arguments.front();

    if (arguments.empty() || (arguments.size() == 1 && option == "--help")) {
        std::cout << usage;
        return 0;
    }

    if (arguments.size() == 1 && option == "--version") {
        std::cout << "SENTINEL " << SENTINEL_VERSION << '\n';
        return 0;
    }

    if (arguments.size()==1 && option=="--list-features") {
        for (const auto& e: sentinel::features::catalogue()) std::cout << e.name << ',' << static_cast<unsigned>(e.id) << ',' << e.units << '\n';
        return 0;
    }
    if (arguments.size() >= 2 && option == "--offline") {
        sentinel::offline::Limits limits;
        const char* packet_events_path = nullptr;
        sentinel::features::Plan plan;
        bool feature_option=false;
        for (std::size_t i = 2; i < arguments.size(); i += 2) {
            if (i + 1 == arguments.size()) {
                std::cerr << "Missing offline option value\n";
                return 2;
            }
            const std::string_view name = arguments[i];
            const std::string_view text = arguments[i + 1];
            if (name == "--features") {
                if (feature_option) {std::cerr << "Duplicate features option\n";return 2;}
                try {plan=sentinel::features::Plan::parse(text);}
                catch (const std::exception& e) {std::cerr << e.what() << '\n';return 2;}
                feature_option=true;continue;
            }
            if (name == "--packet-events") {
                if (packet_events_path) {
                    std::cerr << "Duplicate packet events option\n";
                    return 2;
                }
                packet_events_path = arguments[i + 1];
                continue;
            }
            std::size_t value = 0;
            const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
            if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() ||
                value == 0 || value > 65536) {
                std::cerr << "Capacity must be an integer in 1..65536\n";
                return 2;
            }
            if (name == "--max-flows") limits.flow_slots = value;
            else if (name == "--max-reorder") limits.reorder_slots = value;
            else {
                std::cerr << "Unknown offline option\n";
                return 2;
            }
        }
        try {
            const auto close_file = [](std::FILE* file) { std::fclose(file); };
            std::unique_ptr<std::FILE, decltype(close_file)> events(nullptr, close_file);
            sentinel::offline::PacketObserver observer;
            if (packet_events_path) {
                events.reset(std::fopen(packet_events_path, "wx"));
                if (!events) throw std::runtime_error("packet events path must be new and writable");
                std::string header = "source_sequence,timestamp_ns,window_start_ns,domain,ip_version,protocol,"
                    "source,source_port,destination,destination_port,ip_bytes\n";
                if (!plan.legacy()) {header.pop_back();header+=",tcp_flags\n";}
                if (std::fwrite(header.data(), 1, header.size(), events.get()) != header.size())
                    throw std::runtime_error("packet event header write failed");
                observer = [&](const sentinel::capture::NormalizedPacket& packet) {
                    std::ostringstream row;
                    row.imbue(std::locale::classic());
                    row << packet.source_sequence << ',' << packet.timestamp_ns << ','
                        << sentinel::offline::window_start(packet.timestamp_ns) << ',' << packet.observation_domain << ','
                        << static_cast<unsigned>(packet.ip_version) << ',' << static_cast<unsigned>(packet.protocol) << ',';
                    sentinel::capture::write_address(row, packet.source);
                    row << ',' << packet.source.port << ',';
                    sentinel::capture::write_address(row, packet.destination);
                    row << ',' << packet.destination.port << ',' << packet.ip_bytes;
                    if (!plan.legacy()) {row << ',';if (packet.tcp_flags) row << static_cast<unsigned>(*packet.tcp_flags);}
                    row << '\n';
                    const auto text = row.str();
                    if (std::fwrite(text.data(), 1, text.size(), events.get()) != text.size())
                        throw std::runtime_error("packet event write failed");
                };
            }
            sentinel::offline::process_file(arguments[1], limits, std::cout, std::cerr, observer, plan);
            if (events && std::fflush(events.get()) != 0)
                throw std::runtime_error("packet event flush failed");
            if (events && std::fclose(events.release()) != 0)
                throw std::runtime_error("packet event close failed");
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "SENTINEL: " << error.what() << '\n';
            return 1;
        }
    }

    std::cerr << usage;
    return 2;
}

}  // namespace

int main(int argc, char* argv[]) {
    return run(std::span{argv + 1, static_cast<std::size_t>(argc - 1)});
}
