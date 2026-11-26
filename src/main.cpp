#include "offline/engine.hpp"

#include <charconv>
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

    if (arguments.size() >= 2 && option == "--offline") {
        sentinel::offline::Limits limits;
        for (std::size_t i = 2; i < arguments.size(); i += 2) {
            if (i + 1 == arguments.size()) {
                std::cerr << "Missing offline option value\n";
                return 2;
            }
            const std::string_view name = arguments[i];
            const std::string_view text = arguments[i + 1];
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
            sentinel::offline::process_file(arguments[1], limits, std::cout, std::cerr);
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
