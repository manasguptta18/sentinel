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

    std::cerr << usage;
    return 2;
}

}  // namespace

int main(int argc, char* argv[]) {
    return run(std::span{argv + 1, static_cast<std::size_t>(argc - 1)});
}
