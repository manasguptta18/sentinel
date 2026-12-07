#pragma once
#include "csv_first/v2_generated.hpp"
#include <cmath>
#include <stdexcept>

namespace sentinel::csvmodel {
inline int classify(double probability) {
    if (std::abs(probability - threshold) <= 1e-12) return -1;
    return probability >= threshold ? 1 : 0;
}

inline double predict(const std::array<double, 9>& x) {
    for (double value : x)
        if (!std::isfinite(value) || value < 0) throw std::invalid_argument("invalid v2 model input");
    int index = roots[0];
    for (std::size_t steps = 0; steps < nodes.size(); ++steps) {
        const auto& node = nodes.at(static_cast<std::size_t>(index));
        if (node.feature < 0) return node.probability;
        const auto feature = static_cast<std::size_t>(node.feature);
        const double value = static_cast<double>(static_cast<float>(x.at(feature)));
        index = value <= node.split ? node.left : node.right;
    }
    throw std::runtime_error("invalid v2 tree traversal");
}
}
