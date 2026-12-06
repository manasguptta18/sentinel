#pragma once
#ifdef SENTINEL_CSV_BASELINE
#include "csv_first/generated_baseline.hpp"
#else
#include "csv_first/generated_selected.hpp"
#endif
#include <cmath>
#include <stdexcept>
namespace sentinel::csvmodel {
inline int classify(double probability) {
    // Deterministic abstention for measured libm/BLAS rounding at the boundary.
    if (std::abs(probability-threshold)<=1e-12) return -1;
    return probability>=threshold?1:0;
}
inline double predict(const std::array<double,9>& x) {
    for(auto v:x) if(!std::isfinite(v)||v<0)throw std::invalid_argument("non-finite/negative model input");
    if constexpr(kind==1) {
        double z=intercept;
        for(std::size_t i=0;i<9;++i) z+=weights[i]*((std::log1p(x[i])-center[i])/scale[i]);
        if(z>=0)return 1/(1+std::exp(-z));
        const double e=std::exp(z);return e/(1+e);
    } else {
        double sum=0;
        for(int root:roots) {
            auto index=root;
            for(std::size_t steps=0;steps<nodes.size();++steps) {
                const auto& n=nodes.at(static_cast<std::size_t>(index));
                if(n.feature<0){sum+=n.probability;break;}
                const double value=static_cast<double>(static_cast<float>(x.at(static_cast<std::size_t>(n.feature))));
                index=value<=n.split?n.left:n.right;
            }
        }
        return sum/static_cast<double>(roots.size());
    }
}
}
