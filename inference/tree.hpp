#pragma once
#include "generated_tree.hpp"
#include <algorithm>
#include <array>
#include <cfenv>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <string_view>
namespace sentinel::inference {
static_assert(sizeof(float)==4 && sizeof(double)==8);
static_assert(std::numeric_limits<float>::is_iec559 && std::numeric_limits<double>::is_iec559);
struct Text {
    std::array<char,64> bytes{};
    std::size_t length{};
    void set(std::string_view value) {
        if(value.size()>bytes.size()) throw std::runtime_error("category exceeds 64 bytes");
        std::copy(value.begin(),value.end(),bytes.begin()); length=value.size();
    }
    std::string_view view() const {return {bytes.data(),length};}
};
struct Input {std::array<double,24> numeric{}; std::array<Text,3> categorical{};};
using Encoded=std::array<float,32>;
struct Prediction {double normal,malicious; int label,leaf;};
inline bool malicious(double p) {return p>=data::kThreshold;}
inline void check_environment() {
    if(std::fegetround()!=FE_TONEAREST) throw std::runtime_error("requires round-to-nearest floating point");
}
inline Encoded transform(const Input& input) {
    Encoded result{};
    for(std::size_t i=0;i<24;++i) {
        const auto& s=data::kNumeric[i];
        const double raw=std::isnan(input.numeric[i])?s.median:input.numeric[i];
        const double centered=raw-s.mean;
        const double scaled=centered/s.scale;
        if(!std::isfinite(scaled)||std::abs(scaled)>std::numeric_limits<float>::max())
            throw std::runtime_error("numeric value outside finite float32 domain");
        result[i]=static_cast<float>(scaled);
    }
    for(const auto& s:data::kIndicators)
        result[s.slot]=input.categorical[s.raw].view()==s.category?1.0F:0.0F;
    return result;
}
inline Prediction predict_encoded(const Encoded& input) {
    int index=0;
    for(;;) {
        const auto& node=data::kNodes[static_cast<std::size_t>(index)];
        if(node.left<0) return {node.p0,node.p1,malicious(node.p1)?1:0,index};
        const float value=input[static_cast<std::size_t>(data::kSlot[static_cast<std::size_t>(node.feature)])];
        const bool left=std::isnan(value)?node.missing_left!=0:static_cast<double>(value)<=node.threshold;
        index=left?node.left:node.right;
    }
}
inline Prediction predict(const Input& input) {return predict_encoded(transform(input));}
inline constexpr std::size_t kParameterBytes=sizeof(data::kNodes)+sizeof(data::kNumeric)+sizeof(data::kSlot)+sizeof(data::kIndicators)+sizeof(data::kThreshold);
}
