#pragma once
#include "tree.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <istream>
namespace sentinel::inference {
// Fixed storage; no per-row allocation. Single-line RFC4180 subset (no embedded newlines).
class Csv {
    std::array<char,16385> line_{};
    std::array<std::string_view,256> fields_{};
    std::array<std::size_t,27> selected_{};
    std::size_t count_{},columns_{};
    bool read(std::istream& stream) {
        std::size_t n=0; char c{};
        while(stream.get(c)) {
            if(c=='\n') break;
            if(c=='\0'||n==16384) throw std::runtime_error("NUL or line exceeds 16384 bytes");
            line_[n++]=c;
        }
        if(stream.bad()) throw std::runtime_error("input read failure");
        if(n==0&&!stream&&c!='\n') return false;
        if(n&&line_[n-1]=='\r') --n;
        std::size_t p=0,w=0; count_=0;
        for(;;) {
            if(count_==fields_.size()) throw std::runtime_error("more than 256 columns");
            const auto start=w;
            if(p<n&&line_[p]=='"') {
                ++p; bool closed=false;
                while(p<n) {
                    c=line_[p++];
                    if(c=='"') {
                        if(p<n&&line_[p]=='"') {line_[w++]='"'; ++p;}
                        else {closed=true;break;}
                    } else line_[w++]=c;
                }
                if(!closed||(p<n&&line_[p]!=',')) throw std::runtime_error("malformed CSV quoting");
            } else {
                while(p<n&&line_[p]!=',') {
                    if(line_[p]=='"') throw std::runtime_error("quote in unquoted field");
                    line_[w++]=line_[p++];
                }
            }
            fields_[count_++]={line_.data()+start,w-start};
            if(p==n) break;
            ++p;
        }
        return true;
    }
public:
    static double number(std::string_view v) {
        while(!v.empty()&&(v.front()==' '||v.front()=='\t')) v.remove_prefix(1);
        while(!v.empty()&&(v.back()==' '||v.back()=='\t')) v.remove_suffix(1);
        if(v.empty()||v=="nan"||v=="NaN"||v=="NAN") return std::numeric_limits<double>::quiet_NaN();
        if(v.size()>128) throw std::runtime_error("numeric token exceeds 128 bytes");
        // Decimal/scientific input only: strtod's hex/inf/locale extensions are not accepted.
        std::size_t p=0,digits=0;
        if(v[p]=='+'||v[p]=='-') ++p;
        while(p<v.size()&&v[p]>='0'&&v[p]<='9') {++p;++digits;}
        if(p<v.size()&&v[p]=='.') {++p;while(p<v.size()&&v[p]>='0'&&v[p]<='9') {++p;++digits;}}
        if(!digits) throw std::runtime_error("invalid numeric token");
        if(p<v.size()&&(v[p]=='e'||v[p]=='E')) {
            ++p;if(p<v.size()&&(v[p]=='+'||v[p]=='-')) ++p;
            const auto before=p;
            while(p<v.size()&&v[p]>='0'&&v[p]<='9') ++p;
            if(p==before) throw std::runtime_error("invalid exponent");
        }
        if(p!=v.size()) throw std::runtime_error("invalid numeric suffix");
        std::array<char,129> text{};std::copy(v.begin(),v.end(),text.begin());
        char* end=nullptr;const double value=std::strtod(text.data(),&end);
        if(end!=text.data()+v.size()||!std::isfinite(value)) throw std::runtime_error("invalid/nonfinite number");
        return value;
    }
    explicit Csv(std::istream& stream) {
        if(!read(stream)) throw std::runtime_error("missing CSV header");
        columns_=count_;
        for(std::size_t i=0;i<count_;++i) for(std::size_t j=0;j<i;++j)
            if(fields_[i]==fields_[j]) throw std::runtime_error("duplicate CSV header");
        for(std::size_t i=0;i<27;++i) {
            const auto name=i<24?data::kNumericNames[i]:data::kCategoryNames[i-24];
            const auto found=std::find(fields_.begin(),fields_.begin()+static_cast<std::ptrdiff_t>(count_),name);
            if(found==fields_.begin()+static_cast<std::ptrdiff_t>(count_)) throw std::runtime_error("missing required column: "+std::string(name));
            selected_[i]=static_cast<std::size_t>(found-fields_.begin());
        }
    }
    bool next(std::istream& stream,Input& input) {
        if(!read(stream)) return false;
        if(count_!=columns_) throw std::runtime_error("row/header column count mismatch");
        for(std::size_t i=0;i<24;++i) input.numeric[i]=number(fields_[selected_[i]]);
        for(std::size_t i=0;i<3;++i) input.categorical[i].set(fields_[selected_[24+i]]);
        return true;
    }
};
}
