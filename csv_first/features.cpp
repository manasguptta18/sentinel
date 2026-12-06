#include "cic/engine.hpp"
#include <charconv>
#include <iomanip>
#include <iostream>
#include <string_view>
#include <array>

int main() {
    std::cout << std::setprecision(17);
    std::array<char,257> line{};
    while (std::cin.getline(line.data(),line.size())) {
        std::string_view rest(line.data());
        std::array<std::string_view,5> fields{};
        bool ok=true;
        for (std::size_t i=0;i<5;++i) {
            const auto comma=rest.find(',');
            if ((i<4)==(comma==std::string_view::npos)) {ok=false;break;}
            fields[i]=rest.substr(0,comma);
            if (comma!=std::string_view::npos) rest.remove_prefix(comma+1);
        }
        sentinel::cic::Stats s;
        auto parse=[&](auto& n,std::size_t i) {
            const auto f=fields[i];auto r=std::from_chars(f.data(),f.data()+f.size(),n);
            return !f.empty() && r.ec==std::errc{} && r.ptr==f.data()+f.size();
        };
        ok=ok && parse(s.forward,0) && parse(s.backward,1) && parse(s.bytes,2) && parse(s.maximum,3) && parse(s.duration_us,4);
        const auto value=ok?sentinel::cic::finalize(s):std::nullopt;
        if (!value) std::cout << "unknown\n";
        else {for(std::size_t i=0;i<value->size();++i)std::cout << (i?",":"") << (*value)[i];std::cout<<'\n';}
        if(!std::cout)return 2;
    }
    return std::cin.eof()?0:2;
}
