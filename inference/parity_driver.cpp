// Test-only encoded interface; the deployed executable accepts raw CSV exclusively.
#include "tree.hpp"
#include <iostream>
#include <iomanip>
int main() {
    using namespace sentinel::inference;
    check_environment();std::cout<<std::setprecision(17);
    Encoded row{};
    while(std::cin>>row[0]) {
        for(std::size_t i=1;i<row.size();++i) if(!(std::cin>>row[i])) return 1;
        const auto p=predict_encoded(row);
        std::cout<<p.normal<<','<<p.malicious<<','<<p.label<<','<<p.leaf<<'\n';
    }
    return std::cin.eof()?0:1;
}
