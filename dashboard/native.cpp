// Thin timed adapter. The trained model and preprocessing stay in inference/.
#include "../inference/csv.hpp"
#include <chrono>
#include <clocale>
#include <iomanip>
#include <iostream>
int main(int argc,char** argv) {
    using namespace sentinel::inference;
    try {
        std::setlocale(LC_NUMERIC,"C");check_environment();
        if(argc==2 && std::string_view(argv[1])=="--info") {
            std::cout<<data::kModelSha<<'\n'<<std::setprecision(17)<<data::kThreshold<<'\n';return 0;
        }
        if(argc!=1)throw std::runtime_error("stdin: CSV header and exactly one record required");
        Csv csv(std::cin);Input input,extra;
        if(!csv.next(std::cin,input)||csv.next(std::cin,extra))throw std::runtime_error("exactly one record required");
        const auto begin=std::chrono::steady_clock::now();
        const auto prediction=predict(input);
        const auto end=std::chrono::steady_clock::now();
        const auto ns=std::chrono::duration_cast<std::chrono::nanoseconds>(end-begin).count();
        std::cout<<std::setprecision(17)<<prediction.normal<<','<<prediction.malicious<<','<<prediction.label<<','<<prediction.leaf<<','<<ns<<'\n';
        if(!std::cout)throw std::runtime_error("output failed");
        return 0;
    } catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
