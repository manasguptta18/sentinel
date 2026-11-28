#include "csv.hpp"
#include <clocale>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
int main(int argc,char** argv) {
    using namespace sentinel::inference;
    std::size_t rows=0;
    try {
        std::setlocale(LC_NUMERIC,"C");check_environment();
        if(argc==2&&std::string_view(argv[1])=="--info") {
            std::cout<<"179 nodes; threshold 0.6; 27 raw -> 32 selected encoded features\nmodel_sha256="<<data::kModelSha
                     <<"\nparameter_array_bytes="<<kParameterBytes<<"\n";return 0;
        }
        if(argc!=2) throw std::runtime_error("usage: sentinel-tree INPUT.csv (or - for stdin); --info");
        std::ifstream file;
        if(std::string_view(argv[1])!="-") {file.open(argv[1]);if(!file) throw std::runtime_error("cannot open input");}
        auto& stream=std::string_view(argv[1])=="-"?std::cin:file;
        Csv csv(stream); Input input;
        std::cout<<"p_normal,p_malicious,prediction,leaf\n"<<std::setprecision(17);
        while(csv.next(stream,input)) {
            const auto p=predict(input);
            std::cout<<p.normal<<','<<p.malicious<<','<<p.label<<','<<p.leaf<<'\n';
            if(!std::cout) throw std::runtime_error("output write failure");
            ++rows;
        }
        std::cout.flush();if(!std::cout) throw std::runtime_error("output flush failure");
        double peak=-1;std::ifstream status("/proc/self/status");std::string line;
        while(std::getline(status,line)) if(line.starts_with("VmHWM:")) peak=std::stod(line.substr(6))/1024.;
        std::cerr<<"cpu_seconds="<<static_cast<double>(std::clock())/CLOCKS_PER_SEC<<" peak_RSS_MiB="<<peak<<'\n';
        std::cerr<<"complete rows="<<rows<<'\n';return 0;
    } catch(const std::exception& e) {
        std::cerr<<"FAILED after rows="<<rows<<"; discard partial output: "<<e.what()<<'\n';return 1;
    }
}
