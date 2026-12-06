#include "csv_first/model.hpp"
#include <charconv>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <sstream>
#include <vector>
#include <sys/resource.h>

bool read(std::istream& in,std::array<double,9>& x) {
    std::array<char,2049> buffer{};
    if(!in.getline(buffer.data(),buffer.size())) {if(in.eof()&&in.gcount()==0)return false;throw std::runtime_error("invalid/oversized input row");}
    std::string_view rest(buffer.data());
    for(std::size_t i=0;i<9;++i) {
        auto comma=rest.find(',');if((i<8)==(comma==std::string_view::npos))throw std::runtime_error("expected nine features");
        auto field=rest.substr(0,comma);auto parsed=std::from_chars(field.data(),field.data()+field.size(),x[i]);
        if(parsed.ec!=std::errc{}||parsed.ptr!=field.data()+field.size())throw std::runtime_error("invalid number");
        if(comma!=std::string_view::npos)rest.remove_prefix(comma+1);
    }
    return true;
}
int main(int argc,char**argv) {
 try {
    bool bench=argc==3&&std::string_view(argv[1])=="--benchmark";
    if(!bench&&argc!=2)throw std::runtime_error("usage: predictor [--benchmark] features.csv");
    std::ifstream in(argv[bench?2:1]);if(!in)throw std::runtime_error("input unavailable");
    std::array<char,1024> header_buffer{};if(!in.getline(header_buffer.data(),header_buffer.size()))throw std::runtime_error("invalid header");std::string_view header(header_buffer.data());
    if(header!="duration_s,packets,payload_bytes,payload_max,payload_mean,mean_gap_s,minority_packet_fraction,payload_bytes_per_s,packets_per_s")throw std::runtime_error("feature schema mismatch");
    std::cout<<std::setprecision(17);std::array<double,9>x{};
    if(!bench){std::cout<<"malicious_probability,prediction\n";while(read(in,x)){auto p=sentinel::csvmodel::predict(x);std::cout<<p<<','<<sentinel::csvmodel::classify(p)<<'\n';}}
    else {
        std::vector<std::array<double,9>> rows;while(read(in,x)){if(rows.size()==4096)throw std::runtime_error("benchmark row bound");rows.push_back(x);}if(rows.size()!=2048)throw std::runtime_error("benchmark requires2048 validation rows");
        volatile double checksum=0;auto begin=std::chrono::steady_clock::now();auto cpu=std::clock();
        for(int r=0;r<512;++r)for(const auto&row:rows)checksum=checksum+sentinel::csvmodel::predict(row);
        auto cpu_seconds=double(std::clock()-cpu)/CLOCKS_PER_SEC;auto seconds=std::chrono::duration<double>(std::chrono::steady_clock::now()-begin).count();
        auto single=std::chrono::steady_clock::now();for(int r=0;r<5000;++r)checksum=checksum+sentinel::csvmodel::predict(rows[0]);auto single_ns=std::chrono::duration<double,std::nano>(std::chrono::steady_clock::now()-single).count()/5000;
        rusage usage{};getrusage(RUSAGE_SELF,&usage);
        long peak=usage.ru_maxrss;std::ifstream status("/proc/self/status");std::string line;
        while(std::getline(status,line)){if(line.rfind("VmHWM:",0)==0){std::istringstream value(line.substr(6));value>>peak;break;}}
        std::cout<<"{\"rows\":1048576,\"seconds\":"<<seconds<<",\"cpu_seconds\":"<<cpu_seconds<<",\"cpu_one_core_percent\":"<<100*cpu_seconds/seconds<<",\"peak_rss_kib\":"<<peak<<",\"ns_per_row\":"<<seconds*1e9/1048576<<",\"rows_per_s\":"<<1048576/seconds<<",\"single_row_ns\":"<<single_ns<<",\"checksum\":"<<checksum<<"}\n";
    }
    if(!std::cout.flush())throw std::runtime_error("output failed");
    return 0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 2;}
}
