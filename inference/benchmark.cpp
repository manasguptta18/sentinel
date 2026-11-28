// Validation workload only. Parsing/load excluded from timed scopes; bounded 4096 rows.
#include "csv.hpp"
#include <atomic>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <vector>
#include <sched.h>
#include <unistd.h>
using namespace sentinel::inference;
using Clock=std::chrono::steady_clock;
volatile double sink=0;
double seconds(Clock::duration d) {return std::chrono::duration<double>(d).count();}
double rss(const char* key) {
    std::ifstream in("/proc/self/status");std::string line;
    while(std::getline(in,line)) if(line.starts_with(key)) return std::stod(line.substr(line.find(':')+1))/1024.;
    return -1;
}
double percentile(std::vector<double> v,double q) {
    std::sort(v.begin(),v.end());const double index=q*static_cast<double>(v.size()-1);
    const auto low=static_cast<std::size_t>(index);const auto high=std::min(low+1,v.size()-1);
    return v[low]+(index-static_cast<double>(low))*(v[high]-v[low]);
}
int main(int argc,char** argv) {
    try {
        check_environment();if(argc!=2) throw std::runtime_error("usage: sentinel-native-benchmark workload.csv");
        cpu_set_t allowed;CPU_ZERO(&allowed);
        if(sched_getaffinity(0,sizeof(allowed),&allowed)!=0) throw std::runtime_error("affinity read failed");
        int cpu=0;while(cpu<CPU_SETSIZE&&!CPU_ISSET(cpu,&allowed)) ++cpu;
        cpu_set_t chosen;CPU_ZERO(&chosen);CPU_SET(cpu,&chosen);
        if(sched_setaffinity(0,sizeof(chosen),&chosen)!=0) throw std::runtime_error("affinity set failed");
        std::ifstream file(argv[1]);if(!file) throw std::runtime_error("cannot open input");
        Csv csv(file);Input input;std::vector<Input> rows;rows.reserve(4096);
        while(csv.next(file,input)) {if(rows.size()==4096) throw std::runtime_error("workload exceeds 4096 rows");rows.push_back(input);}
        if(rows.size()!=2048) throw std::runtime_error("expected frozen 2048 validation rows");
        std::vector<Encoded> encoded;for(const auto& r:rows) encoded.push_back(transform(r));
        std::cout<<std::setprecision(17)<<"{\"rows\":"<<rows.size()<<",\"cpu_affinity\":"<<cpu<<",\"parameter_bytes\":"<<kParameterBytes<<",\"scopes\":{";
        bool comma=false;
        for(bool pipeline:{false,true}) for(std::size_t batch:{std::size_t{1},std::size_t{256}}) {
            std::vector<std::size_t> positions;
            for(std::size_t i=0;i<(batch==1?256:8);++i) positions.push_back(batch==1?i*2047/255:i*256);
            auto run=[&](std::size_t start) {
                double sum=0;
                for(std::size_t j=0;j<batch;++j) {
                    std::atomic_signal_fence(std::memory_order_seq_cst);
                    const auto p=pipeline?predict(rows[start+j]):predict_encoded(encoded[start+j]);
                    sum+=p.malicious+static_cast<double>(p.label);
                }
                sink=sum;
            };
            run(positions[0]);run(positions[1]);std::vector<double> latency,wall,cpu_times;
            for(int rep=0;rep<5;++rep) {
                for(auto pos:positions) {const auto a=Clock::now();run(pos);latency.push_back(seconds(Clock::now()-a)*1000);}
                // Timer overhead dominates sub-microsecond inference; amortize timing over the same full sequence.
                const auto a=Clock::now();const auto c=std::clock();
                for(int repeat=0;repeat<1024;++repeat) for(auto pos:positions) run(pos);
                cpu_times.push_back(static_cast<double>(std::clock()-c)/CLOCKS_PER_SEC);wall.push_back(seconds(Clock::now()-a));
            }
            const double count=static_cast<double>(positions.size()*batch*1024);
            if(comma) std::cout<<',';
            comma=true;
            std::cout<<'"'<<(pipeline?"pipeline":"model")<<"_batch_"<<batch<<"\":{\"latency_ms_p50\":"<<percentile(latency,.5)
                     <<",\"latency_ms_p95\":"<<percentile(latency,.95)<<",\"median_cpu_us_per_row\":"<<percentile(cpu_times,.5)*1e6/count
                     <<",\"median_rows_per_second\":"<<count/percentile(wall,.5)<<",\"repeat_cpu_seconds\":[";
            for(std::size_t i=0;i<5;++i) std::cout<<(i?",":"")<<cpu_times[i];
            std::cout<<"],\"repeat_wall_seconds\":[";for(std::size_t i=0;i<5;++i) std::cout<<(i?",":"")<<wall[i];std::cout<<"]}";
        }
        std::cout<<"},\"process_peak_RSS_MiB\":"<<rss("VmHWM:")<<",\"rss_MiB\":"<<rss("VmRSS:")<<",\"test_arrays_opened\":false}\n";
        return 0;
    }catch(const std::exception& e) {std::cerr<<e.what()<<'\n';return 1;}
}
