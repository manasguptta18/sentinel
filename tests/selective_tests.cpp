#include "offline/engine.hpp"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>
#include <vector>
using namespace sentinel;
namespace {
unsigned checks{};
void check(bool ok,const char* why) {++checks;if (!ok) throw std::runtime_error(why);}
template<class F> void fails(F f) {bool threw=false;try{f();}catch(const std::exception&){threw=true;}check(threw,"expected rejection");}
capture::NormalizedPacket packet(std::int64_t t,std::uint32_t length=40,bool reverse=false,unsigned flags=0) {
    capture::NormalizedPacket p;p.timestamp_ns=t;p.ip_bytes=length;
    p.ip_version=capture::IpVersion::IPv4;p.protocol=capture::Protocol::TCP;
    p.source.address[0]=reverse ? 2 : 1;p.destination.address[0]=reverse ? 1 : 2;
    p.source.port=reverse ? 2000 : 1000;p.destination.port=reverse ? 1000 : 2000;
    p.tcp_flags=static_cast<std::uint8_t>(flags);return p;
}
void ingest(offline::Engine& e,capture::NormalizedPacket p) {e.ingest(p.timestamp_ns,{p,capture::Rejection::none});}
std::vector<std::string> columns(const std::string& text) {
    std::istringstream in(text);std::string field;std::vector<std::string> out;
    while (std::getline(in,field,',')) out.push_back(field);return out;
}
std::vector<std::vector<std::string>> table(const std::string& text) {
    std::istringstream in(text);std::string line;std::vector<std::vector<std::string>> out;
    while (std::getline(in,line)) out.push_back(columns(line));return out;
}
std::vector<std::vector<std::string>> run(features::Plan plan,const std::vector<capture::NormalizedPacket>& packets,
                                        offline::Limits limits={}) {
    std::ostringstream csv,diag;offline::Engine e(limits,csv,diag,plan);
    for (const auto& p:packets) ingest(e,p);e.finish();return table(csv.str());
}
void plan_cases() {
    check(features::catalogue().size()==28,"catalogue");
    check(features::Plan{}.legacy(),"legacy default");
    check(!features::Plan::parse("legacy").legacy(),"explicit version2 selection");
    for (const auto s:{"","all,packets","packets,packets",",packets","packets,","ttl_hlim_min","unknown"," packets","ALL"})
        fails([&]{features::Plan::parse(s);});
    fails([]{features::Plan::parse(std::string(1025,'x'));});
    fails([]{std::array ids{static_cast<features::Id>(999)};features::Plan::select(ids);});
    fails([]{std::array ids{static_cast<features::Id>(16)};features::Plan::select(ids);});
    check(!features::Plan{}.has(static_cast<features::Id>(999)),"unsafe ID shift");
    fails([]{features::Storage s(features::Plan::parse("all"),0);});
    fails([]{features::Storage s(features::Plan::parse("all"),65537);});
    fails([]{features::Plan::select({});});
}
void new_features() {
    const std::vector packets{packet(1'000'000'000,40,false,0x02),
        packet(1'100'000'000,50,true,0x12),packet(1'100'000'000,60,false,0xff)};
    const auto all=run(features::Plan::parse("all"),packets);
    // Independent hand values: lengths40/50/60, gaps100/0ms, A packets2/B1.
    const std::array<double,18> expected{4,2,1,100,50,std::sqrt(200.0/3),50,0,100,3,2,1,1,1,1,1,1,1};
    for (std::size_t i=0;i<18;++i) {
        const auto descriptor=features::catalogue()[i+10];
        const auto one=run(features::Plan::select(std::array{descriptor.id}),packets);
        const auto value=std::stod(one[1][10]);
        check(std::abs(value-expected[i])<1e-5,"new feature hand oracle");
        check(one[1][10]==all[1][20+i],"single feature/full projection");
    }
    // Every bit independently, including ECE/CWR; SYN+ACK is not SYN-without-ACK.
    for (unsigned f=0;f<256;++f) {
        auto rows=run(features::Plan::parse("fin_count,syn_count,rst_count,psh_count,ack_count,urg_count,ece_count,cwr_count,syn_without_ack_count"),{packet(0,40,false,f)});
        for (unsigned bit=0;bit<8;++bit) check(std::stoul(rows[1][10+bit])==((f>>bit)&1U),"TCP bit oracle");
        check(std::stoul(rows[1][18])==((f&0x12U)==2U),"SYN only oracle");
    }
    auto udp=packet(0,28);udp.protocol=capture::Protocol::UDP;udp.tcp_flags.reset();
    const auto empty=run(features::Plan::parse("all"),{udp});
    for (std::size_t i=25;i<38;++i) check(std::stod(empty[1][i])==0,"singleton moments/gaps/UDP flags");
    check(std::stod(empty[1][21])==1 && std::stod(empty[1][22])==0,"one direction counts");
}
void projection_and_compatibility() {
    std::vector<capture::NormalizedPacket> packets;
    for (unsigned i=0;i<120;++i) {auto p=packet(i*10'000'000LL,40+i%20,(i%3)==0,i%256);p.source_sequence=i;packets.push_back(p);}
    const auto full=run(features::Plan::parse("all"),packets);
    std::vector<features::Id> ids;for (const auto& d:features::catalogue()) ids.push_back(d.id);
    std::mt19937 rng(42);
    for (unsigned iteration=0;iteration<60;++iteration) {
        std::shuffle(ids.begin(),ids.end(),rng);const auto n=1+iteration%28;
        const auto part=run(features::Plan::select({ids.data(),n}),packets);
        check(part.size()==full.size(),"subset row membership");
        for (std::size_t row=1;row<part.size();++row) for (std::size_t col=0;col<n;++col) {
            const auto d=features::describe(ids[col]);
            const auto at=std::find(full[0].begin()+10,full[0].end(),d.name);
            check(part[row][col+10]==full[row][static_cast<std::size_t>(at-full[0].begin())],"permuted projection");
        }
    }
    const auto old=run({},packets);const auto ten=run(features::Plan::parse("legacy"),packets);
    for (std::size_t row=1;row<old.size();++row) for (std::size_t i=0;i<10;++i)
        check(old[row][9+i]==ten[row][10+i],"legacy10 numeric compatibility");
}
void storage_and_quality() {
    const auto small=features::Plan::parse("protocol,packets,mean_ip_bytes,syn_count");
    features::Storage small_storage(small,4096),full_storage(features::Plan::parse("all"),4096);
    features::Storage direct(features::Plan::parse("protocol"),4096);
    check(direct.allocated_bytes()==0,"direct fields allocated statistic storage");
    check(!full_storage.add(0,packet(0),true,std::numeric_limits<std::uint64_t>::max(),0),"count overflow accepted");
    fails([&]{full_storage.add(4096,packet(0),true,0,0);});
    check(small_storage.allocated_bytes()<full_storage.allocated_bytes(),"optional memory not removed");
    check(full_storage.allocated_bytes()<=256*4096,"state budget");
    std::ostringstream csv,diag;offline::Engine e({},csv,diag,small);
    for (unsigned i=0;i<10;++i) ingest(e,packet(i*100'000'000LL));e.finish();
    const auto w=e.feature_storage().work();check(w.size_moments==0 && w.gap_moments==0 && w.gap_min==0 &&
        w.gap_max==0 && w.direction_bytes==0 && w.syn_without_ack==0 && w.flag_counters==10,"disabled work executed");
    // Slot reuse across successive windows must reset moments/directions/flags.
    const auto reused=run(features::Plan::parse("all"),{packet(0,40,false,255),packet(1'000'000'000,60,true,0)}, {1,1,0});
    check(reused.size()==3 && reused[2][20]=="4" && reused[2][21]=="0" && reused[2][22]=="1", "slot direction reset");
    for (std::size_t i=25;i<38;++i) check(reused[2][i]=="0","slot moment/flag reset");
    fails([]{std::ostringstream c,d;offline::Engine e({},c,d,features::Plan::parse("syn_count"));auto p=packet(0);p.tcp_flags.reset();ingest(e,p);});
    features::Moments m;check(!m.add(std::numeric_limits<double>::infinity(),1),"nonfinite moments");
    check(!m.add(1,0),"zero-count moments");
    check(m.add(100,1) && m.add(100,2) && m.stddev(2)==0,"constant moments");
    // Legacy and selected plans must have exactly the same coverage dispositions.
    offline::Counters before;
    for (unsigned mode=0;mode<2;++mode) {
        std::ostringstream c,d;offline::Engine engine({1,1,0},c,d,mode ? features::Plan::parse("all") : features::Plan{});
        ingest(engine,packet(0));auto other=packet(0);other.source.port=3000;ingest(engine,other);
        ingest(engine,packet(3'000'000'000));ingest(engine,packet(0));
        engine.ingest(4'000'000'000,{std::nullopt,capture::Rejection::truncated_header});engine.finish(false);
        const auto v=engine.counters();
        if (!mode) before=v;
        else check(v.decoded==before.decoded && v.aggregated==before.aggregated && v.late==before.late &&
            v.flow_dropped==before.flow_dropped && v.rejected==before.rejected && v.incomplete_rows==before.incomplete_rows,"selection weakened coverage");
    }
}
}
int main() {try{plan_cases();new_features();projection_and_compatibility();storage_and_quality();
    std::cout<<checks<<" selective checks passed\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
