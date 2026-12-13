#include "capture/decoder.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>
#ifdef SENTINEL_HAS_PCAP
#include <pcap/pcap.h>
#endif

namespace {
namespace cap = sentinel::capture;
volatile std::sig_atomic_t stopped = 0;
void signal_stop(int) { stopped = 1; }
constexpr std::int64_t second_ns = 1'000'000'000;
constexpr std::size_t max_keys = 4096, max_ports = 256;

std::string address(const cap::Endpoint& e, cap::IpVersion v) {
    const auto& a = e.address;
    if (v == cap::IpVersion::IPv4)
        return std::to_string(a[0])+"."+std::to_string(a[1])+"."+std::to_string(a[2])+"."+std::to_string(a[3]);
    std::ostringstream out;
    out << std::hex;
    for (unsigned i=0;i<16;i+=2) out << (i?":":"") << ((unsigned(a[i])<<8U)|a[i+1]);
    return out.str();
}
std::string_view protocol_name(cap::Protocol p) {
    switch(p) {
        case cap::Protocol::TCP:return "TCP";case cap::Protocol::UDP:return "UDP";
        case cap::Protocol::ICMP:return "ICMP";case cap::Protocol::ICMPv6:return "ICMPv6";
    }
    return "unknown";
}
struct Key {
    cap::IpVersion version{};cap::Protocol protocol{};
    std::array<std::uint8_t,16> source{},destination{};
    auto operator<=>(const Key&) const = default;
};
struct Stats {
    std::uint64_t packets{},bytes{},syn{},rst{};
    std::set<std::uint16_t> ports;
    bool incomplete{};
};
class WindowEngine {
public:
    explicit WindowEngine(std::ostream& out):out_(out){}
    void set_observations(std::ostream* observations) {observations_=observations;}
    void ingest(std::span<const std::uint8_t> frame,std::uint32_t wire,std::int64_t ts) {
        ++records;
        auto d=cap::decode(frame,wire,1,ts,records,true,nullptr,true);
        if (!d.packet) {
            ++by_reason[static_cast<std::size_t>(d.rejection)];
            if (cap::intentional_exclusion(d.rejection) || d.rejection==cap::Rejection::fragmented ||
                d.rejection==cap::Rejection::unsupported_protocol) ++excluded;
            else {++rejected;degraded=true;}
            return;
        }
        ++decoded;
        if (d.capture_truncated) ++capture_truncated;
        const auto& p=*d.packet;
        const auto start=ts/second_ns*second_ns;
        if (window_>=0 && start<window_) {++late;degraded=true;return;}
        advance(ts);
        Key key{p.ip_version,p.protocol,p.source.address,p.destination.address};
        auto it=windows_.find(key);
        if (it==windows_.end()) {
            if (windows_.size()==max_keys) {++capacity_drops;degraded=true;return;}
            it=windows_.emplace(key,Stats{}).first;
            peak_keys=std::max(peak_keys,windows_.size());
        }
        auto& s=it->second;
        if (s.packets==std::numeric_limits<std::uint64_t>::max() || s.bytes>std::numeric_limits<std::uint64_t>::max()-p.ip_bytes)
            throw std::overflow_error("window counter overflow");
        ++s.packets;s.bytes+=p.ip_bytes;
        if (p.protocol==cap::Protocol::TCP) {
            const auto flags=p.tcp_flags.value_or(0);
            if ((flags&0x12)==0x02) ++s.syn;
            if (flags&0x04) ++s.rst;
        }
        if (p.protocol==cap::Protocol::TCP || p.protocol==cap::Protocol::UDP) {
            if (s.ports.size()<max_ports || s.ports.count(p.destination.port)) s.ports.insert(p.destination.port);
            else {s.incomplete=true;degraded=true;++port_capacity_drops;}
        }
        if(observations_) {
            *observations_<<"{\"sequence\":"<<(records-1)<<",\"timestamp_ns\":"<<ts
                          <<",\"window_start_ns\":"<<start<<",\"ip_version\":"<<unsigned(p.ip_version)
                          <<",\"protocol_number\":"<<unsigned(p.protocol)
                          <<",\"observation_domain\":"<<p.observation_domain
                          <<",\"source\":\""<<address(p.source,p.ip_version)
                          <<"\",\"destination\":\""<<address(p.destination,p.ip_version)
                          <<"\",\"source_port\":"<<p.source.port
                          <<",\"destination_port\":"<<p.destination.port<<"}\n";
            if(!*observations_)throw std::runtime_error("packet observation output failed");
        }
    }
    void advance(std::int64_t ts) {
        if (ts<0) throw std::invalid_argument("negative capture time");
        const auto next=ts/second_ns*second_ns;
        if (window_<0) {window_=next;return;}
        if (next<=window_) return;
        flush();window_=next;
    }
    void finish() {if(window_>=0)flush();}
    void loss(std::uint64_t n) {reported_lost+=n;degraded=true;}
    void progress(std::uint64_t received=0,std::uint64_t drops=0) const {
        std::cout<<"{\"type\":\"shadow_progress\",\"records\":"<<records<<",\"rows\":"<<rows
                 <<",\"received\":"<<received<<",\"reported_drops\":"<<drops
                 <<",\"coverage_lost\":"<<(degraded?"true":"false")<<"}\n"<<std::flush;
    }
    void summary() const {
        std::cerr<<"{\"type\":\"shadow_summary\",\"mode\":\"rules\",\"records\":"<<records
                 <<",\"decoded\":"<<decoded<<",\"rows\":"<<rows<<",\"peak_flows\":"<<peak_keys
                 <<",\"reported_lost\":"<<reported_lost<<",\"coverage_lost\":"<<(degraded?"true":"false")
                 <<",\"input_complete\":"<<(input_complete?"true":"false")
                 <<",\"upstream_loss\":\"unknown\",\"unknown\":{\"excluded\":"<<excluded
                 <<",\"rejected\":"<<rejected<<",\"late\":"<<late<<",\"capacity\":"<<capacity_drops
                 <<",\"port_capacity\":"<<port_capacity_drops<<",\"capture_truncated\":"<<capture_truncated
                 <<"},\"rejection_reasons\":{";
        for(std::size_t i=1;i<by_reason.size();++i)
            std::cerr<<(i==1?"":",")<<'"'<<cap::rejection_names[i]<<"\":"<<by_reason[i];
        std::cerr<<"}}\n";
    }
    std::uint64_t records{},decoded{},rows{},excluded{},rejected{},late{},capacity_drops{},port_capacity_drops{},capture_truncated{},reported_lost{};
    std::array<std::uint64_t,static_cast<std::size_t>(cap::Rejection::count)> by_reason{};
    std::size_t peak_keys{};bool degraded{},input_complete{true};
private:
    void flush() {
        for (const auto& [k,s]:windows_) {
            std::string_view rule="";
            if (s.incomplete || degraded) rule="unknown";
            else if (k.protocol==cap::Protocol::TCP && s.syn>=100) rule="tcp_syn_flood";
            else if (k.protocol==cap::Protocol::TCP && s.syn>=12 && s.ports.size()>=12) rule="port_scan";
            else if (k.protocol==cap::Protocol::UDP && s.packets>=200) rule="udp_flood";
            else if ((k.protocol==cap::Protocol::ICMP || k.protocol==cap::Protocol::ICMPv6) && s.packets>=200) rule="icmp_flood";
            else if (s.packets>=500) rule="high_packet_rate";
            const auto label=rule=="unknown"?"unknown":rule.empty()?"normal":"suspicious";
            cap::Endpoint source{},destination{};source.address=k.source;destination.address=k.destination;
            out_<<"{\"type\":\"traffic_prediction\",\"method\":\"rule\",\"classification\":\""<<label
                <<"\",\"confidence\":null,\"rule_id\":\""<<rule<<"\",\"window_start_ns\":"<<window_
                <<",\"ip_version\":"<<unsigned(k.version)<<",\"protocol\":\""<<protocol_name(k.protocol)
                <<"\",\"source\":\""<<address(source,k.version)<<"\",\"destination\":\""<<address(destination,k.version)
                <<"\",\"packets\":"<<s.packets<<",\"ip_bytes\":"<<s.bytes<<",\"syn\":"<<s.syn
                <<",\"rst\":"<<s.rst<<",\"unique_destination_ports\":"<<s.ports.size()<<"}\n";
            ++rows;
        }
        out_<<std::flush;
        if(!out_)throw std::runtime_error("event output failed");
        windows_.clear();
    }
    std::ostream& out_;std::ostream* observations_{nullptr};std::int64_t window_{-1};std::map<Key,Stats> windows_;
};

std::uint32_t u32(const std::uint8_t* p,bool little) {
    return little ? std::uint32_t(p[0])|(std::uint32_t(p[1])<<8U)|(std::uint32_t(p[2])<<16U)|(std::uint32_t(p[3])<<24U)
                  : std::uint32_t(p[3])|(std::uint32_t(p[2])<<8U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[0])<<24U);
}
void replay(std::istream& in,WindowEngine& engine,std::uint64_t limit) {
    std::array<std::uint8_t,24> h{};if(!in.read(reinterpret_cast<char*>(h.data()),h.size()))throw std::runtime_error("PCAP header missing");
    const bool little=h[0]==0xd4&&h[1]==0xc3&&h[2]==0xb2&&h[3]==0xa1;
    const bool big=h[0]==0xa1&&h[1]==0xb2&&h[2]==0xc3&&h[3]==0xd4;
    const bool nano=(h[0]==0x4d&&h[1]==0x3c&&h[2]==0xb2&&h[3]==0xa1)||
                    (h[0]==0xa1&&h[1]==0xb2&&h[2]==0x3c&&h[3]==0x4d);
    if(!(little||big||nano))throw std::runtime_error("classic PCAP required");
    const bool le=little||(nano&&h[0]==0x4d);
    if(u32(h.data()+20,le)!=1)throw std::runtime_error("Ethernet PCAP required");
    const auto snap=u32(h.data()+16,le);if(snap<14||snap>262144)throw std::runtime_error("PCAP snaplen out of bound");
    std::vector<std::uint8_t> frame(snap);
    for(;;) {
        if(engine.records==limit){engine.input_complete=false;break;}
        std::array<std::uint8_t,16> r{};in.read(reinterpret_cast<char*>(r.data()),r.size());
        if(in.gcount()==0&&in.eof())break;
        if(in.gcount()!=16)throw std::runtime_error("partial PCAP record");
        const auto sec=u32(r.data(),le),fraction=u32(r.data()+4,le),caplen=u32(r.data()+8,le),wire=u32(r.data()+12,le);
        const auto fractional_ns=std::int64_t(fraction)*(nano?1:1000);
        if(caplen>snap||caplen>wire||fraction>=(nano?1'000'000'000U:1'000'000U)||
           sec>std::uint64_t((std::numeric_limits<std::int64_t>::max()-fractional_ns)/second_ns))throw std::runtime_error("invalid PCAP record");
        if(!in.read(reinterpret_cast<char*>(frame.data()),caplen))throw std::runtime_error("truncated PCAP frame");
        const auto ts=std::int64_t(sec)*second_ns+fractional_ns;
        engine.ingest({frame.data(),caplen},wire,ts);
    }
}
std::string active_interface() {
    std::ifstream routes("/proc/net/route");std::string line,preferred;
    std::getline(routes,line);
    while(std::getline(routes,line)) {
        std::istringstream s(line);std::string name,dest;
        if(s>>name>>dest && dest=="00000000" && name!="lo" && name.size()<=15){preferred=name;break;}
    }
    ifaddrs* list=nullptr;if(getifaddrs(&list)!=0)throw std::runtime_error("cannot list interfaces");
    std::string chosen;
    for(auto* p=list;p;p=p->ifa_next)if(p->ifa_addr && p->ifa_addr->sa_family==AF_PACKET &&
        (p->ifa_flags&IFF_UP) && (p->ifa_flags&IFF_BROADCAST) && !(p->ifa_flags&IFF_LOOPBACK) && p->ifa_name &&
        std::string_view(p->ifa_name).size()<=15) {
        if(p->ifa_name==preferred){chosen=preferred;break;}
        if(chosen.empty()||std::string(p->ifa_name)<chosen)chosen=p->ifa_name;
    }
    freeifaddrs(list);
    if(chosen.empty())throw std::runtime_error("no active nonloopback interface; use an authorized explicit interface");
    return chosen;
}
#ifdef SENTINEL_HAS_PCAP
void live(std::string name,WindowEngine& engine,unsigned seconds,std::uint64_t limit) {
    std::array<char,PCAP_ERRBUF_SIZE> error{};
    using Handle=std::unique_ptr<pcap_t,decltype(&pcap_close)>;
    Handle h(pcap_create(name.c_str(),error.data()),&pcap_close);
    if(!h)throw std::runtime_error(error.data());
    if(pcap_set_snaplen(h.get(),256)||pcap_set_promisc(h.get(),0)||pcap_set_timeout(h.get(),50)||pcap_set_buffer_size(h.get(),1<<20))throw std::runtime_error("pcap setup failed");
    if(pcap_activate(h.get())<0)throw std::runtime_error(pcap_geterr(h.get()));
    if(pcap_datalink(h.get())!=1)throw std::runtime_error("Ethernet link type required");
    if(pcap_setdirection(h.get(),PCAP_D_INOUT)||pcap_setnonblock(h.get(),1,error.data()))throw std::runtime_error("bidirectional nonblocking capture unavailable");
    auto until=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);
    auto next=std::chrono::steady_clock::now();std::uint64_t count=0,drops=0,received=0;
    while(!stopped&&count<limit&&std::chrono::steady_clock::now()<until) {
        if(std::chrono::steady_clock::now()>=next) {
            pcap_stat s{};if(pcap_stats(h.get(),&s))throw std::runtime_error("pcap statistics unavailable");
            auto total=std::uint64_t(s.ps_drop)+s.ps_ifdrop;
            if(total<drops)throw std::runtime_error("pcap drop counter reset");
            if(total>drops)engine.loss(total-drops);
            drops=total;received=s.ps_recv;
            auto now=std::chrono::system_clock::now().time_since_epoch();
            // Allow one second for libpcap delivery before closing an event-time window.
            auto tick=std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
            if(tick>=second_ns)engine.advance(tick-second_ns);
            engine.progress(received,drops);
            next=std::chrono::steady_clock::now()+std::chrono::seconds(1);
        }
        pcap_pkthdr* hdr=nullptr;const u_char* data=nullptr;
        auto status=pcap_next_ex(h.get(),&hdr,&data);
        if(status==0){std::this_thread::sleep_for(std::chrono::milliseconds(1));continue;}
        if(status!=1||!hdr||!data)throw std::runtime_error(pcap_geterr(h.get()));
        if(hdr->caplen>256||hdr->caplen>hdr->len||hdr->ts.tv_sec<0||
           hdr->ts.tv_usec<0||hdr->ts.tv_usec>=1000000)throw std::runtime_error("invalid live packet envelope");
        if(std::uint64_t(hdr->ts.tv_sec)>std::uint64_t((std::numeric_limits<std::int64_t>::max()-std::int64_t(hdr->ts.tv_usec)*1000)/second_ns))
            throw std::runtime_error("live timestamp overflow");
        auto ts=std::int64_t(hdr->ts.tv_sec)*second_ns+std::int64_t(hdr->ts.tv_usec)*1000;
        engine.ingest({data,hdr->caplen},hdr->len,ts);++count;
    }
    pcap_stat s{};if(pcap_stats(h.get(),&s))throw std::runtime_error("final pcap statistics unavailable");
    auto total=std::uint64_t(s.ps_drop)+s.ps_ifdrop;if(total<drops)throw std::runtime_error("pcap drop counter reset");
    if(total>drops)engine.loss(total-drops);
    std::cerr<<"{\"type\":\"pcap_stats\",\"received\":"<<s.ps_recv<<",\"reported_drops\":"<<total<<"}\n";
}
#endif
std::uint64_t bounded(const char* arg,std::uint64_t limit) {
    std::uint64_t n{};std::string_view s(arg);auto r=std::from_chars(s.data(),s.data()+s.size(),n);
    if(r.ec!=std::errc{}||r.ptr!=s.data()+s.size()||n<1||n>limit)throw std::runtime_error("numeric limit outside range");
    return n;
}
}
int main(int argc,char**argv) {
    auto begin=std::chrono::steady_clock::now();auto cpu=std::clock();WindowEngine engine(std::cout);
    try {
        std::string file,interface,observations_path;bool automatic=false,packet_option=false;unsigned seconds=300;std::uint64_t packets=100000;
        for(int i=1;i<argc;++i) {
            std::string_view option(argv[i]);
            if(option=="--auto-interface")automatic=true;
            else {if(++i>=argc)throw std::runtime_error("missing option value");
                if(option=="--offline")file=argv[i];else if(option=="--authorized-interface")interface=argv[i];
                else if(option=="--packet-observations")observations_path=argv[i];
                else if(option=="--seconds")seconds=unsigned(bounded(argv[i],300));
                else if(option=="--packets"){packets=bounded(argv[i],10000000);packet_option=true;}
                else throw std::runtime_error("unknown option");}
        }
        if(unsigned(!file.empty())+unsigned(!interface.empty())+unsigned(automatic)!=1)throw std::runtime_error("choose offline, auto interface, or authorized interface");
        if(!observations_path.empty()&&file.empty())throw std::runtime_error("packet observations require offline mode");
        std::ofstream observations;
        if(!observations_path.empty()){observations.open(observations_path,std::ios::out|std::ios::trunc);if(!observations)throw std::runtime_error("cannot open packet observations");engine.set_observations(&observations);}
        if(automatic)interface=active_interface();
        if(!interface.empty()&&(interface=="any"||interface.size()>15||interface.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-")!=std::string::npos))throw std::runtime_error("invalid interface");
        std::signal(SIGINT,signal_stop);std::signal(SIGTERM,signal_stop);
        std::cout<<"{\"type\":\"sensor_scope\",\"method\":\"rule\",\"interface\":\""<<(file.empty()?interface:"offline")<<"\",\"profile\":\"ethernet.ipv4-ipv6.tcp-udp-icmp.1s.v1\"}\n"<<std::flush;
        if(!file.empty()){std::ifstream in(file,std::ios::binary);if(!in)throw std::runtime_error("PCAP unavailable");replay(in,engine,packet_option?packets:10000000);}
        else {
#ifdef SENTINEL_HAS_PCAP
            live(interface,engine,seconds,packets);
#else
            throw std::runtime_error("live capture requires libpcap-enabled build");
#endif
        }
        engine.finish();
        if(observations.is_open()){observations.flush();if(!observations)throw std::runtime_error("packet observation output failed");}
        auto wall=std::chrono::duration<double>(std::chrono::steady_clock::now()-begin).count();
        auto elapsed=double(std::clock()-cpu)/CLOCKS_PER_SEC;
        std::uint64_t peak_kib=0;std::ifstream status("/proc/self/status");std::string line;
        while(std::getline(status,line))if(line.rfind("VmHWM:",0)==0){std::istringstream value(line.substr(6));value>>peak_kib;break;}
        std::cerr<<"{\"type\":\"shadow_resource\",\"wall_s\":"<<wall<<",\"cpu_s\":"<<elapsed<<",\"cpu_one_core_percent\":"<<(wall>0?100*elapsed/wall:0)<<",\"peak_rss_kib\":"<<peak_kib<<"}\n";
        engine.summary();return (engine.degraded||!engine.input_complete)?2:0;
    } catch(const std::exception& e) {
        try{engine.finish();engine.summary();}catch(...){}
        std::cerr<<"unknown capture_error: "<<e.what()<<'\n';return 2;
    }
}
