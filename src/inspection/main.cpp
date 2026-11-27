#include "offline/engine.hpp"

#include <array>
#include <charconv>
#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <locale>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <sys/resource.h>
#include <thread>
#ifdef SENTINEL_HAS_PCAP
#include <pcap/pcap.h>
#endif

namespace {
using Clock = std::chrono::steady_clock;
struct NullBuffer : std::streambuf {
    int_type overflow(int_type c) override { return traits_type::not_eof(c); }
    std::streamsize xsputn(const char*, std::streamsize n) override { return n; }
};
struct Options {
    enum class Input { none, benchmark, offline, live } input{Input::none};
    std::string source;
    std::uint64_t packets{1000000};
    unsigned seconds{10}, flows{64}, samples{0};
    bool features{true}, quiet{false};
    sentinel::features::Plan plan;
};
std::uint64_t number(const char* text, std::uint64_t maximum, bool zero = false) {
    std::uint64_t result{};
    const std::string_view value(text);
    const auto parsed = std::from_chars(value.data(), value.data()+value.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != value.data()+value.size() ||
        result > maximum || (!zero && !result)) throw std::runtime_error("numeric option outside its documented range");
    return result;
}
Options parse(int argc, char** argv) {
    Options o;
    bool packet_option=false, second_option=false, flow_option=false, feature_option=false;
    for (int i=1; i<argc; ++i) {
        const std::string_view name(argv[i]);
        if (name == "--benchmark") {
            if (o.input != Options::Input::none) throw std::runtime_error("choose exactly one input");
            o.input=Options::Input::benchmark;
        } else if (name == "--quiet") o.quiet=true;
        else {
            if (++i == argc) throw std::runtime_error("missing option value");
            if (name == "--offline" || name == "--authorized-interface") {
                if (o.input != Options::Input::none) throw std::runtime_error("choose exactly one input");
                o.input=name == "--offline" ? Options::Input::offline : Options::Input::live;
                o.source=argv[i];
                if (o.source.empty() || (o.input == Options::Input::live && (o.source == "any" || o.source.size()>15)))
                    throw std::runtime_error("name one explicitly authorized Linux interface, not any");
            } else if (name == "--features") {
                if (feature_option) throw std::runtime_error("duplicate features option");
                o.plan=sentinel::features::Plan::parse(argv[i]);feature_option=true;
            } else if (name == "--packets") {o.packets=number(argv[i],10000000);packet_option=true;}
            else if (name == "--seconds") {o.seconds=static_cast<unsigned>(number(argv[i],300));second_option=true;}
            else if (name == "--flows") {o.flows=static_cast<unsigned>(number(argv[i],1024));flow_option=true;}
            else if (name == "--samples") o.samples=static_cast<unsigned>(number(argv[i],16,true));
            else if (name == "--mode") {
                const std::string_view mode(argv[i]);
                if (mode != "decode" && mode != "features") throw std::runtime_error("mode must be decode or features");
                o.features=mode == "features";
            } else throw std::runtime_error("unknown inspection option");
        }
    }
    if (feature_option && !o.features) throw std::runtime_error("features selection requires feature mode");
    if (o.input == Options::Input::none) throw std::runtime_error("choose an input");
    if (o.input != Options::Input::benchmark && !o.features)
        throw std::runtime_error("decode-only comparison is available only for the synthetic benchmark");
    if ((second_option && o.input != Options::Input::live) ||
        (flow_option && o.input != Options::Input::benchmark) ||
        (packet_option && o.input == Options::Input::offline))
        throw std::runtime_error("option does not apply to this input; bound offline execution with timeout");
    return o;
}
void sample(const sentinel::capture::NormalizedPacket& p) {
    std::ostringstream line;
    line.imbue(std::locale::classic());
    line << "{\"type\":\"packet_sample\",\"sequence\":" << p.source_sequence
         << ",\"timestamp_ns\":" << p.timestamp_ns << ",\"ip_version\":" << static_cast<unsigned>(p.ip_version)
         << ",\"protocol\":" << static_cast<unsigned>(p.protocol) << ",\"source\":\"";
    sentinel::capture::write_address(line,p.source);
    line << "\",\"source_port\":" << p.source.port << ",\"destination\":\"";
    sentinel::capture::write_address(line,p.destination);
    line << "\",\"destination_port\":" << p.destination.port << ",\"ip_bytes\":" << p.ip_bytes
         << ",\"domain\":" << p.observation_domain << ",\"direction\":\"unknown\"}\n";
    std::cerr << line.str();
}
struct Result {
    std::uint64_t records{}, decoded{};
    std::size_t peak_flows{}, peak_reorder{};
    std::string stop{"eof"};
    bool stats_known{false};
    unsigned received{}, dropped{}, interface_dropped{};
};
Result run(const Options& o, std::ostream& csv) {
    using namespace sentinel;
    Result result;
    unsigned samples=0;
    if (o.input == Options::Input::offline) {
        offline::process_file(o.source.c_str(),{},csv,std::cerr,[&](const auto& p) {
            ++result.decoded;
            if (samples<o.samples) { sample(p);++samples; }
        },o.plan);
        // The existing offline summary is authoritative for total record/loss counters.
        result.stop="offline_eof";
        return result;
    }
    std::unique_ptr<offline::Engine> engine;
    if (o.features) engine=std::make_unique<offline::Engine>(offline::Limits{},csv,std::cerr,o.plan);
    const auto consume = [&](std::int64_t ts, capture::DecodeResult decoded) {
        ++result.records;
        if (decoded.packet) {
            ++result.decoded;
            if (samples<o.samples) { sample(*decoded.packet);++samples; }
        }
        if (engine) engine->ingest(ts,std::move(decoded));
    };
    if (o.input == Options::Input::benchmark) {
        result.stop="synthetic_packet_limit";
        // Fixed benign Ethernet/IPv4/UDP headers; never sent to a network.
        const std::array<std::uint8_t,42> original{
            0,0,0,0,0,0,0,0,0,0,0,0,8,0,
            0x45,0,0,28,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2,
            0x27,0x10,0,53,0,8,0,0};
        for (std::uint64_t i=0;i<o.packets;++i) {
            auto frame=original;
            const auto port=10000U+static_cast<unsigned>(i%o.flows);
            frame[34]=static_cast<std::uint8_t>(port>>8U); frame[35]=static_cast<std::uint8_t>(port&255U);
            if ((i/o.flows)%2) {
                for (std::size_t j=0;j<4;++j) std::swap(frame[26+j],frame[30+j]);
                std::swap(frame[34],frame[36]); std::swap(frame[35],frame[37]);
            }
            const auto ts=static_cast<std::int64_t>(i)*1000000;
            consume(ts,capture::decode(frame,42,1,ts,i,o.plan.needs_flags()));
        }
    } else {
#ifndef SENTINEL_HAS_PCAP
        throw std::runtime_error("live inspection requires -DSENTINEL_ENABLE_PCAP=ON");
#else
        std::array<char,PCAP_ERRBUF_SIZE> error{};
        using Handle=std::unique_ptr<pcap_t,decltype(&pcap_close)>;
        Handle handle(pcap_create(o.source.c_str(),error.data()),&pcap_close);
        if (!handle) throw std::runtime_error(error.data());
        if (pcap_set_snaplen(handle.get(),256)!=0 || pcap_set_promisc(handle.get(),0)!=0 ||
            pcap_set_timeout(handle.get(),50)!=0 || pcap_set_buffer_size(handle.get(),1024*1024)!=0)
            throw std::runtime_error("cannot configure bounded non-promiscuous capture");
        const auto activation=pcap_activate(handle.get());
        if (activation<0) throw std::runtime_error(pcap_geterr(handle.get()));
        if (activation>0) std::cerr << "pcap warning: " << pcap_statustostr(activation) << '\n';
        if (pcap_datalink(handle.get())!=1) throw std::runtime_error("inspection currently requires Ethernet link type; cooked/radiotap inputs are unsupported");
        if (pcap_setdirection(handle.get(),PCAP_D_INOUT)!=0 || pcap_setnonblock(handle.get(),1,error.data())!=0)
            throw std::runtime_error("cannot enable duplex nonblocking capture");
        const auto deadline=Clock::now()+std::chrono::seconds(o.seconds);
        result.stop="duration_limit";
        try {
            while (Clock::now()<deadline && result.records<o.packets) {
                pcap_pkthdr* h=nullptr;const unsigned char* data=nullptr;
                const int status=pcap_next_ex(handle.get(),&h,&data);
                if (status==0) {std::this_thread::sleep_for(std::chrono::milliseconds(5));continue;}
                if (status!=1) throw std::runtime_error(pcap_geterr(handle.get()));
                constexpr auto billion=1000000000LL;
                if (h->ts.tv_sec<0 || h->ts.tv_sec>(std::numeric_limits<std::int64_t>::max()-billion)/billion ||
                    h->ts.tv_usec<0 || h->ts.tv_usec>=1000000 || h->caplen>256 || h->caplen>h->len)
                    throw std::runtime_error("invalid live record metadata");
                const auto ts=static_cast<std::int64_t>(h->ts.tv_sec)*billion+static_cast<std::int64_t>(h->ts.tv_usec)*1000;
                consume(ts,capture::decode({data,h->caplen},h->len,1,ts,result.records,o.plan.needs_flags()));
            }
            if (result.records==o.packets) result.stop="packet_limit";
            pcap_stat stats{};
            result.stats_known=pcap_stats(handle.get(),&stats)==0;
            if (result.stats_known) { result.received=stats.ps_recv;result.dropped=stats.ps_drop;result.interface_dropped=stats.ps_ifdrop; }
        } catch (...) {if (engine) engine->finish(false);throw;}
#endif
    }
    if (engine) {
        engine->finish(o.input != Options::Input::live || (result.stats_known && !result.dropped && !result.interface_dropped));
        result.peak_flows=engine->counters().peak_flows;
        result.peak_reorder=engine->counters().peak_reorder;
    }
    return result;
}
}
int main(int argc,char** argv) {
    if (argc==2 && std::string_view(argv[1])=="--list-features") {
        for (const auto& e: sentinel::features::catalogue()) std::cout << e.name << ',' << static_cast<unsigned>(e.id) << ',' << e.units << '\n';
        return 0;
    }
    if (argc==2 && std::string_view(argv[1])=="--help") {
        std::cout << "sentinel-inspect (--benchmark | --offline PCAP | --authorized-interface NAME)\n"
                     "  --mode decode|features (decode is benchmark only) --quiet\n"
                     "  --packets 1..10000000 --seconds 1..300 (live only)\n"
                     "  --features all|legacy|NAME,NAME,... (ordered, version2; omit for legacy default)\n"
                     "  --flows 1..1024 (synthetic only) --samples 0..16\n"
                     "Live: passive, no promiscuous mode, no injection, Ethernet only.\n";
        return 0;
    }
    try {
        const auto o=parse(argc,argv);
        NullBuffer buffer;std::ostream discard(&buffer);
        const auto start=Clock::now();const auto cpu=std::clock();
        const auto r=run(o,o.quiet ? discard : std::cout);
        std::cout.flush();if (!std::cout) throw std::runtime_error("feature output failed");
        const auto elapsed=std::chrono::duration<double>(Clock::now()-start).count();
        const auto seconds=static_cast<double>(std::clock()-cpu)/CLOCKS_PER_SEC;
        rusage usage{};if (getrusage(RUSAGE_SELF,&usage)!=0) throw std::runtime_error("cannot read resource usage");
        std::ifstream status("/proc/self/status");
        std::string key,rest;unsigned long peak=0;
        while (status >> key) {
            if (key=="VmHWM:") {status >> peak;break;}
            std::getline(status,rest);
        }
        if (!peak) throw std::runtime_error("cannot read process RSS high-water mark");
        std::cerr.imbue(std::locale::classic());
        std::cerr << std::setprecision(9);
        std::cerr << "{\"type\":\"inspection_metrics\",\"input\":\""
                  << (o.input==Options::Input::benchmark ? "synthetic" : o.input==Options::Input::live ? "live" : "offline")
                  << "\",\"mode\":\"" << (o.features ? "features" : "decode") << "\",\"records\":" << (o.input==Options::Input::offline ? "null" : std::to_string(r.records))
                  << ",\"decoded\":" << r.decoded << ",\"wall_seconds\":" << elapsed << ",\"cpu_seconds\":" << seconds
                  << ",\"cpu_percent_one_core\":" << (elapsed>0 ? seconds/elapsed*100 : 0)
                  << ",\"peak_rss_kib\":" << peak << ",\"peak_flows\":" << (o.input==Options::Input::offline ? "null" : std::to_string(r.peak_flows))
                  << ",\"peak_reorder\":" << (o.input==Options::Input::offline ? "null" : std::to_string(r.peak_reorder)) << ",\"stop\":\"" << r.stop
                  << "\",\"pcap_stats_available\":" << (r.stats_known ? "true" : "false")
                  << ",\"pcap_received\":" << r.received << ",\"pcap_dropped\":" << r.dropped
                  << ",\"pcap_interface_dropped\":" << r.interface_dropped
                  << ",\"upstream_loss_known\":false,\"training_eligible\":false}\n";
        std::cerr.flush();if (!std::cerr) throw std::runtime_error("diagnostic output failed");
        return 0;
    } catch (const std::exception& e) {std::cerr << "sentinel-inspect: " << e.what() << '\n';return 1;}
}
