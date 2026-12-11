#include "cic/replay.hpp"
#ifdef SENTINEL_CSV_V2
#include "csv_first/v2_model.hpp"
#else
#include "csv_first/model.hpp"
#endif
#include <algorithm>
#include <charconv>
#include <chrono>
#include <csignal>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#ifdef SENTINEL_HAS_PCAP
#include <pcap/pcap.h>
#endif
namespace {
#ifdef SENTINEL_CSV_V2
std::string ip4(const sentinel::capture::Endpoint& endpoint){
 const auto&a=endpoint.address;
 return std::to_string(a[0])+"."+std::to_string(a[1])+"."+std::to_string(a[2])+"."+std::to_string(a[3]);
}
#endif
volatile std::sig_atomic_t stopped=0;
void stop(int){stopped=1;}
std::uint64_t number(const char*arg,std::uint64_t max,bool zero=false){
 std::uint64_t v{};std::string_view s(arg);auto r=std::from_chars(s.data(),s.data()+s.size(),v);
 if(r.ec!=std::errc{}||r.ptr!=s.data()+s.size()||v>max||(!v&&!zero)) {throw std::runtime_error("numeric bound");}
 return v;
}
struct Options{std::string file,interface;std::uint64_t seconds=30,packets=100000,flows=4096,loss=0;bool loss_set=false;};
Options parse(int argc,char**argv){
 Options o;for(int i=1;i<argc;++i){std::string_view k(argv[i]);if(++i==argc)throw std::runtime_error("missing value");
 if(k=="--offline")o.file=argv[i];else if(k=="--authorized-interface")o.interface=argv[i];
 else if(k=="--seconds")o.seconds=number(argv[i],300);else if(k=="--packets")o.packets=number(argv[i],10000000);
 else if(k=="--flow-capacity")o.flows=number(argv[i],65536);else if(k=="--reported-loss"){o.loss=number(argv[i],1000000000,true);o.loss_set=true;}
 else throw std::runtime_error("unknown option");}
 if(o.file.empty()==o.interface.empty())throw std::runtime_error("choose --offline FILE or --authorized-interface NAME");
 if(!o.interface.empty()&&(o.interface=="any"||o.interface.size()>15||o.interface.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-")!=std::string::npos||o.loss_set))throw std::runtime_error("require one authorized interface; offline loss metadata only");
 return o;
}
void summary(const sentinel::cic::Engine&e,std::uint64_t numeric_unknown){
 const auto&c=e.counters();std::cerr<<"{\"type\":\"shadow_summary\",\"records\":"<<c.records<<",\"rows\":"<<c.rows<<",\"emitted_packets\":"<<c.emitted_packets<<",\"peak_flows\":"<<c.peak_flows<<",\"coverage_lost\":"<<(c.coverage_lost?"true":"false")<<",\"reported_lost\":"<<c.reported_lost<<",\"loss_events\":"<<c.loss_events<<",\"numeric_unknown\":"<<numeric_unknown<<",\"upstream_loss\":\"unknown\",\"unknown\":{";
 for(std::size_t i=0;i<sentinel::cic::unknown_names.size();++i){std::cerr<<(i?",":"")<<'"'<<sentinel::cic::unknown_names[i]<<"\":"<<c.unknown_packets[i];}
 std::cerr<<"}}\n";
}
#ifdef SENTINEL_HAS_PCAP
void live(const Options&o,sentinel::cic::Engine&engine){
 std::array<char,PCAP_ERRBUF_SIZE> error{};using Handle=std::unique_ptr<pcap_t,decltype(&pcap_close)>;Handle h(pcap_create(o.interface.c_str(),error.data()),&pcap_close);
 if(!h)throw std::runtime_error(error.data());
 if(pcap_set_snaplen(h.get(),262144)||pcap_set_promisc(h.get(),0)||pcap_set_timeout(h.get(),50)||pcap_set_buffer_size(h.get(),1024*1024))throw std::runtime_error("pcap setup failed");
 int activation=pcap_activate(h.get());if(activation<0)throw std::runtime_error(pcap_geterr(h.get()));
 if(activation>0)std::cerr<<"pcap activation warning: "<<pcap_statustostr(activation)<<'\n';
 if(pcap_datalink(h.get())!=1)throw std::runtime_error("Ethernet link type required");
 if(pcap_setdirection(h.get(),PCAP_D_INOUT)||pcap_setnonblock(h.get(),1,error.data()))throw std::runtime_error("bidirectional nonblocking capture unavailable");
 std::uint64_t drops=0,received=0;auto sample=[&]{pcap_stat s{};if(pcap_stats(h.get(),&s)){engine.report_loss(0);throw std::runtime_error("pcap loss statistics unavailable");}
  const auto now=std::uint64_t(s.ps_drop)+s.ps_ifdrop;if(now<drops){engine.report_loss(0);throw std::runtime_error("pcap drop counter reset");}if(now>drops)engine.report_loss(now-drops);drops=now;received=s.ps_recv;};
 sample();auto end=std::chrono::steady_clock::now()+std::chrono::seconds(o.seconds);std::uint64_t count=0;
#ifdef SENTINEL_CSV_V2
 auto next_progress=std::chrono::steady_clock::now();
#endif
 while(!stopped&&count<o.packets&&std::chrono::steady_clock::now()<end){
  sample();pcap_pkthdr*header=nullptr;const u_char*data=nullptr;int status=pcap_next_ex(h.get(),&header,&data);
#ifdef SENTINEL_CSV_V2
  if(std::chrono::steady_clock::now()>=next_progress){
   const auto&c=engine.counters();
   std::cout<<"{\"type\":\"shadow_progress\",\"records\":"<<c.records<<",\"rows\":"<<c.rows<<",\"received\":"<<received<<",\"reported_drops\":"<<drops<<",\"coverage_lost\":"<<(c.coverage_lost?"true":"false")<<"}\n"<<std::flush;
   if(!std::cout)throw std::runtime_error("progress output failed");
   next_progress=std::chrono::steady_clock::now()+std::chrono::seconds(1);
  }
#endif
  if(status==0){std::this_thread::sleep_for(std::chrono::milliseconds(1));continue;}if(status!=1)throw std::runtime_error(pcap_geterr(h.get()));
  if(!header||header->caplen>262144||header->caplen>header->len||header->ts.tv_sec<0||header->ts.tv_sec>std::numeric_limits<std::int64_t>::max()/1000000000||header->ts.tv_usec<0||header->ts.tv_usec>=1000000)throw std::runtime_error("invalid capture envelope");
  if(header->ts.tv_sec>(std::numeric_limits<std::int64_t>::max()-std::int64_t(header->ts.tv_usec)*1000)/1000000000)throw std::runtime_error("capture timestamp overflow");
  auto ns=std::int64_t(header->ts.tv_sec)*1000000000+std::int64_t(header->ts.tv_usec)*1000;
  engine.ingest({data,header->caplen},header->len,1,ns);++count;
 }
 sample();std::cerr<<"{\"type\":\"pcap_stats\",\"received\":"<<received<<",\"reported_drops\":"<<drops<<"}\n";
}
#endif
}
int main(int argc,char**argv){
 auto process_start=std::chrono::steady_clock::now();auto cpu_start=std::clock();
 std::unique_ptr<sentinel::cic::Engine> engine;std::uint64_t numeric_unknown=0;bool finished=false;
 try{
  auto o=parse(argc,argv);std::signal(SIGINT,stop);std::signal(SIGTERM,stop);std::cout<<std::setprecision(17);
  std::cout<<"{\"type\":\"shadow_scope\",\"experimental\":true,\"csv_live_membership_equivalence\":false,\"model\":\""<<sentinel::csvmodel::model_id<<"\",\"threshold\":"<<sentinel::csvmodel::threshold<<"}\n";
#ifdef SENTINEL_CSV_V2
  std::cout<<std::flush;
#endif
  engine=std::make_unique<sentinel::cic::Engine>(o.flows,[&](const sentinel::cic::Row&row){
   auto start=std::chrono::steady_clock::now();auto probability=sentinel::csvmodel::predict(row.features);int label=sentinel::csvmodel::classify(probability);auto ns=std::chrono::duration<double,std::nano>(std::chrono::steady_clock::now()-start).count();if(label<0)++numeric_unknown;
   std::cout<<"{\"type\":\"shadow_prediction\",\"provisional_until_capture_summary\":true,\"first_us\":"<<row.first_us<<",\"last_us\":"<<row.last_us<<",\"classification\":\""<<(label<0?"unknown":label?"malicious":"normal")<<"\",\"malicious_probability\":"<<probability<<",\"inference_ns\":"<<ns;
#ifdef SENTINEL_CSV_V2
   std::cout<<",\"endpoint_a\":\""<<ip4(row.forward)<<"\",\"port_a\":"<<row.forward.port<<",\"endpoint_b\":\""<<ip4(row.reverse)<<"\",\"port_b\":"<<row.reverse.port;
#endif
   std::cout<<",\"features\":[";
   for(std::size_t i=0;i<9;++i){std::cout<<(i?",":"")<<row.features[i];}
   std::cout<<"]}\n";
#ifdef SENTINEL_CSV_V2
   std::cout<<std::flush;
#endif
   if(!std::cout)throw std::runtime_error("output failed");
  });
  if(!o.file.empty()){if(o.loss_set)engine->report_loss(o.loss);std::ifstream in(o.file,std::ios::binary);if(!in)throw std::runtime_error("capture unavailable");sentinel::cic::replay(in,*engine);}
  else{
#ifdef SENTINEL_HAS_PCAP
   live(o,*engine);
#else
   throw std::runtime_error("live capture requires SENTINEL_ENABLE_PCAP=ON");
#endif
  }
  engine->finish();finished=true;
#ifdef SENTINEL_CSV_V2
  std::uint64_t peak_kib=0;std::ifstream status("/proc/self/status");std::string line;
  while(std::getline(status,line))if(line.rfind("VmHWM:",0)==0){auto value=std::string_view(line).substr(6);auto first=value.find_first_not_of(" \t");if(first!=std::string_view::npos){value.remove_prefix(first);std::from_chars(value.data(),value.data()+value.size(),peak_kib);}break;}
  auto wall=std::chrono::duration<double>(std::chrono::steady_clock::now()-process_start).count();
  auto cpu=double(std::clock()-cpu_start)/CLOCKS_PER_SEC;
  std::cerr<<"{\"type\":\"shadow_resource\",\"wall_s\":"<<wall<<",\"cpu_s\":"<<cpu<<",\"cpu_one_core_percent\":"<<(wall>0?100*cpu/wall:0)<<",\"peak_rss_kib\":"<<peak_kib<<"}\n";
#endif
  summary(*engine,numeric_unknown);if(!std::cout.flush())throw std::runtime_error("output failed");return engine->counters().coverage_lost?2:0;
 }catch(const std::exception&e){if(engine&&!finished){try{engine->report_loss(0);engine->finish();summary(*engine,numeric_unknown);}catch(...){}}std::cerr<<"unknown capture_error: "<<e.what()<<'\n';return 2;}
}
