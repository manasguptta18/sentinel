// Research probe of unchanged SENTINEL decoder,not a feature-engine implementation.
#include "capture/decoder.hpp"
#include <fstream>
#include <array>
#include <iostream>
#include <vector>
#include <stdexcept>
std::uint32_t u32(const unsigned char* p) {return std::uint32_t(p[0])|(std::uint32_t(p[1])<<8U)|(std::uint32_t(p[2])<<16U)|(std::uint32_t(p[3])<<24U);}
int main(int argc,char**argv) {try{
 if(argc!=2)throw std::runtime_error("classic PCAP argument required");std::ifstream in(argv[1],std::ios::binary);std::array<unsigned char,24> global{};in.read(reinterpret_cast<char*>(global.data()),24);if(!in||u32(global.data())!=0xa1b2c3d4U||u32(global.data()+20)!=1)throw std::runtime_error("invalid probe container");
 std::array<unsigned char,16> h{};std::uint64_t seq=0;
 while(in.read(reinterpret_cast<char*>(h.data()),16)) {
  auto cap=u32(h.data()+8),wire=u32(h.data()+12);if(cap>262144||cap>wire||u32(h.data()+4)>=1000000)throw std::runtime_error("bad record");std::vector<std::uint8_t>b(cap);in.read(reinterpret_cast<char*>(b.data()),cap);if(!in)throw std::runtime_error("short frame");auto ts=std::int64_t(u32(h.data()))*1000000000LL+std::int64_t(u32(h.data()+4))*1000LL;
  auto result=sentinel::capture::decode(b,wire,1,ts,seq++,true);if(!result.packet)throw std::runtime_error("source record rejected");const auto&p=*result.packet;
  std::cout<<p.timestamp_ns<<',';sentinel::capture::write_address(std::cout,p.source);std::cout<<','<<p.source.port<<',';sentinel::capture::write_address(std::cout,p.destination);std::cout<<','<<p.destination.port<<','<<static_cast<unsigned>(p.protocol)<<','<<p.ip_bytes<<','<<static_cast<unsigned>(p.tcp_flags.value_or(0))<<'\n';
 }
 if(!in.eof()||in.gcount()!=0)throw std::runtime_error("incomplete envelope");return 0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
