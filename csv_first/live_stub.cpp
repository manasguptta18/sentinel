// Link-time libpcap fixture: no socket, capture privilege or network traffic.
#include <pcap/pcap.h>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <fstream>
#include <array>
namespace {
char storage;
unsigned packets=0;
std::ifstream input;
std::array<unsigned char,262144> captured{};
unsigned little32(const unsigned char* p) {return p[0]|(static_cast<unsigned>(p[1])<<8U)|(static_cast<unsigned>(p[2])<<16U)|(static_cast<unsigned>(p[3])<<24U);}
bool mode(std::string_view name) {
    const char* value=std::getenv("SENTINEL_PCAP_FIXTURE");return value && name==value;
}
}
extern "C" {
pcap_t* pcap_create(const char*,char*) {
    packets=0;input.close();input.clear();
    if (const char* path=std::getenv("SENTINEL_PCAP_FIXTURE_FILE")) {
        input.open(path,std::ios::binary);char global[24];input.read(global,24);if (!input) return nullptr;}
    return reinterpret_cast<pcap_t*>(&storage);
}
void pcap_close(pcap_t*) {input.close();}
int pcap_set_snaplen(pcap_t*,int) {return 0;}
int pcap_set_promisc(pcap_t*,int value) {return value==0 ? 0 : -1;}
int pcap_set_timeout(pcap_t*,int) {return 0;}
int pcap_set_buffer_size(pcap_t*,int size) {return size==1024*1024 ? 0 : -1;}
int pcap_activate(pcap_t*) {return 0;}
int pcap_datalink(pcap_t*) {return mode("cooked") ? 113 : 1;}
int pcap_setdirection(pcap_t*,pcap_direction_t d) {return d==PCAP_D_INOUT ? 0 : -1;}
int pcap_setnonblock(pcap_t*,int enabled,char*) {return enabled==1 ? 0 : -1;}
char* pcap_geterr(pcap_t*) {static char text[]="simulated read error";return text;}
int pcap_stats(pcap_t*,pcap_stat* s) {
    if (mode("stats-failure")) return -1;
    *s={};s->ps_recv=packets;s->ps_drop=mode("drop") && packets>=2 ? 5U : 0U;return 0;
}
int pcap_next_ex(pcap_t*,pcap_pkthdr** h,const unsigned char** data) {
    static const unsigned char bytes[]={0,0,0,0,0,0,0,0,0,0,0,0,8,0,
        0x45,0,0,28,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2,4,0xd2,0,53,0,8,0,0};
    static pcap_pkthdr header{};
    if (input.is_open()) {
        if (mode("read-error")) return -1;
        std::array<unsigned char,16> record{};input.read(reinterpret_cast<char*>(record.data()),16);
        if (!input) return -1;
        header={};header.ts.tv_sec=little32(record.data());header.ts.tv_usec=little32(record.data()+4);
        header.caplen=little32(record.data()+8);header.len=little32(record.data()+12);
        if(mode("bad-time")){header.ts.tv_sec=9223372036LL;header.ts.tv_usec=999999;}
        if(mode("bad-metadata")){header.caplen=262145;*h=&header;*data=captured.data();return 1;}
        if (header.caplen>captured.size()) return -1;
        input.read(reinterpret_cast<char*>(captured.data()),header.caplen);if (!input) return -1;
        ++packets;*h=&header;*data=captured.data();return 1;
    }
    if (mode("idle")) return 0;
    if (mode("read-error")) return -1;
    header={};header.ts.tv_sec=static_cast<decltype(header.ts.tv_sec)>(++packets);
    header.caplen=mode("bad-metadata") ? 257U : 42U;header.len=42;
    *h=&header;*data=bytes;return 1;
}
}
