// Link-time libpcap fixture: no socket, capture privilege or network traffic.
#include <pcap/pcap.h>
#include <cstdlib>
#include <cstring>
#include <string_view>
namespace {
char storage;
unsigned packets=0;
bool mode(std::string_view name) {
    const char* value=std::getenv("SENTINEL_PCAP_FIXTURE");return value && name==value;
}
}
extern "C" {
pcap_t* pcap_create(const char*,char*) {packets=0;return reinterpret_cast<pcap_t*>(&storage);}
void pcap_close(pcap_t*) {}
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
    *s={};s->ps_recv=packets;s->ps_drop=mode("drop") ? 1U : 0U;return 0;
}
int pcap_next_ex(pcap_t*,pcap_pkthdr** h,const unsigned char** data) {
    static const unsigned char bytes[]={0,0,0,0,0,0,0,0,0,0,0,0,8,0,
        0x45,0,0,28,0,0,0,0,64,17,0,0,10,0,0,1,10,0,0,2,4,0xd2,0,53,0,8,0,0};
    static pcap_pkthdr header{};
    if (mode("idle")) return 0;
    if (mode("read-error")) return -1;
    header={};header.ts.tv_sec=static_cast<decltype(header.ts.tv_sec)>(++packets);
    header.caplen=mode("bad-metadata") ? 257U : 42U;header.len=42;
    *h=&header;*data=bytes;return 1;
}
}
