#include "atv/discovery.hpp"
#include <iostream>
#include <stdexcept>
#include <algorithm>
using namespace atv;
using namespace atv::mdns;
namespace {
void check(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
void u16(Bytes& b,unsigned n){b.push_back(uint8_t(n>>8));b.push_back(uint8_t(n));}
void u32(Bytes& b,unsigned n){u16(b,n>>16);u16(b,n);}
void append(Bytes& b,const Bytes& tail){b.insert(b.end(),tail.begin(),tail.end());}
Bytes name(const Name& labels){Bytes b;for(auto& l:labels){b.push_back(uint8_t(l.size()));append(b,ascii(l));}b.push_back(0);return b;}
Bytes pointer(size_t n){return {uint8_t(0xc0|(n>>8)),uint8_t(n)};}
void rr(Bytes& b,const Bytes& owner,unsigned type,const Bytes& data,unsigned ttl=120){
    append(b,owner);u16(b,type);u16(b,1);u32(b,ttl);u16(b,data.size());append(b,data);
}
Bytes header(unsigned answer,unsigned additional=0,unsigned questions=0){
    Bytes b(12,0);b[2]=0x84;b[5]=uint8_t(questions);b[7]=uint8_t(answer);b[11]=uint8_t(additional);return b;
}
Bytes txt(const std::string& s){Bytes b{uint8_t(s.size())};append(b,ascii(s));return b;}
}
int main(){try{
    Name service={"_companion-link","_tcp","local"};
    Name instance={"Living.Room","_COMPANION-LINK","_TCP","LOCAL"};
    Name target={"apple-tv","local"};
    Cache cache;
    check(query({{service,12}})==unhex("0000000000010000000000000f5f636f6d70616e696f6e2d6c696e6b045f746370056c6f63616c00000c0001"),"PTR query bytes");
    auto qu=query({{service,12}},true);check(qu[qu.size()-2]==0x80,"QU class bit");
    auto ptr=header(1,0,1);append(ptr,name(service));u16(ptr,12);u16(ptr,1);
    // PTR owner and service-name suffix both use compression pointers into the question.
    Bytes data{11};append(data,ascii("Living.Room"));append(data,pointer(12));
    rr(ptr,pointer(12),12,data);
    check(cache.ingest(ptr),"compressed PTR response");
    check(cache.devices().empty(),"unresolved PTR must not produce an endpoint");
    auto q=cache.questions();
    check(std::any_of(q.begin(),q.end(),[](const Question& v){return v.type==33;}),"missing SRV follow-up");
    auto srv=header(1,1);Bytes s;u16(s,0);u16(s,0);u16(s,51324);append(s,name(target));
    rr(srv,name(instance),33,s);rr(srv,name(instance),16,txt("nm=Living Room Apple TV"));
    check(cache.ingest(srv),"SRV and TXT response");
    check(cache.devices().empty(),"SRV without A must not resolve");
    q=cache.questions();
    check(std::any_of(q.begin(),q.end(),[&](const Question& v){return v.type==1&&v.name==target;}),"missing A follow-up");
    auto a=header(1);rr(a,name({"APPLE-TV","LOCAL"}),1,{192,168,1,42});
    check(cache.ingest(a),"A response");
    auto d=cache.devices();
    check(d.size()==1&&d[0].name=="Living Room Apple TV"&&d[0].ip=="192.168.1.42"&&d[0].port==51324,"resolved device");
    check(d[0].profile_key()=="instance:living.room","instance profile fallback");
    auto identity=header(1);auto t=txt("nm=Living Room Apple TV");append(t,txt("rpmrtid=ABCDEF123456"));append(t,txt("rpMd=AppleTV14,1"));append(t,txt("rpfl=0x3678A"));append(t,txt("rpvr=715.2"));
    rr(identity,name(instance),16,t);check(cache.ingest(identity),"device identity TXT");
    check(cache.devices()[0].profile_key()=="companion:ABCDEF123456","advertised stable profile");
    check(cache.devices()[0].model=="AppleTV14,1"&&cache.devices()[0].flags=="0x3678A"&&cache.devices()[0].version=="715.2","Companion discovery metadata");
    check(cache.ingest(a)&&cache.devices().size()==1,"duplicate reply");
    auto bad=header(1);rr(bad,pointer(12),12,{0});check(!cache.ingest(bad),"compression loop rejected");
    auto truncated=srv;truncated.pop_back();check(!cache.ingest(truncated),"truncated DNS rejected");
    check(cache.devices().size()==1,"malformed packet must not alter cache");
    auto goodbye=header(1);rr(goodbye,name(service),12,name(instance),0);
    check(cache.ingest(goodbye)&&cache.devices().empty(),"TTL zero removes instance");
    Cache reverse;
    check(reverse.ingest(a)&&reverse.ingest(srv)&&reverse.devices().empty(),"unadvertised services excluded");
    check(reverse.ingest(ptr)&&reverse.devices().size()==1,"out-of-order records");
    auto update=header(1);Bytes s2;u16(s2,0);u16(s2,0);u16(s2,49160);append(s2,name(target));
    rr(update,name(instance),33,s2);check(reverse.ingest(update)&&reverse.devices()[0].port==49160,"rotating port");
    check(reverse.devices()[0].profile_key()=="instance:living.room","profile independent of TCP port");
    check(reverse.ingest(identity),"identity after endpoint update");
    auto changed=header(1);rr(changed,name(target),1,{192,168,1,77});check(reverse.ingest(changed),"new IP");
    check(reverse.devices()[0].profile_key()=="companion:ABCDEF123456"&&reverse.devices()[0].ip=="192.168.1.77","profile independent of IP");
    Name alias={"Living.Room-2","_companion-link","_tcp","local"};
    auto duplicates=header(3);rr(duplicates,name(service),12,name(alias));
    Bytes s3;u16(s3,0);u16(s3,0);u16(s3,55555);append(s3,name(target));
    rr(duplicates,name(alias),33,s3);rr(duplicates,name(alias),16,t);
    check(reverse.ingest(duplicates)&&reverse.devices().size()==1,"same host multiple ports collapsed");
    check(reverse.devices()[0].port==55555,"newly advertised endpoint preferred");
    Name other={"Other","_companion-link","_tcp","local"},otherhost={"other","local"};
    auto distinct=header(4);rr(distinct,name(service),12,name(other));
    Bytes s4;u16(s4,0);u16(s4,0);u16(s4,55555);append(s4,name(otherhost));
    rr(distinct,name(other),33,s4);rr(distinct,name(otherhost),1,{192,168,1,78});
    rr(distinct,name(other),16,txt("nm=Living Room Apple TV"));
    check(reverse.ingest(distinct)&&reverse.devices().size()==2,"identical friendly names on different hosts remain separate");
    Name airplay={"_airplay","_tcp","local"},airplay_instance={"TV AirPlay","_airplay","_tcp","local"};
    auto ap=header(2);
    rr(ap,name(airplay),12,name(airplay_instance));
    Bytes ap_port;u16(ap_port,0);u16(ap_port,0);u16(ap_port,7014);append(ap_port,name(target));
    rr(ap,name(airplay_instance),33,ap_port);
    check(reverse.ingest(ap),"AirPlay service record");
    for(const auto& device:reverse.devices()){
        if(device.ip=="192.168.1.77")check(device.airplay_port==7014,"AirPlay port associated with the selected host");
        else check(device.airplay_port==0,"AirPlay port must not follow a friendly name");
    }
    std::cout<<"mDNS packet and discovery tests passed.\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
