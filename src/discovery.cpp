#include "atv/discovery.hpp"
#include <stdexcept>
#include <algorithm>
#include <set>
namespace atv {
std::string Device::fallback_key() const{
    return instance.empty()?"ipv4:"+ip:"instance:"+instance;
}
std::string Device::profile_key() const{
    return identifier.empty()?fallback_key():"companion:"+identifier;
}
}
namespace atv::mdns {
namespace {
const Name service={"_companion-link","_tcp","local"};
const Name airplay={"_airplay","_tcp","local"};
void require(bool b){if(!b)throw std::runtime_error("invalid DNS packet");}
uint16_t u16(const Bytes& b,size_t p){require(p<=b.size()&&b.size()-p>=2);return uint16_t((b[p]<<8)|b[p+1]);}
uint32_t u32(const Bytes& b,size_t p){return (uint32_t(u16(b,p))<<16)|u16(b,p+2);}
void put16(Bytes& b,uint16_t v){b.push_back(uint8_t(v>>8));b.push_back(uint8_t(v));}
Name canonical(Name n){for(auto& label:n)for(auto& c:label)if(c>='A'&&c<='Z')c=char(c-'A'+'a');return n;}
bool instance(const Name& n,const Name& type=service){return n.size()==4&&std::equal(type.begin(),type.end(),n.begin()+1);}
Name read_name(const Bytes& b,size_t& p){
    Name n;size_t cur=p,total=1;bool jumped=false;unsigned hops=0;
    for(;;){
        require(cur<b.size()&&++hops<=128);
        unsigned len=b[cur++];
        if((len&0xc0)==0xc0){
            require(cur<b.size());size_t dest=((len&63)<<8)|b[cur++];
            require(dest<cur-2); // Compression pointers must refer backwards.
            if(!jumped){p=cur;jumped=true;}cur=dest;continue;
        }
        require(len<=63&&len<=b.size()-cur);
        if(!len){if(!jumped)p=cur;return n;}
        total+=len+1;require(total<=255);
        n.emplace_back(b.begin()+cur,b.begin()+cur+len);cur+=len;
    }
}
void put_name(Bytes& b,const Name& n){
    size_t total=1;
    for(auto& s:n){total+=s.size()+1;require(!s.empty()&&s.size()<=63&&total<=255);b.push_back(uint8_t(s.size()));b.insert(b.end(),s.begin(),s.end());}
    b.push_back(0);
}
}
Bytes query(const std::vector<Question>& qs,bool unicast){
    require(!qs.empty()&&qs.size()<=32);Bytes b(12,0);b[5]=uint8_t(qs.size());
    for(auto& q:qs){put_name(b,q.name);put16(b,q.type);put16(b,unicast?0x8001:1);}
    return b;
}
bool Cache::ingest(const Bytes& b){
    if(b.size()<12||b.size()>9000)return false;
    try{
        uint16_t flags=u16(b,2);if(!(flags&0x8000)||(flags&0x780f)||(flags&0x0200))return false;
        unsigned questions=u16(b,4), records=unsigned(u16(b,6))+u16(b,8)+u16(b,10);
        require(questions<=128&&records<=256);
        size_t p=12;
        for(unsigned i=0;i<questions;++i){read_name(b,p);require(b.size()-p>=4);p+=4;}
        // Commit only a complete valid packet; records may arrive out of order.
        Cache next=*this;
        for(unsigned i=0;i<records;++i){
            auto name=canonical(read_name(b,p));require(b.size()-p>=10);
            auto type=u16(b,p),cls=u16(b,p+2);auto ttl=u32(b,p+4);auto len=u16(b,p+8);p+=10;
            require(len<=b.size()-p);size_t end=p+len;
            if((cls&0x7fff)==1){
                if(type==12&&name==service){
                    size_t pos=p;auto raw=read_name(b,pos);require(pos==end);
                    auto key=canonical(raw);if(instance(key)){if(ttl)next.instances[key]=raw[0];else next.instances.erase(key);}
                }else if(type==12&&name==airplay){
                    size_t pos=p;auto key=canonical(read_name(b,pos));require(pos==end);
                    if(instance(key,airplay)){
                        if(ttl)next.airplay_instances.insert(key);
                        else{next.airplay_instances.erase(key);next.airplay_services.erase(key);}
                    }
                }else if(type==33&&(instance(name)||instance(name,airplay))){
                    require(len>=7);size_t pos=p+6;auto target=canonical(read_name(b,pos));require(pos==end);
                    uint16_t port=u16(b,p+4);
                    auto& endpoints=instance(name)?next.services:next.airplay_services;
                    if(ttl&&port&&!target.empty())endpoints[name]={target,port,++next.sequence};else endpoints.erase(name);
                }else if(type==1){
                    require(len==4);
                    if(ttl&&b[p]!=0&&b[p]!=127&&b[p]<224){
                        next.addresses[name]=std::to_string(b[p])+"."+std::to_string(b[p+1])+"."+std::to_string(b[p+2])+"."+std::to_string(b[p+3]);
                    }else if(!ttl)next.addresses.erase(name);
                }else if(type==16&&instance(name)){
                    std::string friendly,id,model,flag,version;size_t pos=p;
                    while(pos<end){unsigned n=b[pos++];require(n<=end-pos);std::string s(b.begin()+pos,b.begin()+pos+n);pos+=n;
                        auto sep=s.find('=');if(sep==std::string::npos)continue;
                        auto key=canonical({s.substr(0,sep)})[0],val=s.substr(sep+1);
                        if(key=="nm")friendly=val;
                        if(key=="rpmrtid"&&val.size()<=128)id=val;
                        if(key=="rpmd"&&val.size()<=48)model=val;
                        if(key=="rpfl"&&val.size()<=24)flag=val;
                        if(key=="rpvr"&&val.size()<=24)version=val;
                    }
                    if(ttl&&!friendly.empty())next.display[name]=friendly;else if(!ttl)next.display.erase(name);
                    if(ttl&&!id.empty())next.identifiers[name]=id;else if(!ttl)next.identifiers.erase(name);
                    if(ttl&&!model.empty())next.models[name]=model;else if(!ttl)next.models.erase(name);
                    if(ttl&&!flag.empty())next.flags[name]=flag;else if(!ttl)next.flags.erase(name);
                    if(ttl&&!version.empty())next.versions[name]=version;else if(!ttl)next.versions.erase(name);
                }
            }
            p=end;
        }
        require(next.instances.size()<=128&&next.services.size()<=128&&next.addresses.size()<=256&&next.display.size()<=128&&next.identifiers.size()<=128&&next.models.size()<=128&&next.flags.size()<=128&&next.versions.size()<=128);
        require(next.airplay_instances.size()<=128&&next.airplay_services.size()<=128);
        *this=std::move(next);return true;
    }catch(const std::exception&){return false;}
}
std::vector<Device> Cache::devices() const{
    struct Candidate {Device device;Name target;uint64_t seen;};
    std::vector<Candidate> candidates;
    for(auto& i:instances){
        auto s=services.find(i.first);if(s==services.end())continue;
        auto a=addresses.find(s->second.target);if(a==addresses.end())continue;
        auto d=display.find(i.first);auto id=identifiers.find(i.first);
        Device v{d==display.end()?i.second:d->second,a->second,s->second.port,id==identifiers.end()?"":id->second,i.first[0],{},{},{}};
        auto get=[&](const auto& map){auto it=map.find(i.first);return it==map.end()?std::string():it->second;};
        v.model=get(models);v.flags=get(flags);v.version=get(versions);
        uint64_t newest=0;
        for(const auto& endpoint:airplay_services){
            auto ip=addresses.find(endpoint.second.target);
            if(endpoint.second.seen>newest&&(endpoint.second.target==s->second.target||
               (ip!=addresses.end()&&ip->second==v.ip))){
                v.airplay_port=endpoint.second.port;newest=endpoint.second.seen;
            }
        }
        candidates.push_back({std::move(v),s->second.target,s->second.seen});
    }
    // Companion can advertise multiple instances/ports for one host.
    // Prefer the most recently observed SRV endpoint, with stable ordering
    // for ties. Never merge devices merely because their friendly names match.
    std::stable_sort(candidates.begin(),candidates.end(),[](const Candidate& a,const Candidate& b){return a.seen>b.seen;});
    std::vector<Candidate> unique;
    for(auto& c:candidates){
        auto same=[&](const Candidate& x){
            return x.target==c.target||x.device.ip==c.device.ip||
                (!x.device.identifier.empty()&&x.device.identifier==c.device.identifier);
        };
        if(std::none_of(unique.begin(),unique.end(),same))unique.push_back(std::move(c));
    }
    std::vector<Device> out;
    for(auto& c:unique)out.push_back(std::move(c.device));
    std::sort(out.begin(),out.end(),[](const Device& a,const Device& b){
        return a.name==b.name?a.ip<b.ip:a.name<b.name;
    });
    return out;
}
std::vector<Question> Cache::questions() const{
    std::vector<Question> out={{service,12},{airplay,12}};
    std::set<Name> targets;
    for(auto& i:instances){
        auto s=services.find(i.first);
        if(s==services.end()){out.push_back({i.first,33});out.push_back({i.first,16});}
        else if(!addresses.count(s->second.target))targets.insert(s->second.target);
        if((!display.count(i.first)||!identifiers.count(i.first))&&s!=services.end())out.push_back({i.first,16});
    }
    for(const auto& i:airplay_instances){
        auto s=airplay_services.find(i);
        if(s==airplay_services.end())out.push_back({i,33});
        else if(!addresses.count(s->second.target))targets.insert(s->second.target);
    }
    for(auto& t:targets)out.push_back({t,1});
    return out;
}
}
