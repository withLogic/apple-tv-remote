// OPACK and TLV8 format: based on the public pyatv and AppleTV-Remote implementations.
#include "atv/codec.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>
namespace atv {
namespace {
constexpr size_t limit=1024*1024;
constexpr size_t max_objects=4096, expansion_limit=8*1024*1024;
void check(bool b,const char* msg){if(!b) throw std::runtime_error(msg);}
void le(Bytes& out,uint64_t v,unsigned n){for(unsigned i=0;i<n;++i)out.push_back(uint8_t(v>>(i*8)));}
void append(Bytes& out,const Bytes& v){out.insert(out.end(),v.begin(),v.end());}
void blob(Bytes& out,const Bytes& b,bool str){
    size_t n=b.size();check(n<=limit,"OPACK blob too large");
    if(n<=32)out.push_back(uint8_t((str?0x40:0x70)+n));
    else {unsigned w=n<=255?1:n<=65535?2:str?3:4;
        out.push_back(uint8_t(str?0x60+w:0x90+(w==4?3:w)));le(out,n,w);}
    append(out,b);
}
struct Writer {
    std::vector<Bytes> objects;
    Bytes encode(const Value& v,unsigned depth=0){
        check(depth<48,"OPACK nesting limit");
        Bytes out;
        const auto& d=v.data;
        if(auto a=std::get_if<Value::Array>(&d)){
            out.push_back(uint8_t(0xd0+std::min<size_t>(15,a->size())));
            for(auto& e:*a)append(out,encode(e,depth+1));
            if(a->size()>=15)out.push_back(3);
            return out;
        }
        if(auto m=std::get_if<Value::Map>(&d)){
            out.push_back(uint8_t(0xe0+std::min<size_t>(15,m->size())));
            for(auto& e:*m){append(out,encode(Value(e.first),depth+1));append(out,encode(e.second,depth+1));}
            if(m->size()>=15)out.push_back(3);
            return out;
        }
        if(std::holds_alternative<std::monostate>(d))out={4};
        else if(auto b=std::get_if<bool>(&d))out={uint8_t(*b?1:2)};
        else if(auto n=std::get_if<uint64_t>(&d)){
            if(*n<40)out={uint8_t(*n+8)};
            else {unsigned w=*n<=255?1:*n<=65535?2:*n<=0xffffffffu?4:8;
                out.push_back(uint8_t(0x30+(w==1?0:w==2?1:w==4?2:3)));le(out,*n,w);}
        }else if(auto f=std::get_if<double>(&d)){uint64_t n;std::memcpy(&n,f,8);out={0x36};le(out,n,8);}
        else if(auto s=std::get_if<std::string>(&d))blob(out,ascii(*s),true);
        else if(auto b=std::get_if<Bytes>(&d))blob(out,*b,false);
        else if(auto u=std::get_if<Value::UUID>(&d)){out={5};out.insert(out.end(),u->begin(),u->end());}
        // Only scalar values participate in the reference table.
        bool eligible=out.size()>1 || out[0]==0x40 || out[0]==0x70;
        if(eligible){
            auto it=std::find(objects.begin(),objects.end(),out);
            if(it!=objects.end()){
                size_t idx=it-objects.begin();
                if(idx<=32)return {uint8_t(0xa0+idx)};
                Bytes ref={uint8_t(idx<=255?0xc1:0xc2)};
                le(ref,idx,idx<=255?1:2);return ref;
            }
            check(objects.size()<max_objects,"OPACK reference table limit");
            objects.push_back(out);
        }
        return out;
    }
};
struct Reader {
    const Bytes& data; size_t p=0,nodes=0; std::vector<Value> objects;
    size_t budget=expansion_limit;
    void charge(size_t n){check(n<=budget,"OPACK expansion limit");budget-=n;}
    size_t scalar_size(const Value& v){
        if(auto s=std::get_if<std::string>(&v.data))return s->size();
        if(auto b=std::get_if<Bytes>(&v.data))return b->size();
        return 0;
    }
    uint8_t byte(){check(p<data.size(),"OPACK truncated");return data[p++];}
    uint64_t num(unsigned n){uint64_t v=0;for(unsigned i=0;i<n;++i)v|=uint64_t(byte())<<(8*i);return v;}
    Bytes take(uint64_t n){check(n<=data.size()-p,"OPACK truncated blob");Bytes b(data.begin()+p,data.begin()+p+size_t(n));p+=size_t(n);return b;}
    Value get(unsigned depth=0){
        check(depth<48 && ++nodes<65536,"OPACK complexity limit");
        charge(128);
        unsigned t=byte();Value v;
        if(t==1||t==2)return Value(t==1);
        if(t==4)return {};
        if(t>=8&&t<=0x2f)return Value(uint64_t(t-8));
        if(t>=0xa0&&t<=0xc4){
            // With a bounded table no reference wider than 16 bits is necessary.
            // Reject ambiguous oversized encodings rather than desynchronizing.
            check(t<=0xc2,"OPACK reference width limit");
            uint64_t i=t<=0xc0?t-0xa0:num(t-0xc0);
            check(i<objects.size(),"OPACK invalid reference");charge(scalar_size(objects[size_t(i)]));return objects[size_t(i)];
        }
        if(t>=0xd0&&t<=0xef){
            unsigned count=t&15;bool map=t>=0xe0;Value::Array a;Value::Map m;
            for(unsigned i=0;count==15||i<count;++i){
                if(count==15){check(p<data.size(),"OPACK unterminated container");if(data[p]==3){++p;break;}}
                Value k=get(depth+1);
                if(map){auto key=std::get_if<std::string>(&k.data);check(key!=nullptr,"OPACK non-string key");Value val=get(depth+1);m.emplace_back(*key,std::move(val));}
                else a.push_back(std::move(k));
            }
            return map?Value(std::move(m)):Value(std::move(a));
        }
        if(t==5){auto b=take(16);Value::UUID u{};std::copy(b.begin(),b.end(),u.begin());v=Value(u);}
        else if(t==6)v=Value(num(8));
        else if(t>=0x30&&t<=0x33)v=Value(num(1u<<(t-0x30)));
        else if(t==0x35){uint32_t n=uint32_t(num(4));float f;std::memcpy(&f,&n,4);v=Value(double(f));}
        else if(t==0x36){uint64_t n=num(8);double f;std::memcpy(&f,&n,8);v=Value(f);}
        else if(t>=0x40&&t<=0x64){auto b=take(t<=0x60?t-0x40:num(t-0x60));v=Value(std::string(b.begin(),b.end()));}
        else if(t>=0x70&&t<=0x94)v=Value(t<=0x90?take(t-0x70):take(num(1u<<(t-0x91))));
        else throw std::runtime_error("unsupported OPACK tag");
        charge(scalar_size(v));
        if(std::find(objects.begin(),objects.end(),v)==objects.end()){
            check(objects.size()<max_objects,"OPACK reference table limit");
            charge(128+scalar_size(v));objects.push_back(v);
        }
        return v;
    }
};
}
Value::Value(int v):data(uint64_t(v)){check(v>=0,"negative OPACK integer");}
const Value* Value::find(const std::string& key) const{
    if(auto m=std::get_if<Map>(&data))for(auto& e:*m)if(e.first==key)return &e.second;
    return nullptr;
}
Bytes pack(const Value& v){auto b=Writer{}.encode(v);check(b.size()<=limit,"OPACK message too large");return b;}
Value unpack(const Bytes& b){check(b.size()<=limit,"OPACK message too large");Reader r{b,0,0,{}};auto v=r.get();check(r.p==b.size(),"OPACK trailing data");return v;}
Bytes tlv_pack(const Tlv& f){Bytes out;for(auto& e:f)for(size_t i=0;i<e.second.size();){size_t n=std::min<size_t>(255,e.second.size()-i);out.push_back(e.first);out.push_back(uint8_t(n));out.insert(out.end(),e.second.begin()+i,e.second.begin()+i+n);i+=n;}return out;}
Tlv tlv_unpack(const Bytes& b){Tlv out;size_t i=0;while(i<b.size()){check(b.size()-i>=2,"TLV truncated header");auto tag=b[i++];size_t n=b[i++];check(n<=b.size()-i,"TLV truncated data");out[tag].insert(out[tag].end(),b.begin()+i,b.begin()+i+n);i+=n;}return out;}
Bytes ascii(const std::string& s){return Bytes(s.begin(),s.end());}
std::string hex(const Bytes& b){const char* h="0123456789abcdef";std::string s;for(auto v:b){s+=h[v>>4];s+=h[v&15];}return s;}
Bytes unhex(const std::string& s){check(s.size()%2==0,"invalid hex length");auto nib=[](char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;throw std::runtime_error("invalid hex");};Bytes b;for(size_t i=0;i<s.size();i+=2)b.push_back(uint8_t(nib(s[i])*16+nib(s[i+1])));return b;}
Bytes frame_header(FrameType t,size_t n){check(n<=limit,"frame too large");return {uint8_t(t),uint8_t(n>>16),uint8_t(n>>8),uint8_t(n)};}
size_t frame_length(const Bytes& h){check(h.size()==4,"invalid frame header");size_t n=(size_t(h[1])<<16)|(size_t(h[2])<<8)|h[3];check(n<=limit,"frame too large");return n;}
Value request_message(const std::string& id,uint64_t xid,Value::Map c){return Value::Map{{"_i",id},{"_t",2},{"_c",std::move(c)},{"_x",xid}};}
}
