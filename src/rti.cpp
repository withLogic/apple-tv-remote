// RTI object graph follows AppleTV-Remote's RtiPayloads.kt (Apache-2.0).
#include "atv/rti.hpp"
#include "atv/plist.hpp"
#include <stdexcept>
#include <algorithm>
#include <cstring>
namespace atv {
namespace {
void need(bool ok){if(!ok)throw std::runtime_error("Invalid binary plist");}
void be(Bytes& b,uint64_t n,unsigned width){for(unsigned i=width;i;--i)b.push_back(uint8_t(n>>((i-1)*8)));}
void marker(Bytes& b,unsigned tag,size_t n){
    if(n<15)b.push_back(uint8_t(tag|n));
    else {b.push_back(uint8_t(tag|15));unsigned w=n<=255?1:n<=65535?2:4;b.push_back(w==1?0x10:w==2?0x11:0x12);be(b,n,w);}
}
struct Reader {
    const Bytes& b;size_t table=0,count=0,root=0;unsigned ow=0,rw=0;
    uint64_t read(size_t p,unsigned n,size_t end)const{
        need(n>=1&&n<=8&&p<=end&&n<=end-p);uint64_t v=0;for(unsigned i=0;i<n;++i)v=(v<<8)|b[p+i];return v;
    }
    explicit Reader(const Bytes& data):b(data){
        need(b.size()>=40&&b.size()<=4*1024*1024&&std::equal(b.begin(),b.begin()+8,"bplist00"));
        size_t t=b.size()-32;ow=b[t+6];rw=b[t+7];need(ow&&ow<=8&&rw&&rw<=8);
        auto c=read(t+8,8,b.size()),r=read(t+16,8,b.size()),s=read(t+24,8,b.size());
        need(c>0&&c<=16384&&r<c&&s>=8&&s<=t&&c<=(t-s)/ow);table=size_t(s);count=size_t(c);root=size_t(r);
    }
    size_t pos(size_t id)const{need(id<count);auto p=read(table+id*ow,ow,b.size()-32);need(p>=8&&p<table);return size_t(p);}
    size_t length(size_t& p,unsigned type)const{
        need(p<table&&(b[p]>>4)==type);unsigned n=b[p++]&15;if(n!=15)return n;
        need(p<table&&(b[p]>>4)==1&&(b[p]&15)<=3);unsigned w=1u<<(b[p++]&15);
        auto v=read(p,w,table);p+=w;need(v<=table);return size_t(v);
    }
    size_t ref(size_t p)const{auto r=read(p,rw,table);need(r<count);return size_t(r);}
    Value value(size_t id,unsigned depth,size_t& budget)const{
        // Charge both object storage and payload bytes against the expansion budget.
        need(depth<32&&budget>=128);
        budget-=128;
        auto p=pos(id);
        const unsigned type=b[p]>>4, info=b[p]&15;
        if(type==0){
            if(info==8||info==9)return Value(info==9);
            need(info==0);return {};
        }
        if(type==1){need(info<=3);return Value(read(p+1,1u<<info,table));}
        if(type==2||type==3){
            need(info==2||info==3);
            const auto bits=read(p+1,1u<<info,table);
            if(info==2){auto n=uint32_t(bits);float v;std::memcpy(&v,&n,sizeof(v));return Value(double(v));}
            double v;std::memcpy(&v,&bits,sizeof(v));return Value(v);
        }
        if(type==4||type==5||type==6){
            const auto n=length(p,type);
            const unsigned width=type==6?2:1;
            need(n<=(table-p)/width&&n<=budget/(type==6?3:1));
            budget-=n*(type==6?3:1);
            if(type==4)return Bytes(b.begin()+p,b.begin()+p+n);
            if(type==5)return std::string(b.begin()+p,b.begin()+p+n);
            std::string text;
            for(size_t i=0;i<n;++i){
                uint32_t cp=uint32_t(read(p+2*i,2,table));
                if(cp>=0xd800&&cp<=0xdbff){
                    need(++i<n);const auto low=read(p+2*i,2,table);
                    need(low>=0xdc00&&low<=0xdfff);
                    cp=0x10000+((cp-0xd800)<<10)+uint32_t(low-0xdc00);
                }else need(cp<0xdc00||cp>0xdfff);
                if(cp<0x80)text.push_back(char(cp));
                else{
                    const unsigned tail=cp<0x800?1:cp<0x10000?2:3;
                    text.push_back(char((tail==1?0xc0:tail==2?0xe0:0xf0)|(cp>>(6*tail))));
                    for(unsigned j=tail;j>0;--j)text.push_back(char(0x80|((cp>>(6*(j-1)))&0x3f)));
                }
            }
            return text;
        }
        if(type==10||type==13){
            const auto n=length(p,type);
            need(n<=4096&&n<=(table-p)/rw/(type==13?2:1));
            if(type==10){
                Value::Array items;
                for(size_t i=0;i<n;++i)items.push_back(value(ref(p+i*rw),depth+1,budget));
                return items;
            }
            Value::Map entries;
            for(size_t i=0;i<n;++i){
                auto key=value(ref(p+i*rw),depth+1,budget);
                need(std::holds_alternative<std::string>(key.data));
                entries.emplace_back(std::move(std::get<std::string>(key.data)),value(ref(p+(n+i)*rw),depth+1,budget));
            }
            return entries;
        }
        throw std::runtime_error("Unsupported binary plist object");
    }
    size_t array(size_t id,size_t i)const{auto p=pos(id);auto n=length(p,10);need(n<=(table-p)/rw&&i<n);return ref(p+i*rw);}
    size_t get(size_t id,const std::string& key)const{
        auto p=pos(id);auto n=length(p,13);need(n<=(table-p)/(2*rw));
        for(size_t i=0;i<n;++i){auto k=pos(ref(p+i*rw));if((b[k]>>4)!=5)continue;auto len=length(k,5);need(len<=table-k);
            if(len==key.size()&&std::equal(key.begin(),key.end(),b.begin()+k))return ref(p+(n+i)*rw);}
        throw std::runtime_error("RTI session field missing");
    }
    size_t resolve(size_t id,size_t objects)const{
        auto p=pos(id);if((b[p]>>4)!=8)return id;unsigned n=(b[p++]&15)+1;auto i=read(p,n,table);need(i<count);return array(objects,size_t(i));
    }
    Bytes uuid(){
        auto objects=get(root,"$objects"),top=get(root,"$top");
        auto id=resolve(get(top,"sessionUUID"),objects),p=pos(id);
        if((b[p]>>4)==13){id=resolve(get(id,"NS.uuidbytes"),objects);p=pos(id);}
        auto n=length(p,4);need(n==16&&n<=table-p);return Bytes(b.begin()+p,b.begin()+p+n);
    }
};
struct Writer {
    std::vector<Bytes> objects;
    unsigned add(Bytes b){need(objects.size()<255);objects.push_back(std::move(b));return unsigned(objects.size()-1);}
    unsigned str(const std::string& s){Bytes b;marker(b,0x50,s.size());b.insert(b.end(),s.begin(),s.end());return add(std::move(b));}
    unsigned text(const std::u16string& s){Bytes b;marker(b,0x60,s.size());for(auto c:s)be(b,c,2);return add(std::move(b));}
    unsigned uid(unsigned n){return add(Bytes{0x80,uint8_t(n)});}
    unsigned data(const Bytes& d){Bytes b;marker(b,0x40,d.size());b.insert(b.end(),d.begin(),d.end());return add(std::move(b));}
    unsigned arr(std::initializer_list<unsigned> ids){Bytes b;marker(b,0xa0,ids.size());for(auto i:ids)b.push_back(uint8_t(i));return add(std::move(b));}
    unsigned dict(std::initializer_list<std::pair<const char*,unsigned>> entries){
        Bytes b;marker(b,0xd0,entries.size());for(auto& e:entries)b.push_back(uint8_t(str(e.first)));for(auto& e:entries)b.push_back(uint8_t(e.second));return add(std::move(b));
    }
    unsigned klass(const char* name){auto s=str(name),base=str("NSObject");return dict({{"$classname",s},{"$classes",arr({s,base})}});}
    unsigned value(const Value& v,unsigned depth){
        need(depth<32);
        if(auto b=std::get_if<bool>(&v.data))return add({uint8_t(*b?9:8)});
        if(auto i=std::get_if<uint64_t>(&v.data)){
            unsigned w=*i<=255?1:*i<=65535?2:*i<=0xffffffffu?4:8;
            Bytes b{uint8_t(0x10|(w==1?0:w==2?1:w==4?2:3))};be(b,*i,w);return add(std::move(b));
        }
        if(auto s=std::get_if<std::string>(&v.data)){
            need(s->size()<=4096&&std::all_of(s->begin(),s->end(),[](unsigned char c){return c<0x80;}));
            return str(*s);
        }
        if(auto bytes=std::get_if<Bytes>(&v.data)){need(bytes->size()<=4*1024*1024);return data(*bytes);}
        if(auto a=std::get_if<Value::Array>(&v.data)){
            need(a->size()<255);Bytes b;marker(b,0xa0,a->size());
            for(const auto& item:*a)b.push_back(uint8_t(value(item,depth+1)));
            return add(std::move(b));
        }
        if(auto m=std::get_if<Value::Map>(&v.data)){
            need(m->size()<128);Bytes b;marker(b,0xd0,m->size());
            for(const auto& pair:*m)b.push_back(uint8_t(value(Value(pair.first),depth+1)));
            for(const auto& pair:*m)b.push_back(uint8_t(value(pair.second,depth+1)));
            return add(std::move(b));
        }
        need(std::holds_alternative<std::monostate>(v.data));
        return add({0});
    }
    Bytes finish(unsigned root){
        Bytes b=ascii("bplist00");std::vector<size_t> offsets;
        for(auto& o:objects){offsets.push_back(b.size());b.insert(b.end(),o.begin(),o.end());}
        auto table=b.size();for(auto offset:offsets)be(b,offset,4);
        b.insert(b.end(),6,0);b.push_back(4);b.push_back(1);be(b,objects.size(),8);be(b,root,8);be(b,table,8);return b;
    }
};
}
Bytes write_binary_plist(const Value& value){Writer w;return w.finish(w.value(value,0));}
Value read_binary_plist(const Bytes& b){Reader r(b);size_t budget=4*1024*1024;return r.value(r.root,0,budget);}
Bytes rti_session_uuid(const Bytes& archive){need(archive.size()<=1024*1024);return Reader(archive).uuid();}
Bytes rti_insert_text(const Bytes& uuid,const std::u16string& text){
    need(uuid.size()==16&&!text.empty()&&text.size()<=512);
    Writer w;
    auto nil=w.str("$null");
    auto op=w.dict({{"keyboardOutput",w.uid(2)},{"$class",w.uid(7)},{"targetSessionUUID",w.uid(5)}});
    auto kb=w.dict({{"insertionText",w.uid(3)},{"$class",w.uid(4)}});
    auto txt=w.text(text),kbclass=w.klass("TIKeyboardOutput");
    auto session=w.dict({{"NS.uuidbytes",w.data(uuid)},{"$class",w.uid(6)}});
    auto uuidclass=w.klass("NSUUID"),opclass=w.klass("RTITextOperations");
    auto objects=w.arr({nil,op,kb,txt,kbclass,session,uuidclass,opclass});
    auto top=w.dict({{"textOperations",w.uid(1)}});
    auto root=w.dict({{"$version",w.add({0x12,0,1,0x86,0xa0})},{"$archiver",w.str("RTIKeyedArchiver")},{"$top",top},{"$objects",objects}});
    return w.finish(root);
}
}
