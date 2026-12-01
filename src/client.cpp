// Companion handshake and remote messages adapted from AppleTV-Remote and pyatv.
#include "atv/client.hpp"
#include "atv/crypto.hpp"
#include "atv/rti.hpp"
#include "hap.hpp"
#include <openssl/crypto.h>
#include <stdexcept>
#include <algorithm>
namespace atv {
namespace {
void require(bool b,const char* msg){if(!b)throw std::runtime_error(msg);}
Bytes cat(std::initializer_list<Bytes> parts){Bytes b;for(auto& p:parts)b.insert(b.end(),p.begin(),p.end());return b;}
const Bytes& field(const Tlv& t,uint8_t tag){auto it=t.find(tag);require(it!=t.end()&&!it->second.empty(),"missing pairing field");return it->second;}
const Value& field(const Value& v,const char* name){auto p=v.find(name);require(p!=nullptr,"missing OPACK field");return *p;}
uint64_t number(const Value& v,const char* name){return std::get<uint64_t>(field(v,name).data);}
void equal(const Bytes& a,const Bytes& b,const char* msg){require(a.size()==b.size()&&CRYPTO_memcmp(a.data(),b.data(),a.size())==0,msg);}
using Rejected = RequestRejected;
std::string remote_error(const Value& v){
    auto e=v.find("_ec");if(e)if(auto n=std::get_if<uint64_t>(&e->data))return "remote error code "+std::to_string(*n);
    return "remote rejected request";
}
std::string hap_error(const Tlv& t){
    auto e=t.at(7);unsigned code=e.empty()?0:e[0];
    const char* labels[]={"unknown","unknown","authentication rejected","backoff","maximum peers","maximum attempts","unavailable","busy"};
    std::string s="HAP error "+std::to_string(code)+" ("+(code<8?labels[code]:"unknown")+")";
    auto it=t.find(8);if(it!=t.end()&&!it->second.empty()&&it->second.size()<=4){
        uint64_t delay=0;for(size_t i=0;i<it->second.size();++i)delay|=uint64_t(it->second[i])<<(8*i);
        s+="; retry delay "+std::to_string(delay)+"s";
    }return s;
}
}
std::string random_uuid(){auto b=random_bytes(16);b[6]=(b[6]&15)|0x40;b[8]=(b[8]&63)|0x80;auto s=hex(b);return s.substr(0,8)+"-"+s.substr(8,4)+"-"+s.substr(12,4)+"-"+s.substr(16,4)+"-"+s.substr(20);}
void check_hap_response(const Tlv& tlv,uint8_t expected){
    if(tlv.count(7))throw Rejected(hap_error(tlv));
    equal(field(tlv,6),Bytes{expected},"unexpected HAP sequence");
}
void Credentials::validate() const{require(device_key.size()==32&&client_seed.size()==32&&!device_id.empty()&&device_id.size()<=256&&!client_id.empty()&&client_id.size()<=256,"invalid credentials");}
Bytes Credentials::serialize() const{validate();return pack(Value::Map{{"device_key",device_key},{"client_seed",client_seed},{"device_id",device_id},{"client_id",client_id}});}
Credentials Credentials::deserialize(const Bytes& b){auto v=unpack(b);Credentials c{std::get<Bytes>(field(v,"device_key").data),std::get<Bytes>(field(v,"client_seed").data),std::get<Bytes>(field(v,"device_id").data),std::get<Bytes>(field(v,"client_id").data)};c.validate();return c;}
Bytes Client::encode_frame(FrameType type,const Bytes& payload){
    auto h=frame_header(type,payload.size()+(!txkey.empty()&&!payload.empty()?16:0));
    Bytes b=payload;
    if(!txkey.empty()&&!b.empty()){require(tx!=UINT64_MAX,"nonce exhausted");b=seal(txkey,counter_nonce(tx++),b,h);}
    h.insert(h.end(),b.begin(),b.end());
    return h;
}
void Client::send(FrameType type,const Bytes& payload){io.write(encode_frame(type,payload));}
std::pair<FrameType,Bytes> Client::receive(){
    auto h=io.read(4);auto len=frame_length(h);auto b=io.read(len);require(b.size()==len,"short frame");
    if(!rxkey.empty()&&!b.empty()){require(rx!=UINT64_MAX,"nonce exhausted");b=open(rxkey,counter_nonce(rx++),b,h);}
    return {FrameType(h[0]),std::move(b)};
}
Tlv Client::exchange(FrameType type,Tlv t,Value::Map extras,uint8_t expected){
    std::string stage=(type==FrameType::PairSetupStart||type==FrameType::PairSetupNext?"Pair Setup":"Pair Verify");
    stage+=" M"+std::to_string(expected-1)+"/M"+std::to_string(expected);
    trace(stage+": sending");
    try{
    Value::Map m{{"_pd",tlv_pack(t)}};m.insert(m.end(),extras.begin(),extras.end());m.emplace_back("_x",xid++);
    send(type,pack(m));
    auto wait=type==FrameType::PairSetupStart||type==FrameType::PairSetupNext?FrameType::PairSetupNext:FrameType::PairVerifyNext;
    for(unsigned i=0;i<64;++i){
        auto r=receive();if(r.first==FrameType::NoOp)continue;
        trace(stage+": received frame "+std::to_string(unsigned(r.first))+" ("+std::to_string(r.second.size())+" bytes)");
        require(r.first==wait,"unexpected pairing frame");
        auto v=unpack(r.second);
        if(v.find("_em"))throw Rejected(remote_error(v));
        auto tlv=tlv_unpack(std::get<Bytes>(field(v,"_pd").data));
        check_hap_response(tlv,expected);
        trace(stage+": accepted");
        return tlv;
    }
    throw std::runtime_error("no pairing response");
    }catch(const std::exception& e){throw std::runtime_error(stage+": "+e.what());}
}
void Client::begin_pairing(){
    require(!pending&&!authenticated,"invalid pair setup state");seed=random_bytes(32);
    auto m2=exchange(FrameType::PairSetupStart,{{0,{0}},{6,{1}}},{{"_pwTy",1}},2);
    salt=field(m2,2);server_key=field(m2,3);pending=true;
    trace("Pair Setup M2 received; waiting for PIN on television");
}
Credentials Client::finish_pairing(const std::string& pin,const std::string& name){
    require(pending,"pairing not started");pending=false;
    auto c=finish_hap_setup(seed,salt,server_key,pin,name,[this](Tlv t,uint8_t expected){
        return exchange(FrameType::PairSetupNext,std::move(t),{{"_pwTy",1}},expected);
    },[this](const std::string& s){trace(s);});
    OPENSSL_cleanse(seed.data(),seed.size());seed.clear();
    return c;
}
Credentials finish_hap_setup(const Bytes& seed,const Bytes& salt,const Bytes& server_key,
                            const std::string& pin,const std::string& name,
                            const HapExchange& exchange,const HapTrace& trace){
    if(trace)trace("Calculating SRP proof");
    auto r=srp(seed,salt,server_key,pin);
    auto m4=exchange({{6,{3}},{3,r.A},{4,r.M1}},4);
    equal(field(m4,4),r.M2,"SRP server proof mismatch");
    if(trace)trace("SRP server proof verified");
    auto k=hkdf("Pair-Setup-Encrypt-Salt","Pair-Setup-Encrypt-Info",r.K);
    auto id=ascii(random_uuid()),pk=public_key(seed,true);
    auto x=hkdf("Pair-Setup-Controller-Sign-Salt","Pair-Setup-Controller-Sign-Info",r.K);
    auto inner=tlv_pack({{1,id},{3,pk},{10,sign(seed,cat({x,id,pk}))},{17,pack(Value::Map{{"name",name}})}});
    auto m6=exchange({{6,{5}},{5,seal(k,named_nonce("PS-Msg05"),inner)}},6);
    auto peer=tlv_unpack(open(k,named_nonce("PS-Msg06"),field(m6,5)));
    auto peerid=field(peer,1),peerkey=field(peer,3);
    x=hkdf("Pair-Setup-Accessory-Sign-Salt","Pair-Setup-Accessory-Sign-Info",r.K);
    require(verify(peerkey,cat({x,peerid,peerkey}),field(peer,10)),"device signature invalid");
    if(trace)trace("Pair Setup M6 device signature verified");
    Credentials c{peerkey,seed,peerid,id};c.validate();return c;
}
void Client::authenticate(const Credentials& c){
    c.validate();require(!authenticated&&!pending,"invalid authentication state");
    auto shared=verify_hap(c,[this](Tlv t,uint8_t expected){
        if(expected==2)return exchange(FrameType::PairVerifyStart,std::move(t),{{"_auTy",4}},expected);
        return exchange(FrameType::PairVerifyNext,std::move(t),{},expected);
    },[this](const std::string& s){trace(s);});
    txkey=hkdf("","ClientEncrypt-main",shared);rxkey=hkdf("","ServerEncrypt-main",shared);authenticated=true;
    trace("Pair Verify complete; encrypted session enabled");
}
Bytes verify_hap(const Credentials& c,const HapExchange& exchange,const HapTrace& trace){
    c.validate();
    auto sk=random_bytes(32),pk=public_key(sk,false);
    auto m2=exchange({{6,{1}},{3,pk}},2);
    auto peer=field(m2,3),shared=shared_secret(sk,peer);
    auto k=hkdf("Pair-Verify-Encrypt-Salt","Pair-Verify-Encrypt-Info",shared);
    auto inner=tlv_unpack(open(k,named_nonce("PV-Msg02"),field(m2,5)));
    const auto& peer_id=field(inner,1);
    if(peer_id.size()!=c.device_id.size()||CRYPTO_memcmp(peer_id.data(),c.device_id.data(),peer_id.size())!=0){
        if(trace)trace("Pair Verify: peer identifier differs from saved pairing");
        throw DeviceIdentityMismatch();
    }
    if(!verify(c.device_key,cat({peer,c.device_id,pk}),field(inner,10)))throw HapPeerSignatureMismatch();
    auto reply=tlv_pack({{1,c.client_id},{10,sign(c.client_seed,cat({pk,c.client_id,peer}))}});
    exchange({{6,{3}},{5,seal(k,named_nonce("PV-Msg03"),reply)}},4);
    return shared;
}
std::optional<Value> Client::receive_response(){
    auto r=receive();
    if(r.first==FrameType::NoOp)return {};
    require(r.first==FrameType::Encrypted||r.first==FrameType::Unencrypted||r.first==FrameType::Plain,"unexpected response frame");
    auto v=unpack(r.second);
    auto type=v.find("_t");
    if(type&&std::holds_alternative<uint64_t>(type->data)&&std::get<uint64_t>(type->data)==3)return v;
    dispatch(v);
    return {};
}
Value Client::request(const std::string& id,Value::Map content){
    require(authenticated,"not authenticated");auto n=xid++;
    if(id!="_hidC")trace(id+": sending");
    try{
    send(FrameType::Encrypted,pack(request_message(id,n,std::move(content))));
    for(unsigned i=0;i<256;++i){
        auto response=receive_response();
        if(!response||number(*response,"_x")!=n)continue;
        if(response->find("_em"))throw Rejected(id+": "+remote_error(*response));
        if(id!="_hidC")trace(id+": accepted");
        return std::move(*response);
    }
    throw std::runtime_error("no matching Companion response");
    }catch(const Rejected&){throw;}catch(const std::exception& e){throw std::runtime_error(id+": "+e.what());}
}
void Client::start_remote(const Credentials& c,const std::string& name,bool register_tvrc){
    auto stable=hex(sha512(c.client_id));stable.resize(12);
    std::string pubid;for(size_t i=0;i<12;i+=2){if(i)pubid+=':';pubid+=stable.substr(i,2);}
    request("_systemInfo",{{"_bf",0},{"_cf",512},{"_clFl",128},{"_i",stable},{"_idsID",std::string(c.client_id.begin(),c.client_id.end())},{"_pubID",pubid},{"_sf",256},{"_sv","170.18"},{"model","iPhone14,3"},{"name",name}});
    request("_touchStart",{{"_height",1000.0},{"_tFl",0},{"_width",1000.0}});
    auto b=random_bytes(4);uint64_t sid=0;for(auto v:b)sid=(sid<<8)|v;
    request("_sessionStart",{{"_srvT","com.apple.tvremoteservices"},{"_sid",sid}});
    // Upstream clients register with tvremoted after opening the base session.
    // Only explicit server rejections are safe to ignore; transport errors
    // invalidate the connection and must not be swallowed.
    if(register_tvrc){
        try{request("TVRCSessionStart",{{"ProtocolVersionKey","1.2"}});}
        catch(const Rejected& e){trace(std::string("Optional TVRCSessionStart: ")+e.what());}
    }
}
void Client::press(Button b){
    require(authenticated,"not authenticated");
    const auto down=xid++,up=xid++;
    auto packet=[&](uint64_t id,int state){
        return encode_frame(FrameType::Encrypted,pack(request_message("_hidC",id,{{"_hBtS",state},{"_hidC",int(b)}})));
    };
    // Let the TV see the release immediately, even if the button-down reply is slow.
    auto frames=packet(down,1);
    const auto release=packet(up,2);
    frames.insert(frames.end(),release.begin(),release.end());
    io.write(frames);

    bool waiting_down=true,waiting_up=true;
    std::string rejected;
    for(unsigned i=0;i<256&&(waiting_down||waiting_up);++i){
        const auto response=receive_response();
        if(!response)continue;
        const auto id=number(*response,"_x");
        if(id==down&&waiting_down)waiting_down=false;
        else if(id==up&&waiting_up)waiting_up=false;
        else continue;
        if(rejected.empty()&&response->find("_em"))rejected=remote_error(*response);
    }
    require(!waiting_down&&!waiting_up,"missing Companion button response");
    if(!rejected.empty())throw Rejected("_hidC: "+rejected);
}
void Client::heartbeat(){require(authenticated,"not authenticated");send(FrameType::NoOp,{});}
void Client::dispatch(const Value& v){
    auto type=v.find("_t");auto t=type?std::get_if<uint64_t>(&type->data):nullptr;
    if(t&&*t==1&&unsolicited)unsolicited(v);
}
void Client::poll_event(){
    require(authenticated,"not authenticated");
    auto r=receive();if(r.first==FrameType::NoOp)return;
    require(r.first==FrameType::Encrypted||r.first==FrameType::Unencrypted||r.first==FrameType::Plain,"unexpected idle frame");
    dispatch(unpack(r.second));
}
void Client::subscribe_media(){event("_interest",{{"_regEvents",Value::Array{"_iMC"}}});}
void Client::media_command(unsigned cmd){
    require(cmd>=1&&cmd<=4,"unsupported media command");
    request("_mcc",{{"_mcc",uint64_t(cmd)}});
}
MediaCapabilities parse_media_capabilities(const Value& v){
    auto id=v.find("_i"),c=v.find("_c");
    auto name=id?std::get_if<std::string>(&id->data):nullptr;
    if(!name||*name!="_iMC"||!c)return {};
    auto f=c->find("_mcF");auto n=f?std::get_if<uint64_t>(&f->data):nullptr;
    return n?MediaCapabilities{true,*n}:MediaCapabilities{};
}
std::string app_brand_slug(const LaunchableApp& a){
    // Display-name fallback is cosmetic only; launch always uses the TV's actual bundle ID.
    std::string n=a.name;for(auto& c:n)if(c>='A'&&c<='Z')c=char(c+32);
    const std::pair<const char*,const char*> names[]={{"netflix","netflix"},{"youtube","youtube"},{"plex","plex"},{"apple tv","appletv"},{"tv","appletv"},{"spotify","spotify"},{"twitch","twitch"},{"prime video","primevideo"},{"amazon prime video","primevideo"},{"max","max"},{"hbo max","max"},{"paramount+","paramountplus"},{"crunchyroll","crunchyroll"}};
    for(auto& pair:names)if(n==pair.first)return pair.second;
    return {};
}
std::vector<LaunchableApp> parse_launchable_apps(const Value& response){
    std::vector<LaunchableApp> apps;
    auto content=response.find("_c");
    if(!content)return apps;
    auto map=std::get_if<Value::Map>(&content->data);
    if(!map)return apps;
    for(auto& entry:*map){
        auto name=std::get_if<std::string>(&entry.second.data);
        if(!name||entry.first.empty()||entry.first.size()>256||name->empty()||name->size()>256)continue;
        if(std::none_of(apps.begin(),apps.end(),[&](const LaunchableApp& a){return a.bundle==entry.first;}))apps.push_back({*name,entry.first});
        if(apps.size()>=256)break;
    }
    auto rank=[](const std::string& name){
        std::string s=name;for(auto& c:s)if(c>='A'&&c<='Z')c=char(c+32);
        const char* preferred[]={"netflix","youtube","apple tv","disney+","prime video","hulu","max","plex"};
        for(int i=0;i<8;++i)if(s==preferred[i])return i;
        return 8;
    };
    std::stable_sort(apps.begin(),apps.end(),[&](const LaunchableApp& a,const LaunchableApp& b){
        int x=rank(a.name),y=rank(b.name);return x!=y?x<y:a.name<b.name;
    });
    return apps;
}
std::vector<LaunchableApp> Client::list_apps(){return parse_launchable_apps(request("FetchLaunchableApplicationsEvent"));}
void Client::launch_app(const std::string& bundle){
    require(!bundle.empty()&&bundle.size()<=256,"invalid application identifier");
    request("_launchApp",{{"_bundleID",bundle}});
}
void Client::event(const std::string& id,Value::Map content){
    require(authenticated,"not authenticated");
    send(FrameType::Encrypted,pack(Value::Map{{"_i",id},{"_t",1},{"_c",std::move(content)},{"_x",xid++}}));
}
void Client::touch(int x,int y,int phase,uint64_t micros){
    if(!touch_base||micros<touch_base)touch_base=micros;
    event("_hidT",{{"_ns",uint64_t((micros-touch_base)*1000)},{"_tFg",1},{"_cx",std::clamp(x,0,1000)},{"_cy",std::clamp(y,0,1000)},{"_tPh",phase}});
}
bool Client::type_text(const std::u16string& text){
    if(text.empty())return false;
    // Restart RTI to avoid sending text to a stale focused-field session.
    try{request("_tiStop");}catch(const RequestRejected&){}
    auto response=request("_tiStart");auto c=response.find("_c");
    auto archive=c?c->find("_tiD"):nullptr;
    if(!archive)return false;
    auto bytes=std::get_if<Bytes>(&archive->data);if(!bytes||bytes->empty())return false;
    Bytes uuid;
    try{uuid=rti_session_uuid(*bytes);}catch(const std::exception&){throw RequestRejected("Unsupported text-input session");}
    event("_tiC",{{"_tiV",1},{"_tiD",rti_insert_text(uuid,text)}});
    return true;
}
}
