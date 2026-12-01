// AirPlay 2 media tunnel follows pyatv (MIT) and AppleTV-Remote (Apache-2.0).
#include "atv/airplay.hpp"
#include "atv/crypto.hpp"
#include "atv/plist.hpp"
#include "hap.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <openssl/crypto.h>
#include <sstream>

namespace atv {
namespace {
constexpr size_t max_packet=2*1024*1024;
constexpr size_t max_buffer=max_packet+16384;
constexpr size_t send_block_size=1024;
constexpr size_t frame_overhead=2+16;
void need(bool ok,const char* message){if(!ok)throw std::runtime_error(message);}
void append(Bytes& to,const Bytes& from){to.insert(to.end(),from.begin(),from.end());}
void append_be(Bytes& to,uint64_t n,unsigned width){while(width)to.push_back(uint8_t(n>>(--width*8)));}
uint64_t read_be(const Bytes& b,size_t offset,unsigned width){
    uint64_t value=0;
    for(unsigned i=0;i<width;++i)value=(value<<8)|b[offset+i];
    return value;
}
Bytes hap_nonce(uint64_t counter){
    Bytes n(12,0);
    for(unsigned i=0;i<8;++i)n[4+i]=uint8_t(counter>>(8*i));
    return n;
}
void varint(Bytes& b,uint64_t n){
    while(n>=128){b.push_back(uint8_t(n)|0x80);n>>=7;}
    b.push_back(uint8_t(n));
}
size_t read_message_size(const Bytes& b,size_t& i){
    size_t length=0;
    for(unsigned j=0;j<4;++j){
        need(i<b.size(),"Truncated MRP length");
        const auto byte=b[i++];length|=size_t(byte&0x7f)<<(7*j);
        if(!(byte&0x80))return length;
    }
    throw std::runtime_error("Invalid MRP length");
}
struct Channel {
    std::unique_ptr<AirPlaySocket> socket;
    Bytes input_key,output_key,pending,plain;
    uint64_t tx=0,rx=0;
    void enable(const Bytes& secret,const std::string& salt,const char* out,const char* in){
        need(plain.empty()&&pending.empty()&&input_key.empty(),"Unexpected AirPlay encryption upgrade");
        output_key=hkdf(salt,out,secret);input_key=hkdf(salt,in,secret);
    }
    void send(const Bytes& body){
        if(output_key.empty()){socket->write(body);return;}
        Bytes frames;
        frames.reserve(body.size()+frame_overhead*(1+body.size()/send_block_size));
        for(size_t offset=0;offset<body.size();){
            const size_t size=std::min(send_block_size,body.size()-offset);
            Bytes length{uint8_t(size),uint8_t(size>>8)};
            need(tx!=UINT64_MAX,"AirPlay nonce exhausted");
            append(frames,length);
            append(frames,seal(output_key,hap_nonce(tx++),Bytes(body.begin()+offset,body.begin()+offset+size),length));
            offset+=size;
        }
        socket->write(frames);
    }
    void pump(const char* channel){
        auto bytes=socket->read_available();
        if(bytes.empty())return;
        if(input_key.empty()){
            need(bytes.size()<=max_buffer-plain.size(),"AirPlay input too large");
            append(plain,bytes);return;
        }
        need(bytes.size()<=max_buffer-pending.size(),"AirPlay encrypted input too large");
        append(pending,bytes);
        size_t offset=0;
        while(pending.size()-offset>=2){
            // AirPlay receivers can use the full 16-bit length on incoming frames.
            const size_t size=pending[offset]|(size_t(pending[offset+1])<<8);
            const size_t frame_size=size+frame_overhead;
            if(pending.size()-offset<frame_size)break;
            need(size<=max_buffer-plain.size(),"AirPlay input too large");
            need(rx!=UINT64_MAX,"AirPlay nonce exhausted");
            Bytes length{pending[offset],pending[offset+1]};
            const auto begin=pending.begin()+offset+2;
            try{
                append(plain,open(input_key,hap_nonce(rx),Bytes(begin,pending.begin()+offset+frame_size),length));
            }catch(const std::runtime_error& error){
                throw std::runtime_error("AirPlay "+std::string(channel)+" block ("+std::to_string(size)+" bytes): "+error.what());
            }
            ++rx;
            offset+=frame_size;
        }
        if(offset)pending.erase(pending.begin(),pending.begin()+offset);
    }
    void consume(size_t size){plain.erase(plain.begin(),plain.begin()+size);}
};
struct Headers {
    std::string line,cseq;
    size_t header_size=0,content_length=0;
};
std::optional<Headers> headers(const Bytes& bytes){
    constexpr size_t limit=8192;
    constexpr std::array<uint8_t,4> end_headers{{13,10,13,10}};
    const auto end=bytes.begin()+std::min(bytes.size(),limit);
    const auto last=std::search(bytes.begin(),end,end_headers.begin(),end_headers.end());
    if(last==end){
        need(bytes.size()<limit,"AirPlay header too large");return {};
    }
    Headers h;
    h.header_size=size_t(last-bytes.begin())+4;
    std::istringstream lines(std::string(bytes.begin(),last));
    need(bool(std::getline(lines,h.line)),"Missing AirPlay header");
    bool has_length=false;
    for(std::string line;std::getline(lines,line);){
        const auto colon=line.find(':');
        if(colon==std::string::npos)continue;
        auto name=line.substr(0,colon);
        for(auto& c:name)c=char(std::tolower(static_cast<unsigned char>(c)));
        const auto first=line.find_first_not_of(" \t\r",colon+1);
        if(first==std::string::npos)continue;
        const auto value=line.substr(first,line.find_last_not_of(" \t\r")-first+1);
        if(name=="content-length"){
            const auto r=std::from_chars(value.data(),value.data()+value.size(),h.content_length);
            need(!has_length&&r.ec==std::errc()&&r.ptr==value.data()+value.size()&&h.content_length<=max_packet,"Invalid AirPlay content length");
            has_length=true;
        }else if(name=="cseq"){
            need(value.size()<=16&&std::all_of(value.begin(),value.end(),[](char c){return c>='0'&&c<='9';}),"Invalid AirPlay CSeq");
            h.cseq=value;
        }
    }
    if(h.content_length>bytes.size()-h.header_size)return {};
    return h;
}
Bytes data_frame(bool reply,uint64_t seq,const Bytes& payload){
    Bytes b;append_be(b,32+payload.size(),4);append(b,ascii(reply?"rply":"sync"));
    b.insert(b.end(),8,0);
    if(reply)b.insert(b.end(),4,0);else append(b,ascii("comm"));
    append_be(b,seq,8);b.insert(b.end(),4,0);append(b,payload);return b;
}
const Value* child(const Value* value,const char* key){return value?value->find(key):nullptr;}
uint16_t port(const Value* value,const char* key){
    const auto field=child(value,key);
    const auto n=field?std::get_if<uint64_t>(&field->data):nullptr;
    need(n&&*n>0&&*n<=65535,"Missing AirPlay channel port");
    return uint16_t(*n);
}
}

struct AirPlayMedia::Session {
    uint16_t control_port;
    Connect connect;
    Clock clock;
    std::function<void()> idle;
    Trace trace;
    Channel control,events,data;
    Bytes setup_seed,setup_salt,setup_public,secret;
    std::string identifier=hex(random_bytes(8));
    std::string active_remote=std::to_string(read_be(random_bytes(4),0,4));
    std::string uri;
    uint64_t cseq=0,seq=(uint64_t(1)<<32)+read_be(random_bytes(4),0,4),handshake_at=0,feedback_at=0;
    MediaTracker tracker;
    bool subscribed=false;
    void subscription_update(){
        send_mrp(mrp_connection_state());send_mrp(mrp_updates_config());
        subscribed=true;
        if(trace)trace("Subscribed to Now Playing metadata and artwork updates");
    }

    Session(uint16_t p,Connect connect,Clock clock,std::function<void()> idle,Trace trace)
        :control_port(p),connect(std::move(connect)),clock(std::move(clock)),idle(std::move(idle)),trace(std::move(trace)){}
    ~Session(){
        if(!setup_seed.empty())OPENSSL_cleanse(setup_seed.data(),setup_seed.size());
        if(!secret.empty())OPENSSL_cleanse(secret.data(),secret.size());
    }
    void open_control(){
        control={};
        control.socket=connect(control_port);
        uri="rtsp://"+control.socket->local_address()+"/"+active_remote;
        cseq=0;
    }
    void event_pump(){
        if(!events.socket)return;
        events.pump("event");
        for(int i=0;i<16;++i){
            const auto h=headers(events.plain);
            if(!h)return;
            events.consume(h->header_size+h->content_length);
            std::string reply="RTSP/1.0 200 OK\r\nContent-Length: 0\r\nAudio-Latency: 0\r\n";
            if(!h->cseq.empty())reply+="CSeq: "+h->cseq+"\r\n";
            events.send(ascii(reply+"\r\n"));
        }
    }
    Bytes exchange(const char* method,const std::string& target,const Bytes& body={},
                   const char* content_type="",bool pairing=false){
        const bool post=std::string(method)=="POST";
        const auto request_sequence=std::to_string(cseq++);
        std::string head=std::string(method)+" "+target+(post?" HTTP/1.1":" RTSP/1.0")+"\r\n";
        head+="CSeq: "+request_sequence+"\r\nDACP-ID: "+identifier+"\r\nClient-Instance: "+identifier+
              "\r\nActive-Remote: "+active_remote+"\r\nConnection: keep-alive\r\n";
        head+=pairing?"User-Agent: AirPlay/320.20\r\nX-Apple-HKP: 3\r\n":"User-Agent: AirPlay/550.10\r\n";
        if(*content_type)head+=std::string("Content-Type: ")+content_type+"\r\n";
        head+="Content-Length: "+std::to_string(body.size())+"\r\n\r\n";
        auto wire=ascii(head);append(wire,body);control.send(wire);
        const auto deadline=clock()+5000000;
        while(clock()<deadline){
            event_pump();
            control.pump("control");
            if(auto h=headers(control.plain)){
                std::istringstream status(h->line);
                std::string version;int code=0;
                need(bool(status>>version>>code)&&(version=="HTTP/1.1"||version=="RTSP/1.0"||version=="HTTP/1.0"),"Invalid AirPlay response");
                need(h->cseq.empty()||h->cseq==request_sequence,"Unexpected AirPlay response sequence");
                const auto begin=control.plain.begin()+h->header_size;
                Bytes response(begin,begin+h->content_length);
                control.consume(h->header_size+h->content_length);
                if(code==100)continue;
                if(code<200||code>=300){
                    const auto message="AirPlay "+std::string(method)+" returned "+std::to_string(code);
                    if(target=="/pair-verify"&&(code==401||code==403||code==470))throw AirPlayPairingRequired(message);
                    throw RequestRejected(message);
                }
                return response;
            }
            idle();
        }
        throw std::runtime_error("AirPlay response timed out");
    }
    Tlv pair(const char* path,Tlv fields,uint8_t expected){
        if(trace)trace(std::string(path)+" expecting M"+std::to_string(expected));
        auto t=tlv_unpack(exchange("POST",path,tlv_pack(fields),"application/octet-stream",true));
        const auto error=t.find(7);
        if(std::string(path)=="/pair-verify"&&error!=t.end()&&error->second==Bytes{2})
            throw AirPlayPairingRequired("AirPlay rejected the saved pairing");
        check_hap_response(t,expected);return t;
    }
    Value setup(const Value& body){
        return read_binary_plist(exchange("SETUP",uri,write_binary_plist(body),"application/x-apple-binary-plist"));
    }
    void send_mrp(const Bytes& message){
        Bytes framed;varint(framed,message.size());append(framed,message);
        auto payload=write_binary_plist(Value::Map{{"params",Value::Map{{"data",std::move(framed)}}}});
        data.send(data_frame(false,seq++,payload));
    }
    bool data_pump(){
        data.pump("data");
        bool changed=false;
        for(unsigned i=0;i<32&&data.plain.size()>=32;++i){
            const size_t size=size_t(read_be(data.plain,0,4));
            need(size>=32&&size<=max_packet,"Invalid AirPlay data frame size");
            if(data.plain.size()<size)break;
            const bool sync=std::equal(data.plain.begin()+4,data.plain.begin()+8,"sync");
            const auto incoming=read_be(data.plain,20,8);
            Bytes payload(data.plain.begin()+32,data.plain.begin()+size);
            data.consume(size);
            if(sync)data.send(data_frame(true,incoming,{}));
            if(payload.empty())continue;
            try{
                const auto plist=read_binary_plist(payload);
                const auto prop=child(plist.find("params"),"data");
                const auto messages=prop?std::get_if<Bytes>(&prop->data):nullptr;
                if(!messages||messages->empty())continue;
                if(messages->front()==8){
                    changed=tracker.receive(*messages,clock())||changed;
                    continue;
                }
                for(size_t pos=0;pos<messages->size();){
                    const auto length=read_message_size(*messages,pos);
                    if(!length||length>messages->size()-pos)break;
                    auto start=messages->begin()+pos;
                    changed=tracker.receive(Bytes(start,start+length),clock())||changed;
                    pos+=length;
                }
            }catch(const std::runtime_error&){
                // Unknown payloads can share the tunnel with playback updates.
            }
        }
        return changed;
    }
};
AirPlayMedia::AirPlayMedia(uint16_t p,Connect connect,Clock clock,std::function<void()> idle,Trace trace)
    :session(std::make_unique<Session>(p,std::move(connect),std::move(clock),std::move(idle),std::move(trace))){}
AirPlayMedia::~AirPlayMedia()=default;
void AirPlayMedia::begin_pairing(){
    auto& s=*session;s.open_control();
    s.exchange("POST","/pair-pin-start",{},"application/octet-stream",true);
    auto m2=s.pair("/pair-setup",{{0,{0}},{6,{1}}},2);
    s.setup_salt=m2.at(2);s.setup_public=m2.at(3);s.setup_seed=random_bytes(32);
}
Credentials AirPlayMedia::finish_pairing(const std::string& pin){
    auto& s=*session;
    need(!s.setup_seed.empty(),"AirPlay pairing has not started");
    auto c=finish_hap_setup(s.setup_seed,s.setup_salt,s.setup_public,pin,"Vita Remote",[&](Tlv t,uint8_t expected){
        return s.pair("/pair-setup",std::move(t),expected);
    },s.trace);
    OPENSSL_cleanse(s.setup_seed.data(),s.setup_seed.size());s.setup_seed.clear();
    s.control={};return c;
}
void AirPlayMedia::authenticate(const Credentials& c){
    auto& s=*session;s.open_control();
    try{
        s.secret=verify_hap(c,[&](Tlv t,uint8_t e){return s.pair("/pair-verify",std::move(t),e);},s.trace);
    }catch(const DeviceIdentityMismatch& error){
        throw AirPlayPairingRequired(error.what());
    }catch(const HapPeerSignatureMismatch& error){
        throw AirPlayPairingRequired(error.what());
    }
    s.control.enable(s.secret,"Control-Salt","Control-Write-Encryption-Key","Control-Read-Encryption-Key");
    if(s.trace)s.trace("AirPlay Pair Verify complete");
}
void AirPlayMedia::start(const Credentials& c){
    auto& s=*session;
    need(!s.secret.empty(),"AirPlay session is unauthenticated");
    auto mac=sha512(c.client_id);mac.resize(6);mac[0]=(mac[0]&0xfc)|2;
    const auto address=hex(mac);
    std::string mac_address;
    for(size_t i=0;i<address.size();i+=2){if(i)mac_address+=':';mac_address+=address.substr(i,2);}
    if(s.trace)s.trace("Opening AirPlay event channel");
    const auto event=s.setup(Value::Map{
        {"isRemoteControlOnly",true},{"osName","iPhone OS"},{"sourceVersion","550.10"},{"timingProtocol","None"},
        {"model","iPhone14,3"},{"deviceID",mac_address},{"osVersion","16.7.2"},{"osBuildVersion","20H19"},
        {"macAddress",mac_address},{"sessionUUID",random_uuid()},{"name","Vita Remote"}
    });
    s.events.socket=s.connect(port(&event,"eventPort"));
    s.events.enable(s.secret,"Events-Salt","Events-Read-Encryption-Key","Events-Write-Encryption-Key");
    s.exchange("RECORD",s.uri);
    const auto seed=read_be(random_bytes(8),0,8)&0x7fffffffffffffffULL;
    if(s.trace)s.trace("Opening AirPlay media channel");
    const auto response=s.setup(Value::Map{{"streams",Value::Array{Value::Map{
        {"controlType",2},{"channelID",random_uuid()},{"seed",uint64_t(seed)},{"clientUUID",random_uuid()},
        {"type",130},{"wantsDedicatedSocket",true},{"clientTypeUUID","1910A70F-DBC0-4242-AF95-115DB30604E1"}
    }}}});
    const auto prop=response.find("streams");
    const auto streams=prop?std::get_if<Value::Array>(&prop->data):nullptr;
    need(streams&&!streams->empty(),"Missing AirPlay data stream");
    s.data.socket=s.connect(port(&streams->front(),"dataPort"));
    s.data.enable(s.secret,"DataStream-Salt"+std::to_string(seed),"DataStream-Output-Encryption-Key","DataStream-Input-Encryption-Key");
    s.send_mrp(mrp_device_info(std::string(c.client_id.begin(),c.client_id.end())));
    s.handshake_at=s.clock()+300000;s.feedback_at=s.clock()+2000000;
}
bool AirPlayMedia::poll(){
    auto& s=*session;
    s.event_pump();
    const bool changed=s.data_pump();
    const auto now=s.clock();
    if(!s.subscribed&&now>=s.handshake_at){
        s.subscription_update();
    }
    if(s.subscribed){
        auto request=s.tracker.request_artwork(now);
        if(!request.empty())s.send_mrp(request);
    }
    if(now>=s.feedback_at){
        s.exchange("POST","/feedback");s.feedback_at=s.clock()+2000000;
    }
    return changed;
}
const MediaSnapshot* AirPlayMedia::current()const{return session->tracker.current();}
}
