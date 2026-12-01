#include "atv/airplay.hpp"
#include "atv/crypto.hpp"
#include "atv/plist.hpp"
#include <algorithm>
#include <cstring>
#include <iostream>
#include <openssl/bn.h>
#include <sstream>

using namespace atv;
namespace {
void check(bool ok,const char* reason){if(!ok)throw std::runtime_error(reason);}
void append(Bytes& to,const Bytes& from){to.insert(to.end(),from.begin(),from.end());}
Bytes concat(std::initializer_list<Bytes> parts){
    Bytes out;for(const auto& part:parts)append(out,part);
    return out;
}
using Number=std::unique_ptr<BIGNUM,decltype(&BN_free)>;
Number number(BIGNUM* value=BN_new()){
    check(value,"test SRP allocation");
    return Number(value,BN_free);
}
Number number(const Bytes& value){return number(BN_bin2bn(value.data(),int(value.size()),nullptr));}
Bytes octets(const Number& n,size_t width=0){
    const auto size=size_t(BN_num_bytes(n.get()));
    Bytes result(std::max(size,width));
    BN_bn2bin(n.get(),result.data()+result.size()-size);
    return result;
}
struct SrpReceiver {
    const Bytes salt=Bytes(16,3);
    const Number n=number(BN_get_rfc3526_prime_3072(nullptr)),g=number(),b=number();
    const Number verifier=number(),public_key=number();
    std::unique_ptr<BN_CTX,decltype(&BN_CTX_free)> ctx{BN_CTX_new(),BN_CTX_free};
    Bytes session_key;

    SrpReceiver(){
        check(ctx&&BN_set_word(g.get(),5)&&BN_set_word(b.get(),829101),"test SRP parameters");
        auto x=number(sha512(concat({salt,sha512(ascii("Pair-Setup:0427"))})));
        auto k=number(sha512(concat({octets(n),octets(g,384)})));
        auto gb=number(),kv=number();
        check(BN_mod_exp(verifier.get(),g.get(),x.get(),n.get(),ctx.get())&&
              BN_mod_exp(gb.get(),g.get(),b.get(),n.get(),ctx.get())&&
              BN_mod_mul(kv.get(),k.get(),verifier.get(),n.get(),ctx.get())&&
              BN_mod_add(public_key.get(),kv.get(),gb.get(),n.get(),ctx.get()),"test SRP challenge");
    }
    Tlv challenge(){
        session_key.clear();
        return {{6,{2}},{2,salt},{3,octets(public_key)}};
    }
    Tlv verify_proof(const Tlv& message){
        const auto a=number(message.at(3));
        auto u=number(sha512(concat({octets(a,384),octets(public_key,384)})));
        auto base=number(),secret=number();
        check(BN_mod_exp(base.get(),verifier.get(),u.get(),n.get(),ctx.get())&&
              BN_mod_mul(base.get(),base.get(),a.get(),n.get(),ctx.get())&&
              BN_mod_exp(secret.get(),base.get(),b.get(),n.get(),ctx.get()),"test SRP session key");
        const auto key=sha512(octets(secret));
        auto hash=sha512(octets(n));
        const auto generator_hash=sha512(octets(g));
        for(size_t i=0;i<hash.size();++i)hash[i]^=generator_hash[i];
        const auto proof=sha512(concat({hash,sha512(ascii("Pair-Setup")),salt,octets(a),octets(public_key),key}));
        if(proof!=message.at(4))return {{6,{4}},{7,{2}}};
        session_key=key;
        return {{6,{4}},{4,sha512(concat({octets(a),proof,key}))}};
    }
};
void varint(Bytes& to,size_t value){
    for(;value>=128;value>>=7)to.push_back(uint8_t(value)|0x80);
    to.push_back(uint8_t(value));
}
void field(Bytes& to,unsigned number,const Bytes& value){
    varint(to,number*8+2);varint(to,value.size());append(to,value);
}
Bytes envelope(unsigned type,unsigned extension,const Bytes& payload,const std::string& id={}){
    Bytes out{8,uint8_t(type)};
    if(!id.empty())field(out,2,ascii(id));
    field(out,extension,payload);return out;
}
void real(Bytes& to,unsigned tag,double value){
    varint(to,tag*8+1);
    uint64_t bits;std::memcpy(&bits,&value,8);
    for(unsigned i=0;i<8;++i)to.push_back(uint8_t(bits>>(i*8)));
}
Bytes path(const char* bundle,const char* player){
    Bytes c,p,out;
    field(c,2,ascii(bundle));field(c,7,ascii("Test Player"));
    field(p,1,ascii(player));field(out,2,c);field(out,3,p);
    return out;
}
Bytes active_player(const char* bundle,const char* player){
    Bytes p;field(p,1,path(bundle,player));return envelope(47,51,p);
}
Bytes active_client(const char* bundle){
    Bytes c,p;field(c,2,ascii(bundle));field(p,1,c);return envelope(46,50,p);
}
Bytes item_update(const char* bundle,const char* player,const char* item,const char* title){
    Bytes c,m,p;field(c,1,ascii(item));field(m,1,ascii(title));field(c,2,m);
    field(p,1,c);field(p,2,path(bundle,player));return envelope(56,60,p);
}
Bytes state(const char* bundle,const char* player,const char* id,const char* title,
            bool timing=true,const Bytes& artwork={},const std::string& request_id={}){
    Bytes item,meta,s{48,1};
    field(item,1,ascii(id));field(meta,1,ascii(title));field(meta,7,ascii("Artist"));
    if(timing){real(meta,14,100);real(meta,35,25);}
    field(item,2,meta);
    if(!artwork.empty())field(item,3,artwork);
    Bytes queue{8,0};
    field(queue,2,item);field(s,3,queue);field(s,9,path(bundle,player));
    return envelope(4,9,s,request_id);
}
Bytes map_data(const Bytes& mrp){
    Bytes data;varint(data,mrp.size());append(data,mrp);
    return write_binary_plist(Value::Map{{"params",Value::Map{{"data",std::move(data)}}}});
}
Bytes nonce(uint64_t counter){
    Bytes n{0,0,0,0};
    for(unsigned i=0;i<8;++i){n.push_back(uint8_t(counter));counter>>=8;}
    return n;
}
struct FakeSocket : AirPlaySocket {
    std::function<void(const Bytes&)> write_handler;
    Bytes pending,in_key,out_key;
    uint64_t send_count=0,receive_count=0;
    void write(const Bytes& wire) override{
        Bytes plain;
        if(in_key.empty())plain=wire;
        else{
            for(size_t offset=0;offset<wire.size();){
                check(wire.size()-offset>=18,"short HAP request");
                Bytes aad{wire[offset],wire[offset+1]};
                const size_t n=aad[0]+256u*aad[1];
                check(n>0&&n<=1024&&n+18<=wire.size()-offset,"invalid HAP request length");
                append(plain,open(in_key,nonce(receive_count++),Bytes(wire.begin()+offset+2,wire.begin()+offset+n+18),aad));
                offset+=n+18;
            }
        }
        write_handler(plain);
    }
    void push_frame(const Bytes& plain){
        check(!out_key.empty()&&plain.size()<=65535,"invalid mock AirPlay frame");
        Bytes length{uint8_t(plain.size()),uint8_t(plain.size()>>8)};
        append(pending,length);
        append(pending,seal(out_key,nonce(send_count++),plain,length));
    }
    void push(const Bytes& plain,size_t frame_size=1024){
        if(out_key.empty()){append(pending,plain);return;}
        for(size_t offset=0;offset<plain.size();){
            const auto size=std::min(frame_size,plain.size()-offset);
            push_frame(Bytes(plain.begin()+offset,plain.begin()+offset+size));
            offset+=size;
        }
    }
    void keys(const Bytes& secret,const std::string& salt,const char* in,const char* out){
        in_key=hkdf(salt,in,secret);out_key=hkdf(salt,out,secret);
    }
    Bytes read_available() override{
        const auto end=pending.begin()+std::min<size_t>(43,pending.size());
        Bytes b(pending.begin(),end);pending.erase(pending.begin(),end);return b;
    }
    std::string local_address()const override{return "192.0.2.5";}
    Bytes read(size_t)override{throw std::logic_error("unexpected blocking read");}
};
struct Receiver {
    const Bytes device_seed=Bytes(32,7),verify_seed=Bytes(32,9);
    const Bytes device_id=ascii("receiver");
    Bytes client_id,client_public;
    SrpReceiver srp;
    FakeSocket* control=nullptr;
    FakeSocket* data=nullptr;
    Bytes shared,client_ephemeral;
    uint64_t data_seed=0,now=10000,sequence=10;
    std::string artwork_request;
    Bytes sent_art=Bytes(65535,42);
    unsigned setups=0,ack=0,feedback=0;
    bool received_event_reply=false,waiting_record=false,signed_in=false,device_info=false;
    bool pin_requested=false;
    uint8_t verify_error=0;
    std::string record_cseq;
    void reply(const std::string& cseq,const Bytes& body={},int status=200){
        auto h="RTSP/1.0 "+std::to_string(status)+" OK\r\nCSeq: "+cseq+
               "\r\nContent-Length: "+std::to_string(body.size())+"\r\n\r\n";
        control->push(concat({ascii(h),body}));
    }
    void push_mrp(const Bytes& message,size_t frame_size=1024){
        const auto payload=map_data(message);
        const auto size=32+payload.size();
        Bytes frame(32);
        frame[0]=uint8_t(size>>24);frame[1]=uint8_t(size>>16);frame[2]=uint8_t(size>>8);frame[3]=uint8_t(size);
        std::copy_n("sync",4,frame.begin()+4);
        frame[27]=uint8_t(sequence++);
        data->push(concat({frame,payload}),frame_size);
    }
    Tlv pair_setup(const Tlv& message){
        const auto& step=message.at(6);
        if(step==Bytes{1})return srp.challenge();
        if(step==Bytes{3})return srp.verify_proof(message);
        check(step==Bytes{5}&&!srp.session_key.empty(),"pair setup must prove the PIN first");
        const auto encryption=hkdf("Pair-Setup-Encrypt-Salt","Pair-Setup-Encrypt-Info",srp.session_key);
        const auto details=tlv_unpack(open(encryption,named_nonce("PS-Msg05"),message.at(5)));
        const auto controller=hkdf("Pair-Setup-Controller-Sign-Salt","Pair-Setup-Controller-Sign-Info",srp.session_key);
        client_id=details.at(1);client_public=details.at(3);
        check(verify(client_public,concat({controller,client_id,client_public}),details.at(10)),"invalid setup controller signature");
        const auto accessory=hkdf("Pair-Setup-Accessory-Sign-Salt","Pair-Setup-Accessory-Sign-Info",srp.session_key);
        const auto key=public_key(device_seed,true);
        const auto signature=sign(device_seed,concat({accessory,device_id,key}));
        const auto inner=tlv_pack({{1,device_id},{3,key},{10,signature}});
        return {{6,{6}},{5,seal(encryption,named_nonce("PS-Msg06"),inner)}};
    }
    void handle_control(const Bytes& plain){
        const std::string full(plain.begin(),plain.end());
        const auto end=full.find("\r\n\r\n");
        check(end!=std::string::npos,"invalid control message");
        std::istringstream stream(full.substr(0,end));
        std::string method,target;
        stream>>method>>target;
        std::string cseq;
        for(std::string line;std::getline(stream,line);)
            if(line.compare(0,6,"CSeq: ")==0)cseq=line.substr(6,line.find('\r')-6);
        Bytes body(plain.begin()+end+4,plain.end());
        if(target=="/pair-pin-start"){pin_requested=true;reply(cseq);return;}
        if(target=="/pair-setup"){
            check(pin_requested,"pair setup must request a PIN");
            reply(cseq,tlv_pack(pair_setup(tlv_unpack(body))));
            return;
        }
        if(target=="/pair-verify"){
            const auto t=tlv_unpack(body);
            if(verify_error){reply(cseq,tlv_pack({{6,{2}},{7,{verify_error}}}));return;}
            const auto device_ephemeral=public_key(verify_seed,false);
            if(t.at(6)==Bytes{1}){
                client_ephemeral=t.at(3);
                shared=shared_secret(verify_seed,client_ephemeral);
                const auto key=hkdf("Pair-Verify-Encrypt-Salt","Pair-Verify-Encrypt-Info",shared);
                const auto signature=sign(device_seed,concat({device_ephemeral,device_id,client_ephemeral}));
                const auto details=tlv_pack({{1,device_id},{10,signature}});
                reply(cseq,tlv_pack({{6,{2}},{3,device_ephemeral},{5,seal(key,named_nonce("PV-Msg02"),details)}}));
            }else{
                check(t.at(6)==Bytes{3},"missing controller proof");
                const auto key=hkdf("Pair-Verify-Encrypt-Salt","Pair-Verify-Encrypt-Info",shared);
                const auto details=tlv_unpack(open(key,named_nonce("PV-Msg03"),t.at(5)));
                if(details.at(1)!=client_id||!verify(client_public,
                    concat({client_ephemeral,client_id,device_ephemeral}),details.at(10))){
                    reply(cseq,tlv_pack({{6,{4}},{7,{2}}}));return;
                }
                reply(cseq,tlv_pack({{6,{4}}}));
                control->keys(shared,"Control-Salt","Control-Write-Encryption-Key","Control-Read-Encryption-Key");
                signed_in=true;
            }
            return;
        }
        check(signed_in,"unauthenticated control command");
        if(method=="SETUP"){
            ++setups;
            const auto plist=read_binary_plist(body);
            if(setups==1){
                check(plist.find("isRemoteControlOnly")&&std::get<bool>(plist.find("isRemoteControlOnly")->data),"remote control only");
                reply(cseq,write_binary_plist(Value::Map{{"eventPort",17001}}));
            }else{
                const auto& streams=std::get<Value::Array>(plist.find("streams")->data);
                const auto& stream=streams.at(0);
                data_seed=std::get<uint64_t>(stream.find("seed")->data);
                check(std::get<uint64_t>(stream.find("type")->data)==130,"MRP data stream");
                reply(cseq,write_binary_plist(Value::Map{{"streams",Value::Array{Value::Map{{"dataPort",17002}}}}}));
            }
        }else if(method=="RECORD"){
            if(received_event_reply)reply(cseq);
            else{waiting_record=true;record_cseq=cseq;}
        }else if(target=="/feedback"){++feedback;reply(cseq);}
        else throw std::runtime_error("unexpected control request");
    }
    void handle_data(const Bytes& wire){
        check(wire.size()>=32,"short data frame");
        if(std::equal(wire.begin()+4,wire.begin()+8,"rply")){++ack;return;}
        const auto body=read_binary_plist(Bytes(wire.begin()+32,wire.end()));
        const auto& data_bytes=std::get<Bytes>(body.find("params")->find("data")->data);
        size_t i=0;
        while(data_bytes.at(i++)&0x80){}
        check(data_bytes.at(i++)==8,"MRP message type tag missing");
        switch(data_bytes.at(i++)){
        case 15:device_info=true;break;
        case 38:check(device_info,"connection update needs device info");break;
        case 16:
            check(device_info,"subscription needs device info");
            push_mrp(state("tv.test.one","player","track-one","A title"));
            push_mrp(state("tv.test.other","default","background","Background"));
            push_mrp(active_player("tv.test.one","player"));
            break;
        case 32:{
            check(data_bytes.at(i++)==18,"artwork request needs correlation identifier");
            const auto len=data_bytes.at(i++);
            artwork_request=std::string(data_bytes.begin()+i,data_bytes.begin()+i+len);
            push_mrp(state("tv.test.one","player","track-one","A title",true,sent_art,artwork_request),65535);
            break;
        }
        default:throw std::runtime_error("unexpected MRP request");
        }
    }
    std::unique_ptr<AirPlaySocket> connect(uint16_t port){
        auto socket=std::make_unique<FakeSocket>();
        if(port==7000){
            control=socket.get();socket->write_handler=[this](const Bytes& b){handle_control(b);};
        }else if(port==17001){
            socket->keys(shared,"Events-Salt","Events-Read-Encryption-Key","Events-Write-Encryption-Key");
            socket->write_handler=[this](const Bytes& b){
                received_event_reply=std::string(b.begin(),b.end()).find("CSeq: 19")!=std::string::npos;
                if(waiting_record){reply(record_cseq);waiting_record=false;}
            };
            const auto body=write_binary_plist(Value::Map{{"type","updateInfo"},{"value",Bytes(1500,42)}});
            const auto header=ascii("POST /event RTSP/1.0\r\nCSeq: 19\r\nContent-Length: "+std::to_string(body.size())+"\r\n\r\n");
            const auto event=concat({header,body});
            // One event in a single large block, followed by an authenticated empty block.
            socket->push_frame(event);
            socket->push_frame({});
        }else{
            check(port==17002,"unexpected channel port");
            data=socket.get();
            data->keys(shared,"DataStream-Salt"+std::to_string(data_seed),
                       "DataStream-Output-Encryption-Key","DataStream-Input-Encryption-Key");
            data->write_handler=[this](const Bytes& b){handle_data(b);};
        }
        return socket;
    }
};
}
int main(){try{
    // Independent plistlib fixture with an eight-byte integer and a UTF-16 string.
    const auto plist=read_binary_plist(unhex(
        "62706c6973743030d3010203040a0b5773747265616d735672656d6f7465556c6162656ca105d2060708095864617461506f7274547365656411426a1300000001000000010964005400e9006c00e9080f171e24262b34393c45460000000000000101000000000000000c0000000000000000000000000000004f"));
    const auto& item=std::get<Value::Array>(plist.find("streams")->data).at(0);
    check(std::get<uint64_t>(item.find("dataPort")->data)==17002&&std::get<uint64_t>(item.find("seed")->data)==4294967297ULL&&
          std::get<bool>(plist.find("remote")->data)&&std::get<std::string>(plist.find("label")->data)=="T\xc3\xa9l\xc3\xa9",
          "independent AirPlay property list");
    const Bytes stored_seed(32,4);
    Receiver shared_pairing_tv;
    const Credentials remote_pairing{public_key(shared_pairing_tv.device_seed,true),stored_seed,
                                     shared_pairing_tv.device_id,ascii("remote")};
    shared_pairing_tv.client_id=remote_pairing.client_id;
    shared_pairing_tv.client_public=public_key(stored_seed,true);
    AirPlayMedia paired_client(7000,[&](auto port){return shared_pairing_tv.connect(port);},
                               [&]{return shared_pairing_tv.now;},[&]{shared_pairing_tv.now+=5000;});
    paired_client.authenticate(remote_pairing);
    check(shared_pairing_tv.signed_in&&!shared_pairing_tv.pin_requested,"accepted pairing requires no new PIN");

    Receiver tv;
    AirPlayMedia client(7000,[&](auto port){return tv.connect(port);},[&]{return tv.now;},[&]{tv.now+=5000;});
    bool rejected=false;
    try{client.authenticate(remote_pairing);}catch(const AirPlayPairingRequired&){rejected=true;}
    check(rejected&&!tv.pin_requested,"rejected remote pairing does not automatically request a PIN");
    tv.verify_error=7;
    bool busy=false;
    try{client.authenticate(remote_pairing);}
    catch(const AirPlayPairingRequired&){throw std::runtime_error("busy is not a pairing rejection");}
    catch(const RequestRejected&){busy=true;}
    check(busy,"AirPlay busy response must surface");
    tv.verify_error=0;
    client.begin_pairing();
    rejected=false;
    try{client.finish_pairing("1234");}catch(const RequestRejected&){rejected=true;}
    check(rejected,"AirPlay rejected PIN must surface");
    client.begin_pairing();
    const auto credentials=Credentials::deserialize(client.finish_pairing("0427").serialize());
    check(credentials.device_id==tv.device_id&&credentials.client_id==tv.client_id,"AirPlay pairing issued credentials");
    client.authenticate(credentials);
    client.start(credentials);
    tv.now+=350000;
    for(int i=0;i<1800;++i){client.poll();tv.now+=15000;}
    const auto playing=client.current();
    check(playing&&playing->title=="A title"&&playing->artist=="Artist"&&playing->duration==100&&playing->elapsed==25,
          "tunnel publishes active track metadata");
    check(playing->artwork==tv.sent_art&&!tv.artwork_request.empty()&&tv.ack>=4&&tv.feedback&&tv.received_event_reply,
          "large fragmented artwork, feedback and channel acknowledgments");
    // Test updates on the existing encrypted tunnel, not just a new session.
    tv.push_mrp(active_client("tv.test.one"));
    tv.push_mrp(state("tv.test.second","another","new","New programme",true,Bytes{42}));
    tv.push_mrp(active_player("tv.test.second","another"));
    tv.push_mrp(item_update("tv.test.second","another","new","New episode"));
    tv.push_mrp(active_client("tv.test.second"));
    for(int i=0;i<200;++i){client.poll();tv.now+=15000;}
    check(client.current()&&client.current()->title=="New episode"&&client.current()->bundle=="tv.test.second",
          "existing encrypted tunnel updates to the latest programme after switching clients");
    Bytes tunnel_pause{48,2};field(tunnel_pause,9,path("tv.test.second","another"));
    tv.push_mrp(envelope(4,9,tunnel_pause));
    // A fragmented artwork reply may already be queued in front of the pause event.
    for(int i=0;i<2000;++i){client.poll();tv.now+=15000;}
    check(client.current()&&client.current()->state==PlaybackState::Paused,"existing tunnel updates playback status");
    tv.data->push_frame(Bytes(2048,42));
    tv.data->pending.back()^=1;
    bool bad_tag=false;
    try{while(!tv.data->pending.empty())client.poll();}
    catch(const std::runtime_error& error){
        bad_tag=std::string(error.what())=="AirPlay data block (2048 bytes): AEAD authentication failed";
    }
    check(bad_tag,"large AirPlay frames still require a valid authentication tag");

    MediaTracker tracker;
    check(!tracker.receive(state("tv.test.one","player","one","Track 1"),1000000),"cache inactive playback");
    check(tracker.receive(active_player("tv.test.one","player"),1000000),"select active player");
    check(media_position(*tracker.current(),3000000)==27,"playhead advances");
    check(!tracker.request_artwork().empty()&&tracker.request_artwork().empty(),"request once per item");
    Bytes paused{48,2};field(paused,9,path("tv.test.one","player"));
    check(tracker.receive(envelope(4,9,paused),3500000)&&media_position(*tracker.current(),8000000)==27.5,
          "pause freezes the estimated playhead");
    check(tracker.receive(state("tv.test.one","player","one","Track 1",true,tv.sent_art,"vita-artwork-2"),3700000)&&
          tracker.current()->artwork==tv.sent_art,"artwork reply stays with the requested track");
    tracker.receive(state("tv.test.one","player","two","Track 2",false),4000000);
    check(!tracker.current()->elapsed&&!tracker.current()->duration&&tracker.current()->artwork.empty(),"new item clears old progress and art");
    check(!tracker.receive(state("tv.test.one","player","one","Track 1",true,tv.sent_art,"vita-artwork-2"),5000000),
          "late artwork cannot overwrite a new item");
    check(!tracker.receive(state("tv.test.one","background","three","Another player"),5000000),"background player cannot replace active media");
    check(tracker.current()->title=="Track 2","active item still selected");
    MediaTracker switching;
    switching.receive(state("tv.test.one","one","a","Old title"),1);
    switching.receive(active_client("tv.test.one"),2);
    switching.receive(active_player("tv.test.one","one"),3);
    switching.receive(state("tv.test.two","two","b","Initial title"),4);
    check(!switching.receive(active_player("tv.test.two","two"),5)&&switching.current()->title=="Old title",
          "background player selection must not change active client");
    check(!switching.receive(item_update("tv.test.two","two","b","Updated title"),6),
          "inactive item update retained without publishing it");
    check(switching.receive(active_client("tv.test.two"),7)&&switching.current()->title=="Updated title",
          "switching clients exposes latest metadata");
    check(switching.receive(item_update("tv.test.two","two","b","Next episode"),8)&&switching.current()->title=="Next episode",
          "active title changes in place");
    Bytes no_path_pause{48,2};
    check(switching.receive(envelope(4,9,no_path_pause),9)&&switching.current()->state==PlaybackState::Paused,
          "pathless state updates reach the selected player");
    Bytes cleared{48,3};field(cleared,3,{});field(cleared,9,path("tv.test.two","two"));
    check(switching.receive(envelope(4,9,cleared),10)&&switching.current()->title.empty()&&
          switching.current()->state==PlaybackState::Stopped&&!switching.current()->elapsed,
          "explicit empty queue clears stale playback");
    check(switching.receive(envelope(46,50,{}),11)&&!switching.current(),"no active client clears playback");
    MediaTracker retry;
    retry.receive(state("tv.test.one","one","a","Track"),1);
    retry.receive(active_player("tv.test.one","one"),2);
    check(!retry.request_artwork(1000000).empty(),"first artwork request");
    check(retry.request_artwork(30999999).empty(),"artwork retry waits");
    check(!retry.request_artwork(31000000).empty()&&!retry.request_artwork(61000000).empty(),"artwork retry bounded");
    check(retry.request_artwork(91000000).empty(),"artwork retry stops after three attempts");
    std::cout<<"AirPlay tunnel, active player metadata, progress and artwork checks passed.\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
