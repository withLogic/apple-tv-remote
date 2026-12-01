#include "atv/codec.hpp"
#include "atv/crypto.hpp"
#include "atv/client.hpp"
#include "atv/rti.hpp"
#include "atv/media.hpp"
#include "../src/vita_input.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
using namespace atv;
namespace {
void check(bool ok,const char* name){if(!ok)throw std::runtime_error(name);}
template<class F>void rejects(F f,const char* name){try{f();}catch(const std::exception&){return;}throw std::runtime_error(name);}
void vector(const Value& v,const char* h){auto b=unhex(h);check(pack(v)==b,"OPACK encode vector");check(unpack(b)==v,"OPACK decode vector");}
class VerifyPeer:public Transport{
    Bytes response;
    bool wrong_id;
    Bytes device_seed,shared;
    uint64_t send_nonce=0,receive_nonce=0;
    void reply(FrameType type,const Value& message){
        auto payload=pack(message);
        const bool encrypted=type==FrameType::Encrypted;
        auto header=frame_header(type,payload.size()+(encrypted?16:0));
        if(encrypted)payload=seal(hkdf("","ServerEncrypt-main",shared),counter_nonce(send_nonce++),payload,header);
        response.insert(response.end(),header.begin(),header.end());
        response.insert(response.end(),payload.begin(),payload.end());
    }
public:
    unsigned writes=0;
    bool reject_press=false;
    explicit VerifyPeer(bool mismatch,Bytes seed={}):wrong_id(mismatch),device_seed(std::move(seed)){}
    void write(const Bytes& b)override{
        ++writes;
        if(writes==1){
            check(b.at(0)==uint8_t(FrameType::PairVerifyStart),"unexpected verify write");
            auto v=unpack(Bytes(b.begin()+4,b.end()));
            auto t=tlv_unpack(std::get<Bytes>(v.find("_pd")->data));
            Bytes sk(32,7),pk=public_key(sk,false);
            shared=shared_secret(sk,t.at(3));
            auto k=hkdf("Pair-Verify-Encrypt-Salt","Pair-Verify-Encrypt-Info",shared);
            auto signed_message=pk;
            auto device_id=ascii(wrong_id?"other device":"device");
            signed_message.insert(signed_message.end(),device_id.begin(),device_id.end());
            signed_message.insert(signed_message.end(),t.at(3).begin(),t.at(3).end());
            auto proof=device_seed.empty()?Bytes(64,0):sign(device_seed,signed_message);
            auto inner=tlv_pack({{1,device_id},{10,proof}});
            Tlv challenge;
            challenge.emplace(6,Bytes{2});
            challenge.emplace(3,std::move(pk));
            challenge.emplace(5,seal(k,named_nonce("PV-Msg02"),inner));
            reply(FrameType::PairVerifyNext,Value::Map{{"_pd",tlv_pack(challenge)}});
            return;
        }
        check(!device_seed.empty(),"untrusted device received controller proof");
        if(writes==2){
            check(b.at(0)==uint8_t(FrameType::PairVerifyNext),"unexpected verify proof");
            Tlv confirmed;
            confirmed.emplace(6,Bytes{4});
            reply(FrameType::PairVerifyNext,Value::Map{{"_pd",tlv_pack(confirmed)}});
            return;
        }
        size_t offset=0;
        auto button_frame=[&](uint64_t state){
            check(b.size()-offset>=4,"tap must send both button frames before waiting for replies");
            Bytes header(b.begin()+offset,b.begin()+offset+4);
            auto length=frame_length(header);
            check(header[0]==uint8_t(FrameType::Encrypted)&&length<=b.size()-offset-4,"invalid mock button frame");
            auto encrypted=Bytes(b.begin()+offset+4,b.begin()+offset+4+length);
            auto request=unpack(open(hkdf("","ClientEncrypt-main",shared),counter_nonce(receive_nonce++),encrypted,header));
            offset+=length+4;
            check(request.find("_i")&&*request.find("_i")==Value("_hidC"),"tap uses a HID command");
            auto content=request.find("_c");
            check(content&&content->find("_hBtS")&&*content->find("_hBtS")==Value(state)&&
                  content->find("_hidC")&&*content->find("_hidC")==Value(int(Button::Right)),"tap button state and direction");
            return std::get<uint64_t>(request.find("_x")->data);
        };
        const auto down=button_frame(1),up=button_frame(2);
        check(down!=up&&offset==b.size(),"exactly two frames with distinct IDs");
        if(reject_press)reply(FrameType::Encrypted,Value::Map{{"_t",3},{"_x",down},{"_em","rejected"}});
        reply(FrameType::Encrypted,Value::Map{{"_t",1},{"_i","_iMC"}});
        reply(FrameType::Encrypted,Value::Map{{"_t",3},{"_x",up}});
        if(!reject_press)reply(FrameType::Encrypted,Value::Map{{"_t",3},{"_x",down}});
    }
    Bytes read(size_t n)override{
        check(n<=response.size(),"mock response exhausted");Bytes b(response.begin(),response.begin()+n);response.erase(response.begin(),response.begin()+n);return b;
    }
};
}
int main(int argc,char** argv){try{
    vector(Value(), "04");vector(true,"01");vector(false,"02");vector(39,"2f");vector(40,"3028");vector(256,"310001");
    vector(Value(uint64_t(4294967296ULL)),"330000000001000000");
    vector("hello","4568656c6c6f");vector(Bytes{1,2,3},"73010203");
    vector(Value::Array{1,2,3},"d3090a0b");
    vector(Value::Array{"dup","dup","dup"},"d343647570a0a0");
    vector(Value::Map{{"_i","_hidC"},{"_t",2},{"_c",Value::Map{{"_hBtS",1},{"_hidC",6}}}},"e3425f69455f68696443425f740a425f63e2455f6842745309a10e");
    Value::Array large;for(int i=0;i<20;++i)large.emplace_back(i);
    check(unpack(pack(large))==Value(large),"indefinite array");
    check(unpack(pack(Value(std::string(70000,'a'))))==Value(std::string(70000,'a')),"large string");
    check(unpack(pack(Value(Bytes(70000,5))))==Value(Bytes(70000,5)),"large bytes");
    rejects([]{unpack({0x61,5,1});},"accepted truncated string");
    rejects([]{unpack({0xa0});},"accepted bad reference");
    rejects([]{unpack({0xc3,0,0,0,0});},"accepted oversized reference");
    Value::Array refs;for(int i=0;i<300;++i)refs.emplace_back("value-"+std::to_string(i));
    refs.push_back(refs[299]);check(unpack(pack(refs))==Value(refs),"extended reference roundtrip");
    Bytes expansion{0xdf,0x93,0,0,4,0};
    expansion.insert(expansion.end(),262144,42);expansion.insert(expansion.end(),64,0xa0);expansion.push_back(3);
    rejects([&]{unpack(expansion);},"accepted excessive reference expansion");
    rejects([]{unpack({0xdf,8});},"accepted missing terminator");
    rejects([]{unpack({4,4});},"accepted trailing bytes");
    auto t=Tlv{{3,Bytes(260,0xab)},{6,{1}}};check(tlv_unpack(tlv_pack(t))==t,"TLV fragments");
    rejects([]{tlv_unpack({6});},"accepted TLV short header");
    rejects([]{tlv_unpack({6,2,1});},"accepted TLV short body");
    check(frame_header(FrameType::Encrypted,0x1234)==Bytes({8,0,0x12,0x34}),"frame header");
    check(frame_length({8,0,0x12,0x34})==0x1234,"frame length");
    check(hex(hkdf("Pair-Setup-Encrypt-Salt","Pair-Setup-Encrypt-Info",Bytes(64,1)))=="d99fdadbbf8b1d978c4778895d665c659c1e7a75626d7661d1ed46989a89a005","HKDF pairing vector");
    check(hex(hkdf("","ClientEncrypt-main",Bytes(32,3)))=="803e9f47f229113bc85db6c18b11e13c36a3c2abbe9ca509c31e7ca1ecb31ff1","HKDF client vector");
    check(hex(hkdf("","ServerEncrypt-main",Bytes(32,3)))=="ebc62271b44038b3f0e85335560ad45ae637b4d8dedb27296694bafdf758e867","HKDF server vector");
    auto key=unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    auto ct=seal(key,named_nonce("PS-Msg05"),ascii("hello world"));
    check(hex(ct)=="5c9fee01068c5a49c643b8bf9dc1358e613dacb28e12155c77b82f","AEAD named vector");
    check(open(key,named_nonce("PS-Msg05"),ct)==ascii("hello world"),"AEAD decrypt");
    ct[0]^=1;rejects([&]{open(key,named_nonce("PS-Msg05"),ct);},"accepted tampered ciphertext");
    auto aad=unhex("0800000b");
    check(hex(seal(key,counter_nonce(0),ascii("counter-msg"),aad))=="7bd7375fd983d4fc7e123b95d2d7031fe828a53df7be5320adafde","AEAD counter 0");
    check(hex(seal(key,counter_nonce(1),ascii("counter-msg"),aad))=="f7500e80b086ee071a28b48108dd4d63ca5873690356dc4754475e","AEAD counter 1");
    auto r=srp(key,unhex("000102030405060708090a0b0c0d0e0f"),Bytes(384,7),"1234");
    check(hex(r.K)=="d1afe477d901ec1735c583d56ccc78f3fae662f9d93ba6344b75b41b24fc2557b6d0b443ead59c1f601e3b3c980206c0cf22c5fa2311433ae61ce3344dfde821","SRP K");
    check(hex(r.M1)=="4a731192e306a9ad63ec4eef994155173641b92542bfd4b2f50b7160ee832add6c93bb6b1d8f3dc1522ea724e0f8414f95e85376fd7b8ad12108b532638f3014","SRP M1");
    check(hex(r.M2)=="1b66ca8f8fca82799f483557095506a0c329265c73af8d8ffd189db624a8066db5bb9e32527adb4aca7dfde0c1a2b5ffbac14f8a2ec91e730551224ba19cc1e2","SRP M2");
    rejects([&]{srp(key,Bytes(16,1),Bytes(384,0),"1234");},"accepted invalid B");
    auto pk=public_key(key,true),msg=ascii("Vita Remote"),sig=sign(key,msg);
    check(verify(pk,msg,sig),"Ed25519 verify");msg[0]^=1;check(!verify(pk,msg,sig),"Ed25519 tamper");
    auto key2=Bytes(32,8);check(shared_secret(key,public_key(key2,false))==shared_secret(key2,public_key(key,false)),"X25519 symmetry");
    Credentials c{pk,key,ascii("device"),ascii("client")};auto copy=Credentials::deserialize(c.serialize());check(copy.client_seed==key&&copy.device_key==pk,"credential roundtrip");
    VerifyPeer mismatch(true);Client bad_identity(mismatch);bool caught=false;
    try{bad_identity.authenticate(c);}catch(const DeviceIdentityMismatch&){caught=true;}
    check(caught&&mismatch.writes==1,"wrong device rejected before sending controller proof");
    VerifyPeer forged(false);Client bad_signature(forged);bool signature_rejected=false;
    try{bad_signature.authenticate(c);}catch(const DeviceIdentityMismatch&){throw std::runtime_error("signature failure incorrectly classified as identity mismatch");}catch(const std::exception&){signature_rejected=true;}
    check(signature_rejected&&forged.writes==1,"forged signature rejected");
    VerifyPeer slow_peer(false,key);
    Client remote(slow_peer);
    unsigned events=0;
    remote.unsolicited=[&](const Value&){++events;};
    remote.authenticate(c);
    remote.press(Button::Right);
    check(slow_peer.writes==3&&events==1,"tap sends one batch and matches replies out of order");
    slow_peer.reject_press=true;
    bool hid_rejected=false;
    try{remote.press(Button::Right);}catch(const RequestRejected&){hid_rejected=true;}
    check(hid_rejected&&events==2,"rejected tap drains the release reply");
    slow_peer.reject_press=false;
    remote.press(Button::Right);
    check(events==3,"next tap works after a rejection");

    using Stick=StickDirection;
    check(left_stick_direction(Stick::None,128,128)==Stick::None&&
          left_stick_direction(Stick::None,185,128)==Stick::None,"stick ignores center drift below engage threshold");
    check(left_stick_direction(Stick::None,186,128)==Stick::Right&&
          left_stick_direction(Stick::None,70,128)==Stick::Left&&
          left_stick_direction(Stick::None,128,186)==Stick::Down&&
          left_stick_direction(Stick::None,128,70)==Stick::Up,"stick maps all four directions");
    check(left_stick_direction(Stick::Up,213,49)==Stick::Up&&left_stick_direction(Stick::Up,223,51)==Stick::Right,
          "stick keeps a stable direction near the diagonal and switches decisively");
    check(left_stick_direction(Stick::Up,128,92)==Stick::Up&&left_stick_direction(Stick::Up,128,93)==Stick::None,
          "stick releases inside its smaller dead zone");
    auto apps=parse_launchable_apps(Value::Map{{"_c",Value::Map{
        {"test.other","Other"},{"test.netflix","Netflix"},{"test.youtube","YouTube"},{"test.invalid",123},{"test.netflix","Duplicate"}}}});
    check(apps.size()==3&&apps[0].name=="Netflix"&&apps[0].bundle=="test.netflix"&&apps[1].name=="YouTube","launchable apps parsed and prioritized");
    check(parse_launchable_apps(Value::Map{{"_c",123}}).empty(),"malformed app list");
    check(app_brand_slug({"Netflix","com.netflix.Netflix"})=="netflix","Netflix logo");
    check(app_brand_slug({"Unknown","com.example.unknown"}).empty(),"unknown app fallback");
    auto caps=parse_media_capabilities(Value::Map{{"_i","_iMC"},{"_t",1},{"_c",Value::Map{{"_mcF",7}}}});
    check(caps.known&&caps.flags==7,"Companion playback capabilities");
    check(!parse_media_capabilities(Value::Map{{"_i","other"},{"_c",Value::Map{{"_mcF",7}}}}).known,"ignore unrelated event");
    check(!parse_media_capabilities(Value::Map{{"_i","_iMC"},{"_c",Value::Map{{"_mcF","invalid"}}}}).known,"malformed capability payload");
    // SET_STATE, location 0, one content item with a title and an artwork payload.
    auto mrp=unhex("08044a1a30011a16080012120a016112070a0548656c6c6f1a0474657374");
    auto snapshot=decode_mrp_state(mrp);
    check(snapshot&&snapshot->state==PlaybackState::Playing&&snapshot->title=="Hello"&&snapshot->item=="a"&&snapshot->artwork==ascii("test"),"MRP now playing state");
    mrp.pop_back();check(!decode_mrp_state(mrp),"truncated MRP packet rejected");
    // Independent Python plistlib fixture, containing a UID to an NSUUID object.
    auto archive=unhex("62706c6973743030d20102030858246f626a656374735424746f70a2040555246e756c6cd106075c4e532e7575696462797465734f1010000102030405060708090a0b0c0d0e0fd1090a5b73657373696f6e555549448001080d161b1e242734474a560000000000000101000000000000000b00000000000000000000000000000058");
    auto session=rti_session_uuid(archive);check(session==unhex("000102030405060708090a0b0c0d0e0f"),"RTI session UUID");
    for(size_t i=0;i<archive.size();++i)rejects([&]{rti_session_uuid(Bytes(archive.begin(),archive.begin()+i));},"truncated RTI accepted");
    auto insertion=rti_insert_text(session,u"Netflix \u00e9");
    rejects([&]{rti_insert_text(Bytes(15),u"bad");},"invalid RTI UUID accepted");
    if(argc==2){std::ofstream out(argv[1],std::ios::binary);out.write(reinterpret_cast<const char*>(insertion.data()),insertion.size());check(bool(out),"RTI fixture write");}
    std::cout<<"All protocol vectors and negative tests passed.\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
