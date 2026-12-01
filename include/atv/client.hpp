#pragma once
#include "atv/codec.hpp"
#include <functional>
#include <optional>
#include <stdexcept>
namespace atv {
class RequestRejected : public std::runtime_error {public:using std::runtime_error::runtime_error;};
struct LaunchableApp {std::string name,bundle;};
std::vector<LaunchableApp> parse_launchable_apps(const Value& response);
std::string app_brand_slug(const LaunchableApp&);
struct MediaCapabilities {bool known=false;uint64_t flags=0;};
MediaCapabilities parse_media_capabilities(const Value&);
class DeviceIdentityMismatch : public std::runtime_error {
public:
    DeviceIdentityMismatch():std::runtime_error("device identity mismatch"){}
};
struct Credentials {
    Bytes device_key, client_seed, device_id, client_id;
    void validate() const;
    Bytes serialize() const;
    static Credentials deserialize(const Bytes&);
};
// The transport must read/write exactly the requested bytes or throw.
// Any exception in a handshake or request requires closing the connection.
class Transport {
public:
    virtual ~Transport()=default;
    virtual void write(const Bytes&)=0;
    virtual Bytes read(size_t)=0;
};
enum class Button : int { Up=1,Down=2,Left=3,Right=4,Back=5,Select=6,Home=7,VolumeUp=8,VolumeDown=9,Sleep=12,Wake=13,PlayPause=14 };
class Client {
public:
    explicit Client(Transport& transport):io(transport){}
    std::function<void(const std::string&)> diagnostic;
    std::function<void(const Value&)> unsolicited;
    void begin_pairing();
    Credentials finish_pairing(const std::string& pin,const std::string& name="Vita Remote");
    void authenticate(const Credentials&);
    void start_remote(const Credentials&,const std::string& name="Vita Remote",bool register_tvrc=true);
    Value request(const std::string&,Value::Map content={});
    void press(Button);
    void heartbeat();
    std::vector<LaunchableApp> list_apps();
    void launch_app(const std::string& bundle);
    void event(const std::string&,Value::Map content);
    void touch(int x,int y,int phase,uint64_t micros);
    bool type_text(const std::u16string& text);
    void subscribe_media();
    void poll_event();
    void media_command(unsigned command);
private:
    void trace(const std::string& s){if(diagnostic)diagnostic(s);}
    Transport& io;
    uint64_t xid=1,tx=0,rx=0;
    uint64_t touch_base=0;
    Bytes txkey,rxkey,seed,salt,server_key;
    bool pending=false,authenticated=false;
    Bytes encode_frame(FrameType,const Bytes&);
    void send(FrameType,const Bytes&);
    std::pair<FrameType,Bytes> receive();
    std::optional<Value> receive_response();
    void dispatch(const Value&);
    Tlv exchange(FrameType,Tlv,Value::Map extras,uint8_t expected);
};
}
