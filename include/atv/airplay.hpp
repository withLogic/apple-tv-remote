#pragma once
#include "atv/client.hpp"
#include "atv/media.hpp"
#include <memory>

namespace atv {
class AirPlayPairingRequired : public RequestRejected {public:using RequestRejected::RequestRejected;};

class AirPlaySocket : public Transport {
public:
    // Empty when the nonblocking socket has no data. Throws on disconnect.
    virtual Bytes read_available()=0;
    virtual std::string local_address() const=0;
};

// Authenticated AirPlay 2 media tunnel with no dependency on the remote session.
// A session and all of its sockets are owned by the same worker.
class AirPlayMedia {
public:
    using Connect=std::function<std::unique_ptr<AirPlaySocket>(uint16_t)>;
    using Clock=std::function<uint64_t()>;
    using Trace=std::function<void(const std::string&)>;
    AirPlayMedia(uint16_t port,Connect,Clock,std::function<void()> idle,Trace trace={});
    ~AirPlayMedia();
    void begin_pairing();
    Credentials finish_pairing(const std::string& pin);
    void authenticate(const Credentials&);
    void start(const Credentials&);
    bool poll();
    const MediaSnapshot* current()const;
private:
    struct Session;
    std::unique_ptr<Session> session;
};
}
