#pragma once
#include "atv/codec.hpp"
#include <set>
namespace atv {
struct Device {
    std::string name, ip;
    uint16_t port=0;
    std::string identifier, instance;
    std::string model, flags, version;
    uint16_t airplay_port=0;
    std::string profile_key() const;
    std::string fallback_key() const;
};
namespace mdns {
using Name=std::vector<std::string>;
struct Question { Name name; uint16_t type; };
struct Service {
    Name target;
    uint16_t port=0;
    uint64_t seen=0;
};
class Cache {
    std::map<Name,std::string> instances;
    std::map<Name,Service> services;
    std::set<Name> airplay_instances;
    std::map<Name,Service> airplay_services;
    std::map<Name,std::string> addresses;
    std::map<Name,std::string> display;
    std::map<Name,std::string> identifiers;
    std::map<Name,std::string> models, flags, versions;
    uint64_t sequence=0;
public:
    // Malformed or unrelated packets do not alter the cache.
    bool ingest(const Bytes& packet);
    std::vector<Device> devices() const;
    std::vector<Question> questions() const;
};
Bytes query(const std::vector<Question>& questions, bool unicast=false);
}
}
