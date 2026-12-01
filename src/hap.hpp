#pragma once
#include "atv/client.hpp"

namespace atv {
class HapPeerSignatureMismatch : public std::runtime_error {
public:
    HapPeerSignatureMismatch():std::runtime_error("pair verify signature invalid"){}
};
using HapExchange = std::function<Tlv(Tlv,uint8_t)>;
using HapTrace = std::function<void(const std::string&)>;

std::string random_uuid();
void check_hap_response(const Tlv&,uint8_t expected);
Credentials finish_hap_setup(const Bytes& seed,const Bytes& salt,const Bytes& server_key,
                             const std::string& pin,const std::string& name,const HapExchange&,
                             const HapTrace& trace={});
Bytes verify_hap(const Credentials&,const HapExchange&,const HapTrace& trace={});
}
