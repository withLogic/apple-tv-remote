#pragma once
#include "atv/codec.hpp"
namespace atv {
void initialize_crypto();
Bytes random_bytes(size_t n);
Bytes sha512(const Bytes& data);
Bytes hkdf(const std::string& salt,const std::string& info,const Bytes& secret);
Bytes named_nonce(const std::string& name);
Bytes counter_nonce(uint64_t counter);
Bytes seal(const Bytes& key,const Bytes& nonce,const Bytes& plaintext,const Bytes& aad={});
Bytes open(const Bytes& key,const Bytes& nonce,const Bytes& ciphertext,const Bytes& aad={});
Bytes public_key(const Bytes& seed,bool ed25519);
Bytes sign(const Bytes& seed,const Bytes& msg);
bool verify(const Bytes& pub,const Bytes& msg,const Bytes& sig);
Bytes shared_secret(const Bytes& seed,const Bytes& peer);
struct SrpResult { Bytes A,K,M1,M2; };
SrpResult srp(const Bytes& private_key,const Bytes& salt,const Bytes& B,const std::string& pin);
}
