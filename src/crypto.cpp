// HAP crypto flow and SRP byte conventions follow AppleTV-Remote and pyatv.
#include "atv/crypto.hpp"
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <memory>
#include <stdexcept>
#include <algorithm>
#include <climits>
#include <cstdlib>
#include <cstdio>
#ifdef __vita__
#include <psp2/kernel/rng.h>
#include <sodium.h>
#endif
namespace atv {
namespace {
void require(bool b,const char* msg){if(!b)throw std::runtime_error(msg);}
#ifdef __vita__
// The Vita SDK's libsodium build defaults to a Unix entropy source that
// aborts on hardware. Both callers must use the kernel RNG instead.
bool kernel_random(void* output,size_t n){
    auto* bytes=static_cast<uint8_t*>(output);
    for(size_t pos=0;pos<n;){
        size_t chunk=std::min<size_t>(64,n-pos);
        if(sceKernelGetRandomNumber(bytes+pos,chunk)<0)return false;
        pos+=chunk;
    }
    return true;
}
const char* vita_rng_name(){return "vita-kernel-rng";}
void vita_rng_buf(void* output,size_t n){
    // libsodium's callback cannot return errors. Never substitute weak entropy.
    if(!kernel_random(output,n)){std::fputs("Vita kernel RNG failed\n",stderr);std::abort();}
}
uint32_t vita_rng_u32(){uint32_t v=0;vita_rng_buf(&v,sizeof(v));return v;}
randombytes_implementation vita_rng={vita_rng_name,vita_rng_u32,nullptr,nullptr,vita_rng_buf,nullptr};
#endif
Bytes cat(std::initializer_list<Bytes> parts){Bytes out;for(auto& b:parts)out.insert(out.end(),b.begin(),b.end());return out;}
using BN=std::unique_ptr<BIGNUM,decltype(&BN_clear_free)>;
using BC=std::unique_ptr<BN_CTX,decltype(&BN_CTX_free)>;
#ifndef __vita__
using PK=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
using PC=std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>;
using MD=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
using CC=std::unique_ptr<EVP_CIPHER_CTX,decltype(&EVP_CIPHER_CTX_free)>;
#endif
BN bn(){BN b(BN_new(),BN_clear_free);require(bool(b),"BN allocation");return b;}
BN from(const Bytes& b){require(!b.empty()&&b.size()<=384,"invalid SRP number");BN n(BN_bin2bn(b.data(),int(b.size()),nullptr),BN_clear_free);require(bool(n),"BN import");return n;}
Bytes raw(const BIGNUM* n){Bytes b(size_t(std::max(1,BN_num_bytes(n))));BN_bn2bin(n,b.data());return b;}
Bytes padded(const BIGNUM* n){Bytes b(384);int size=BN_num_bytes(n);require(size>=0&&size<=384,"SRP padding");BN_bn2bin(n,b.data()+384-size);return b;}
Bytes hmac512(const Bytes& key,const Bytes& data){Bytes out(64);unsigned n=0;require(HMAC(EVP_sha512(),key.data(),int(key.size()),data.data(),data.size(),out.data(),&n)!=nullptr&&n==64,"HMAC failed");return out;}
#ifndef __vita__
PK priv(const Bytes& key,bool ed){require(key.size()==32,"invalid private key");PK p(EVP_PKEY_new_raw_private_key(ed?EVP_PKEY_ED25519:EVP_PKEY_X25519,nullptr,key.data(),key.size()),EVP_PKEY_free);require(bool(p),"private key import");return p;}
PK pub(const Bytes& key,bool ed){require(key.size()==32,"invalid public key");PK p(EVP_PKEY_new_raw_public_key(ed?EVP_PKEY_ED25519:EVP_PKEY_X25519,nullptr,key.data(),key.size()),EVP_PKEY_free);require(bool(p),"public key import");return p;}
#endif
}
void initialize_crypto(){
#ifdef __vita__
    // Probe the RNG before registering the callback, so an unavailable RNG
    // becomes a recoverable startup error rather than an abort in sodium_init.
    uint8_t probe[32];
    require(kernel_random(probe,sizeof(probe)),"Vita kernel RNG unavailable");
    sodium_memzero(probe,sizeof(probe));
    require(randombytes_set_implementation(&vita_rng)==0,"Cannot register Vita RNG");
    require(sodium_init()>=0,"libsodium initialization failed");
#endif
}
Bytes random_bytes(size_t n){require(n<=INT_MAX,"random request too large");Bytes b(n);if(n){
#ifdef __vita__
    require(kernel_random(b.data(),n),"Vita RNG failed");
#else
    require(RAND_bytes(b.data(),int(n))==1,"secure random failed");
#endif
}return b;}
Bytes sha512(const Bytes& b){Bytes out(64);unsigned n=0;require(EVP_Digest(b.data(),b.size(),out.data(),&n,EVP_sha512(),nullptr)==1&&n==64,"SHA512 failed");return out;}
Bytes hkdf(const std::string& salt,const std::string& info,const Bytes& secret){auto prk=hmac512(salt.empty()?Bytes(64,0):ascii(salt),secret);auto out=hmac512(prk,cat({ascii(info),{1}}));out.resize(32);OPENSSL_cleanse(prk.data(),prk.size());return out;}
Bytes named_nonce(const std::string& name){require(name.size()==8,"invalid HAP nonce");return cat({Bytes(4,0),ascii(name)});}
Bytes counter_nonce(uint64_t c){Bytes b(12,0);for(unsigned i=0;i<8;++i)b[i]=uint8_t(c>>(8*i));return b;}
#ifdef __vita__
// VitaSDK ships OpenSSL 1.0.x. Use libsodium for the newer primitives.
Bytes seal(const Bytes& key,const Bytes& nonce,const Bytes& pt,const Bytes& aad){
    require(key.size()==32&&nonce.size()==12,"invalid AEAD input");
    Bytes out(pt.size()+16);unsigned long long n=0;
    require(crypto_aead_chacha20poly1305_ietf_encrypt(out.data(),&n,pt.data(),pt.size(),aad.data(),aad.size(),nullptr,nonce.data(),key.data())==0&&n==out.size(),"AEAD encryption failed");return out;
}
Bytes open(const Bytes& key,const Bytes& nonce,const Bytes& ct,const Bytes& aad){
    require(key.size()==32&&nonce.size()==12&&ct.size()>=16,"invalid AEAD input");
    Bytes out(ct.size());unsigned long long n=0;
    require(crypto_aead_chacha20poly1305_ietf_decrypt(out.data(),&n,nullptr,ct.data(),ct.size(),aad.data(),aad.size(),nonce.data(),key.data())==0,"AEAD authentication failed");out.resize(size_t(n));return out;
}
Bytes public_key(const Bytes& seed,bool ed){
    require(seed.size()==32,"invalid private key");Bytes pk(32),sk(64);
    if(ed){require(crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data())==0,"Ed25519 key generation");sodium_memzero(sk.data(),sk.size());}
    else require(crypto_scalarmult_curve25519_base(pk.data(),seed.data())==0,"X25519 key generation");
    return pk;
}
Bytes sign(const Bytes& seed,const Bytes& msg){
    require(seed.size()==32,"invalid private key");Bytes pk(32),sk(64),sig(64);unsigned long long n=0;
    require(crypto_sign_seed_keypair(pk.data(),sk.data(),seed.data())==0,"Ed25519 key generation");
    int status=crypto_sign_detached(sig.data(),&n,msg.data(),msg.size(),sk.data());sodium_memzero(sk.data(),sk.size());
    require(status==0&&n==64,"signature failed");return sig;
}
bool verify(const Bytes& pk,const Bytes& msg,const Bytes& sig){return pk.size()==32&&sig.size()==64&&crypto_sign_verify_detached(sig.data(),msg.data(),msg.size(),pk.data())==0;}
Bytes shared_secret(const Bytes& seed,const Bytes& peer){
    require(seed.size()==32&&peer.size()==32,"invalid X25519 key");Bytes out(32);
    require(crypto_scalarmult_curve25519(out.data(),seed.data(),peer.data())==0,"X25519 failed");return out;
}
#else
Bytes seal(const Bytes& key,const Bytes& nonce,const Bytes& pt,const Bytes& aad){
    require(key.size()==32&&nonce.size()==12&&pt.size()<=INT_MAX&&aad.size()<=INT_MAX,"invalid AEAD input");
    CC ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);require(bool(ctx),"cipher allocation");
    int n=0,total=0;Bytes out(pt.size()+16);
    require(EVP_EncryptInit_ex(ctx.get(),EVP_chacha20_poly1305(),nullptr,key.data(),nonce.data())==1,"AEAD init");
    if(!aad.empty())require(EVP_EncryptUpdate(ctx.get(),nullptr,&n,aad.data(),int(aad.size()))==1,"AEAD AAD");
    if(!pt.empty()){require(EVP_EncryptUpdate(ctx.get(),out.data(),&n,pt.data(),int(pt.size()))==1,"AEAD encryption");total=n;}
    require(EVP_EncryptFinal_ex(ctx.get(),out.data()+total,&n)==1,"AEAD final");total+=n;
    require(size_t(total)==pt.size()&&EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,16,out.data()+total)==1,"AEAD tag");return out;
}
Bytes open(const Bytes& key,const Bytes& nonce,const Bytes& ct,const Bytes& aad){
    require(key.size()==32&&nonce.size()==12&&ct.size()>=16&&ct.size()<=INT_MAX&&aad.size()<=INT_MAX,"invalid AEAD input");
    CC ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);require(bool(ctx),"cipher allocation");
    int n=0,total=0;Bytes out(ct.size());
    require(EVP_DecryptInit_ex(ctx.get(),EVP_chacha20_poly1305(),nullptr,key.data(),nonce.data())==1,"AEAD init");
    if(!aad.empty())require(EVP_DecryptUpdate(ctx.get(),nullptr,&n,aad.data(),int(aad.size()))==1,"AEAD AAD");
    if(ct.size()>16){require(EVP_DecryptUpdate(ctx.get(),out.data(),&n,ct.data(),int(ct.size()-16))==1,"AEAD decryption");total=n;}
    require(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,16,const_cast<uint8_t*>(ct.data()+ct.size()-16))==1,"AEAD tag");
    require(EVP_DecryptFinal_ex(ctx.get(),out.data()+total,&n)==1,"AEAD authentication failed");out.resize(size_t(total+n));return out;
}
Bytes public_key(const Bytes& seed,bool ed){auto p=priv(seed,ed);Bytes b(32);size_t n=b.size();require(EVP_PKEY_get_raw_public_key(p.get(),b.data(),&n)==1&&n==32,"public key export");return b;}
Bytes sign(const Bytes& seed,const Bytes& msg){auto p=priv(seed,true);MD ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);Bytes sig(64);size_t n=sig.size();require(ctx&&EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,p.get())==1&&EVP_DigestSign(ctx.get(),sig.data(),&n,msg.data(),msg.size())==1&&n==64,"signature failed");return sig;}
bool verify(const Bytes& key,const Bytes& msg,const Bytes& sig){if(sig.size()!=64)return false;auto p=pub(key,true);MD ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);require(ctx&&EVP_DigestVerifyInit(ctx.get(),nullptr,nullptr,nullptr,p.get())==1,"verify init");return EVP_DigestVerify(ctx.get(),sig.data(),sig.size(),msg.data(),msg.size())==1;}
Bytes shared_secret(const Bytes& seed,const Bytes& peer){auto p=priv(seed,false),q=pub(peer,false);PC ctx(EVP_PKEY_CTX_new(p.get(),nullptr),EVP_PKEY_CTX_free);Bytes out(32);size_t n=out.size();require(ctx&&EVP_PKEY_derive_init(ctx.get())==1&&EVP_PKEY_derive_set_peer(ctx.get(),q.get())==1&&EVP_PKEY_derive(ctx.get(),out.data(),&n)==1&&n==32,"X25519 failed");return out;}
#endif
SrpResult srp(const Bytes& private_key,const Bytes& salt,const Bytes& server,const std::string& pin){
    require(pin.size()==4&&std::all_of(pin.begin(),pin.end(),[](char c){return c>='0'&&c<='9';}),"PIN must be four digits");
    require(!salt.empty()&&salt.size()<=64,"invalid SRP salt");
#ifdef __vita__
    BN N(get_rfc3526_prime_3072(nullptr),BN_clear_free);
#else
    BN N(BN_get_rfc3526_prime_3072(nullptr),BN_clear_free);
#endif
    auto g=bn(),a=from(private_key),B=from(server),A=bn(),v=bn(),base=bn(),exponent=bn(),S=bn(),tmp=bn();
    BC ctx(BN_CTX_new(),BN_CTX_free);require(N&&ctx&&BN_set_word(g.get(),5),"SRP setup");
    require(!BN_is_zero(a.get())&&!BN_is_zero(B.get())&&BN_cmp(B.get(),N.get())<0,"invalid SRP public/private key");
    BN_set_flags(a.get(),BN_FLG_CONSTTIME);BN_set_flags(exponent.get(),BN_FLG_CONSTTIME);
    auto k=from(sha512(cat({raw(N.get()),padded(g.get())})));
    require(BN_mod_exp(A.get(),g.get(),a.get(),N.get(),ctx.get()),"SRP A");
    auto x=from(sha512(cat({salt,sha512(ascii("Pair-Setup:"+pin))})));
    BN_set_flags(x.get(),BN_FLG_CONSTTIME);
    auto u=from(sha512(cat({padded(A.get()),padded(B.get())})));
    require(!BN_is_zero(u.get()),"invalid SRP scrambling parameter");
    require(BN_mod_exp(v.get(),g.get(),x.get(),N.get(),ctx.get())&&BN_mod_mul(tmp.get(),k.get(),v.get(),N.get(),ctx.get())&&BN_mod_sub(base.get(),B.get(),tmp.get(),N.get(),ctx.get())&&!BN_is_zero(base.get()),"SRP base");
    require(BN_mul(tmp.get(),u.get(),x.get(),ctx.get())&&BN_add(exponent.get(),a.get(),tmp.get())&&BN_mod_exp(S.get(),base.get(),exponent.get(),N.get(),ctx.get()),"SRP shared secret");
    auto hn=sha512(raw(N.get())),hg=sha512(raw(g.get()));for(size_t i=0;i<hn.size();++i)hn[i]^=hg[i];
    auto first=std::find_if(hn.begin(),hn.end(),[](uint8_t v){return v!=0;});if(first!=hn.end())hn.erase(hn.begin(),first);
    SrpResult r;r.A=raw(A.get());r.K=sha512(raw(S.get()));r.M1=sha512(cat({hn,sha512(ascii("Pair-Setup")),salt,r.A,raw(B.get()),r.K}));r.M2=sha512(cat({r.A,r.M1,r.K}));return r;
}
}
