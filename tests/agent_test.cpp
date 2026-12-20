#include "fortisauth/agent_hybrid.hpp"
#include "fortisauth/agent_apple.hpp"
#include <cstdlib>
using namespace fortis::auth;
namespace a=fortis::auth::agent;
void check(bool ok){if(!ok)std::abort();}
int main(){
  a::Request req{std::string(64,'a'),"vpn.status","GB",std::string(64,'b')};
  check(req.message()=="FortisAuth agent request v1\n"+std::string(64,'a')+" vpn.status GB "+std::string(64,'b'));
  check(a::challenge()!=a::challenge());
  check(!a::Request{req.identity,"vpn.admin","GB",req.nonce}.valid());
  std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(EVP_PKEY_Q_keygen(nullptr,nullptr,"ED25519"),EVP_PKEY_free);
  std::array<unsigned char,32> issuer{};size_t n=32;
  check(key && EVP_PKEY_get_raw_public_key(key.get(),issuer.data(),&n)==1);
  auto token=[&](int ttl,std::string limits="",bool renewal=false){
    using jwt_detail::encode;
    auto head=encode(R"({"alg":"Ed25519","typ":"fortisauth-service-v1+jwt"})");
    auto body=encode(std::string(R"({"iss":"https://account.fortisnet.io","aud":"vpn-control","service":")"+std::string(renewal?"agent.v3":limits.empty()?"agent.v1":"agent.v2")+R"(","iat":100,"exp":)")+
      std::to_string(100+ttl)+R"(,"data":")"+req.data()+limits+"\"}");
    auto wire=head+"."+body;
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    unsigned char sig[64];size_t size=64;
    check(ctx && EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,key.get())==1 &&
          EVP_DigestSign(ctx.get(),sig,&size,reinterpret_cast<const unsigned char*>(wire.data()),wire.size())==1);
    return wire+"."+encode({reinterpret_cast<const char*>(sig),size});
  };
  int uses=0;
  auto consume=[&](const a::Request&){return ++uses==1;};
  auto wire=token(60);
  check(!a::authorize(token(61),issuer,req,110,consume));
  check(!a::authorize(wire,issuer,req,160,consume));
  auto other=req;other.region="PL";
  check(!a::authorize(wire,issuer,other,110,consume));
  other=req;other.operation="vpn.connect";
  check(!a::authorize(wire,issuer,other,110,consume));
  other=req;other.nonce=a::challenge();
  check(!a::authorize(wire,issuer,other,110,consume));
  check(uses==0 && a::authorize(wire,issuer,req,110,consume));
  check(!a::authorize(wire,issuer,req,110,consume));
  req.operation="vpn.connect";
  uses=0;
  check(a::lease_message(req)=="FortisAuth agent lease v2\n"+req.data());
  check(!a::inspect_lease(token(60),issuer,req,110));
  for(auto limits:{" 1500 0"," 1499 1500"," 01500 1500"," 1500 7500000001"," 1500 1500 extra"})
    check(!a::authorize_lease(token(60,limits),issuer,req,110,consume));
  const std::string previous(64,'c');
  check(a::renewal_message(req,previous)=="FortisAuth agent renewal v3\n"+req.data()+" "+previous);
  const auto extension=token(60," "+previous+" 1500 30000",true);
  check(!a::inspect_lease(extension,issuer,req,110));
  check(!a::inspect_lease(extension,issuer,req,110,std::string(64,'d')));
  check(!a::inspect_lease(extension,issuer,req,110,req.nonce));
  check(!a::inspect_lease(extension,issuer,req,160,previous));
  auto continued=a::inspect_lease(extension,issuer,req,110,previous);
  check(continued && continued->bytes==30000);
  const auto lease=token(60," 1500 7500000000");
  check(!a::inspect(lease,issuer,req,110));
  check(!a::inspect_lease(lease,issuer,req,160));
  auto accepted=a::authorize_lease(lease,issuer,req,110,consume);
  check(accepted && accepted->bytes==7500000000ULL && accepted->bytes_per_second==1500);
  check(!a::authorize_lease(lease,issuer,req,110,consume));
  a::HybridKeys pin{};
  a::HybridProof proof{};
  std::array<unsigned char,549> secret{};
  namespace sqi=fortis::keys::primitives;
  check(sqi::SqiSignVKeyPair(pin.sqi,secret));
  decltype(key) ec(EVP_PKEY_Q_keygen(nullptr,nullptr,"EC","prime256v1"),EVP_PKEY_free);
  check(ec && EVP_PKEY_get_octet_string_param(ec.get(),OSSL_PKEY_PARAM_PUB_KEY,
    pin.p256.data(),pin.p256.size(),&n)==1 && n==65);
  auto msg=a::hybrid_message(req,pin);
  auto bytes=reinterpret_cast<const unsigned char*>(msg.data());
  check(sqi::SqiSignVSign(proof.sqi,{bytes,msg.size()},secret));
  OPENSSL_cleanse(secret.data(),secret.size());
  std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
  proof.ecdsa.resize(72);
  n=72;
  check(ctx && EVP_DigestSignInit(ctx.get(),nullptr,EVP_sha256(),nullptr,ec.get())==1 &&
    EVP_DigestSign(ctx.get(),proof.ecdsa.data(),&n,bytes,msg.size())==1);
  proof.ecdsa.resize(n);
  uses=0;
  proof.sqi[0]^=1;
  check(!a::authorize_hybrid(lease,issuer,req,110,pin,proof,consume));
  proof.sqi[0]^=1;
  proof.ecdsa.back()^=1;
  check(!a::authorize_hybrid(lease,issuer,req,110,pin,proof,consume));
  proof.ecdsa.back()^=1;
  other=req;other.nonce=a::challenge();
  check(!a::verify_hybrid(other,pin,proof));
  check(uses==0 && a::authorize_hybrid(lease,issuer,req,110,pin,proof,consume));
  check(!a::authorize_hybrid(lease,issuer,req,110,pin,proof,consume));
#ifdef __APPLE__
  try{a::sign_enclave(nullptr,req,pin);check(false);}catch(const std::invalid_argument&){}
  // Ephemeral software keys must never satisfy the hardware policy.
  int bits=256;
  auto size=CFNumberCreate(nullptr,kCFNumberIntType,&bits);
  const void* names[]={kSecAttrKeyType,kSecAttrKeySizeInBits};
  const void* values[]={kSecAttrKeyTypeECSECPrimeRandom,size};
  auto attributes=CFDictionaryCreate(nullptr,names,values,2,
    &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
  auto software=SecKeyCreateRandomKey(attributes,nullptr);
  CFRelease(attributes);
  CFRelease(size);
  check(software!=nullptr);
  try{a::sign_enclave(software,req,pin);check(false);}catch(const std::runtime_error&){}
  CFRelease(software);
#endif
}
