#include "fortisauth/agent.hpp"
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
  auto token=[&](int ttl){
    using jwt_detail::encode;
    auto head=encode(R"({"alg":"Ed25519","typ":"fortisauth-service-v1+jwt"})");
    auto body=encode(std::string(R"({"iss":"https://account.fortisnet.io","aud":"vpn-control","service":"agent.v1","iat":100,"exp":)")+
      std::to_string(100+ttl)+R"(,"data":")"+req.data()+"\"}");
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
}
