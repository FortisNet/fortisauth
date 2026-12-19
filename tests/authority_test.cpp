#include <fortisauth/authority.hpp>
#include <array>
#include <iostream>
#include <stdexcept>

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
static void check(bool ok) { if (!ok) throw std::runtime_error("authority fixture"); }
static std::string hex(const unsigned char* buf,size_t n) {
  constexpr char digits[]="0123456789abcdef";
  std::string out;
  for(size_t i=0;i<n;++i) { out+=digits[buf[i]>>4]; out+=digits[buf[i]&15]; }
  return out;
}
static std::string sign(EVP_PKEY* k,const std::string& msg) {
  std::array<unsigned char,4627> signature{};
  size_t size=signature.size();
  std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
  check(ctx && EVP_DigestSignInit(ctx.get(),nullptr,nullptr,nullptr,k)==1 &&
    EVP_DigestSign(ctx.get(),signature.data(),&size,reinterpret_cast<const unsigned char*>(msg.data()),msg.size())==1);
  return hex(signature.data(),size)+"\n";
}
int main() {
  using fortis::auth::VerifyAuthorityBundle;
  Key ed(EVP_PKEY_Q_keygen(nullptr,nullptr,"ED25519"),EVP_PKEY_free);
  Key pq(EVP_PKEY_Q_keygen(nullptr,nullptr,"ML-DSA-87"),EVP_PKEY_free);
  std::array<unsigned char,2614> der{};
  size_t n=32;
  check(ed && pq && EVP_PKEY_get_raw_public_key(ed.get(),der.data(),&n)==1);
  auto roots=hex(der.data(),n);
  auto wire="FortisAuth-Authority-v1 https://account.fortisnet.io vpn 1 1800000000 1800000100 "+
    std::string(64,'a')+" "+std::string(64,'b')+"\n";
  wire+=sign(ed.get(),wire);
  check(VerifyAuthorityBundle(wire,roots).has_value());
  unsigned char* cursor=der.data();
  check(i2d_PUBKEY(pq.get(),nullptr)==int(der.size()) && i2d_PUBKEY(pq.get(),&cursor)==int(der.size()));
  roots+="\n"+hex(der.data(),der.size());
  check(!VerifyAuthorityBundle(wire,roots));
  wire+="FortisAuth-Authority-v2 ML-DSA-87 ";
  wire+=sign(pq.get(),wire);
  check(VerifyAuthorityBundle(wire,roots).has_value());
  check(!VerifyAuthorityBundle(wire,roots.substr(0,64)));
  wire[wire.size()-2]^=1;
  check(!VerifyAuthorityBundle(wire,roots));
  wire[wire.size()-2]^=1;
  wire[wire.find('\n')+1]^=1;
  check(!VerifyAuthorityBundle(wire,roots));
  std::cout<<"Dual offline authority verified\n";
}
#else
int main(){return 77;}
#endif
