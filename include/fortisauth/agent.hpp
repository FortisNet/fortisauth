#pragma once
// Agent v1 is a proof-of-possession profile for individual control requests.
// The caller owns key custody, nonce storage, revocation and execution.
#include "service_token.hpp"
#include <array>
#include <functional>
#include <stdexcept>
#include <openssl/rand.h>

namespace fortis::auth::agent {
struct Request {
  std::string identity, operation, region, nonce;
  bool valid() const {
    const auto hex=[](const std::string& value) {
      return value.size()==64 && value.find_first_not_of("0123456789abcdef")==value.npos;
    };
    return hex(identity) && hex(nonce) && region.size()==2 &&
      region.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ")==region.npos &&
      (operation=="vpn.status" || operation=="vpn.connect" || operation=="vpn.disconnect");
  }
  std::string data() const {
    if(!valid()) throw std::invalid_argument("invalid agent request");
    return identity+" "+operation+" "+region+" "+nonce;
  }
  std::string message() const {return "FortisAuth agent request v1\n"+data();}
};

inline std::string hex(std::span<const unsigned char> bytes) {
  constexpr char digits[]="0123456789abcdef";
  std::string result;
  for(auto b:bytes) {result+=digits[b>>4]; result+=digits[b&15];}
  return result;
}

inline std::string challenge() {
  std::array<unsigned char,32> bytes{};
  if (RAND_bytes(bytes.data(),bytes.size())!=1) throw std::runtime_error("entropy unavailable");
  return hex(bytes);
}

// A signing callback can use a hardware key or a platform credential service.
using Signature=std::array<unsigned char,64>;
using Signer=std::function<Signature(std::string_view)>;
inline std::string prove(const Request& request,const Signer& sign) {
  const auto signature=sign(request.message());
  return hex(signature);
}

// Use a trusted issuer pin and the resource's own expected request. The
// consume callback must atomically check freshness and remove a pending nonce.
using Consume=std::function<bool(const Request&)>;
inline bool inspect(std::string_view jwt,std::span<const unsigned char> issuer,
                      const Request& expected,long long now) {
  if(!expected.valid())return false;
  const auto token=VerifyServiceToken(jwt,issuer,"agent.v1","vpn-control",now);
  return token && token->expires-token->issued<=60 && token->data==expected.data();
}
inline bool authorize(std::string_view jwt,std::span<const unsigned char> issuer,
                      const Request& expected,long long now,const Consume& consume) {
  return consume && inspect(jwt,issuer,expected,now) && consume(expected);
}
}
