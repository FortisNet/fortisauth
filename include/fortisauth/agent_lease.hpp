#pragma once
#include "agent.hpp"

namespace fortis::auth::agent {
// Only the explicitly metered profile may create a tunnel. A v1 control
// decision cannot be upgraded by attaching unsigned resource limits.
struct Lease {
  long long expires;
  unsigned bytes_per_second;
  unsigned long long bytes;
};
inline std::string lease_message(const Request& request) {
  if(request.operation!="vpn.connect") throw std::invalid_argument("lease requires connect");
  return "FortisAuth agent lease v2\n"+request.data();
}
inline bool valid_previous(const Request& req,std::string_view previous) {
  return previous.size()==64 && previous!=req.nonce &&
    previous.find_first_not_of("0123456789abcdef")==previous.npos;
}
inline std::string renewal_message(const Request& req,std::string_view previous) {
  if(req.operation!="vpn.connect" || !valid_previous(req,previous))
    throw std::invalid_argument("invalid renewal");
  return "FortisAuth agent renewal v3\n"+req.data()+" "+std::string(previous);
}
inline std::optional<Lease> inspect_lease(std::string_view jwt,
    std::span<const unsigned char> issuer,const Request& request,long long now,std::string_view previous={}) {
  if(!request.valid() || request.operation!="vpn.connect")return {};
  if(!previous.empty() && !valid_previous(request,previous))return {};
  const auto token=VerifyServiceToken(jwt,issuer,previous.empty()?"agent.v2":"agent.v3","vpn-control",now);
  if(!token || token->expires-token->issued>60)return {};
  const auto prefix=request.data()+" "+(previous.empty()?"":std::string(previous)+" ");
  if(!token->data.starts_with(prefix))return {};
  std::string_view fields(token->data);
  fields.remove_prefix(prefix.size());
  Lease lease{token->expires,0,0};
  auto read=[](std::string_view s,auto& out){
    if(s.empty() || s.front()=='0')return false;
    auto [end,err]=std::from_chars(s.data(),s.data()+s.size(),out);
    return err==std::errc{} && end==s.data()+s.size();
  };
  const auto sep=fields.find(' ');
  if(sep==fields.npos || !read(fields.substr(0,sep),lease.bytes_per_second) ||
     !read(fields.substr(sep+1),lease.bytes) || lease.bytes_per_second<1500 ||
     lease.bytes_per_second>125000000 || lease.bytes<1500 || lease.bytes>7500000000ULL)return {};
  return lease;
}
inline std::optional<Lease> authorize_lease(std::string_view jwt,std::span<const unsigned char> issuer,
    const Request& request,long long now,const Consume& consume) {
  const auto lease=inspect_lease(jwt,issuer,request,now);
  if(!lease || !consume || !consume(request))return {};
  return lease;
}
}
