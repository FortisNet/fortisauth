#pragma once
#include "agent_lease.hpp"
#include "key_algorithms.h"
#include <openssl/core_names.h>
#include <openssl/params.h>

namespace fortis::auth::agent {
// Experimental second factor. The caller pins both public keys at approval.
// Public point in uncompressed SEC1 format. ECDSA signature in DER.
struct HybridKeys {
  std::array<unsigned char,65> p256;
  std::array<unsigned char,169> sqi;
};
struct HybridProof {
  keys::Bytes ecdsa;
  std::array<unsigned char,406> sqi;
};
inline std::string hybrid_message(const Request& req,const HybridKeys& pin) {
  return "FortisAuth agent hybrid v1\n"+hex(pin.p256)+" "+hex(pin.sqi)+"\n"+lease_message(req);
}
inline bool verify_hybrid(const Request& req,const HybridKeys& pin,const HybridProof& proof) {
  if(!req.valid() || req.operation!="vpn.connect" || pin.p256[0]!=4 ||
     proof.ecdsa.size()<8 || proof.ecdsa.size()>72)return false;
  const auto data=hybrid_message(req,pin);
  const auto bytes=reinterpret_cast<const unsigned char*>(data.data());
  char group[]="prime256v1";
  auto point=pin.p256;
  OSSL_PARAM params[]={
    OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,group,0),
    OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,point.data(),point.size()),
    OSSL_PARAM_construct_end()
  };
  std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)> importer(
    EVP_PKEY_CTX_new_from_name(nullptr,"EC",nullptr),EVP_PKEY_CTX_free);
  EVP_PKEY* pub=nullptr;
  if(!importer || EVP_PKEY_fromdata_init(importer.get())!=1 ||
     EVP_PKEY_fromdata(importer.get(),&pub,EVP_PKEY_PUBLIC_KEY,params)!=1)return false;
  std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(pub,EVP_PKEY_free);
  std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
  return ctx && EVP_DigestVerifyInit(ctx.get(),nullptr,EVP_sha256(),nullptr,key.get())==1 &&
    EVP_DigestVerify(ctx.get(),proof.ecdsa.data(),proof.ecdsa.size(),bytes,data.size())==1 &&
    keys::primitives::SqiSignVVerify(proof.sqi,{bytes,data.size()},pin.sqi);
}
// The caller owns a pending challenge. Consume only after both proofs pass.
inline std::optional<Lease> authorize_hybrid(std::string_view jwt,std::span<const unsigned char> issuer,
    const Request& req,long long now,const HybridKeys& pin,const HybridProof& proof,const Consume& consume) {
  auto lease=inspect_lease(jwt,issuer,req,now);
  if(!lease || !consume || !verify_hybrid(req,pin,proof) || !consume(req))return {};
  return lease;
}
}
