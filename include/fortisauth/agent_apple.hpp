#pragma once
#ifdef __APPLE__
#include "agent_hybrid.hpp"
#include <Security/Security.h>
namespace fortis::auth::agent {
// Provisioning and user-presence policy belong to the platform key service.
// Refuse software keys. Never copy private key bytes into the agent.
inline keys::Bytes sign_enclave(SecKeyRef key,const Request& req,const HybridKeys& pin) {
  if(!key)throw std::invalid_argument("missing Secure Enclave key");
  const auto msg=hybrid_message(req,pin);
  std::unique_ptr<const __CFDictionary,decltype(&CFRelease)> attrs(SecKeyCopyAttributes(key),CFRelease);
  auto token=attrs?CFDictionaryGetValue(attrs.get(),kSecAttrTokenID):nullptr;
  if(!token || !CFEqual(token,kSecAttrTokenIDSecureEnclave))
    throw std::runtime_error("Secure Enclave required");
  using Data=std::unique_ptr<const __CFData,decltype(&CFRelease)>;
  Data data(CFDataCreate(nullptr,reinterpret_cast<const UInt8*>(msg.data()),msg.size()),CFRelease);
  if(!data)throw std::bad_alloc();
  Data sig(SecKeyCreateSignature(key,kSecKeyAlgorithmECDSASignatureMessageX962SHA256,data.get(),nullptr),CFRelease);
  if(!sig)throw std::runtime_error("hardware signature unavailable");
  auto first=CFDataGetBytePtr(sig.get());
  return {first,first+CFDataGetLength(sig.get())};
}
}
#endif
