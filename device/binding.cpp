#include <fortisauth/device.hpp>
#include <fortisauth/key_algorithms.h>
#include <algorithm>
#include <array>
#include <string_view>
#include <pthread.h>

namespace {
using namespace fortis::auth;
using namespace fortis::keys::primitives;
constexpr std::string_view label="FortisAuth/device-binding/v1/account.fortisnet.io/vpn/P256/SQIsign-V\n";
constexpr uint8_t prefix[]{0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,
                            0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0,4};
bool valid(std::span<const uint8_t> der) {
  return der.size()==91 && std::equal(std::begin(prefix),std::end(prefix),der.begin());
}
auto message(std::span<const uint8_t> der) {
  std::array<uint8_t,label.size()+91> out{};
  std::copy(der.begin(),der.end(),std::copy(label.begin(),label.end(),out.begin()));
  return out;
}
struct Request {
  std::span<const uint8_t,91> der;
  std::span<uint8_t,device_identity_size> identity;
  std::span<uint8_t,device_binding_size> binding;
  bool create, ok=false;
};
void* run(void* arg) {
  auto& r=*static_cast<Request*>(arg);
  auto pub=r.identity.first<169>();
  auto secret=r.identity.last<549>();
  if (r.create && !SqiSignVKeyPair(pub,secret)) return nullptr;
  r.binding[0]=1;
  std::copy(pub.begin(),pub.end(),r.binding.begin()+1);
  r.ok=SqiSignVSign(r.binding.last<406>(),message(r.der),secret) && VerifyDevice(r.der,r.binding);
  return nullptr;
}
}
bool fortis::auth::VerifyDevice(std::span<const uint8_t> der,std::span<const uint8_t> binding) noexcept {
  return valid(der) && binding.size()==device_binding_size && binding.front()==1 &&
         SqiSignVVerify(binding.last(406),message(der),binding.subspan(1,169));
}
extern "C" __attribute__((visibility("default"),used))
int fortis_device_bind_v1(const uint8_t* spki,uint8_t* identity,uint8_t* binding,int create) {
  if (!spki || !identity || !binding || (create!=0 && create!=1)) return 0;
  Request request{std::span<const uint8_t,91>(spki,91),
    std::span<uint8_t,device_identity_size>(identity,device_identity_size),
    std::span<uint8_t,device_binding_size>(binding,device_binding_size),create==1};
  if (!valid(request.der)) return 0;
  // Mobile isolate stacks can be smaller than the reference signer's requirement.
  pthread_attr_t attr;
  if (pthread_attr_init(&attr)) return 0;
  pthread_t worker;
  bool started=!pthread_attr_setstacksize(&attr,8*1024*1024) && !pthread_create(&worker,&attr,run,&request);
  pthread_attr_destroy(&attr);
  return started && !pthread_join(worker,nullptr) && request.ok;
}
