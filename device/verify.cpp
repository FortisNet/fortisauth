#include <fortisauth/device.hpp>
#include <array>
#include <iostream>
#include <string_view>
using namespace fortis::auth;
int main(int argc, char** argv) {
  std::array<uint8_t,91> der{};
  std::array<uint8_t,device_binding_size> binding{};
  auto read=[](auto& a){return bool(std::cin.read(reinterpret_cast<char*>(a.data()),a.size()));};
  if (argc==1) return !(read(der) && read(binding) && std::cin.peek()==EOF && VerifyDevice(der,binding));
  if (argc!=2) return 1;
  std::array<uint8_t,device_identity_size> key{};
  if (std::string_view(argv[1])=="--fixture") {
    if (!read(der) || !fortis_device_bind_v1(der.data(),key.data(),binding.data(),1)) return 1;
    std::cout.write(reinterpret_cast<const char*>(binding.data()),binding.size());
    return !std::cout;
  }
  if (std::string_view(argv[1])!="--test") return 1;
  der={0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,
       0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0,4};
  if (!fortis_device_bind_v1(der.data(),key.data(),binding.data(),1) || !VerifyDevice(der,binding)) return 1;
  der.back()^=1;
  if (VerifyDevice(der,binding) || !fortis_device_bind_v1(der.data(),key.data(),binding.data(),0)) return 1;
  binding.back()^=1;
  if (VerifyDevice(der,binding)) return 1;
  binding[0]=2;
  return VerifyDevice(der,binding);
}
