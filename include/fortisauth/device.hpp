#pragma once
#include <cstdint>
#include <span>
namespace fortis::auth {
// The verifier receives the exact canonical P-256 SPKI from the platform or DTLS.
inline constexpr unsigned device_binding_size = 1+169+406;
inline constexpr unsigned device_identity_size = 169+549;
bool VerifyDevice(std::span<const uint8_t> spki, std::span<const uint8_t> binding) noexcept;
}
// A fixed-size C boundary for native mobile callers. No global key or handle.
extern "C" int fortis_device_bind_v1(const uint8_t* spki, uint8_t* identity, uint8_t* binding, int create);
