// A synthetic account-page signing fixture. No private key is stored.
#include <fortisauth/service_token.hpp>
#include <array>
#include <stdexcept>

int main() {
  using fortis::auth::VerifyServiceToken;
  const std::array<unsigned char, 32> key{38,220,64,47,202,117,220,164,167,192,249,180,118,37,84,153,156,128,211,179,225,245,197,105,254,150,142,167,119,176,27,159};
  const std::string jwt = "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiZm9ydGlzYXV0aC1zZXJ2aWNlLXYxK2p3dCJ9.eyJpc3MiOiJodHRwczovL2FjY291bnQuZm9ydGlzbmV0LmlvIiwiYXVkIjoiMTkyLjAuMi4xIiwic2VydmljZSI6InZwbi5ncmFudHMiLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwMDAwMDkwMCwiZGF0YSI6IkZvcnRpc1dpcmUtdjEgMTkyLjAuMi4xIDEyMyAxODAwMDAwMDAwXG4ifQ.ldE6BrjI958KUNR5pJ4pZhsrjiZH5UlSplaw4NvGmTy-Ebexp2WTC7uUMOyc6_S2AeYyjKMLjN7wuXlZgcyVCw";
  const auto check = [](bool result) {
    if (!result) throw std::runtime_error("service credential mismatch");
  };
  auto verify = [&](std::string_view token, long long now) {
    return VerifyServiceToken(token, key, "vpn.grants", "192.0.2.1", now);
  };
  const auto valid = verify(jwt, 1800000000);
  check(valid && valid->issued == 1800000000 && valid->expires == 1800000900 &&
        valid->data == "FortisWire-v1 192.0.2.1 123 1800000000\n");
  check(verify(jwt, 1800000899).has_value());
  check(!verify(jwt, 1799999999) && !verify(jwt, 1800000900));
  check(!VerifyServiceToken(jwt, key, "ai", "192.0.2.1", 1800000000));
  check(!VerifyServiceToken(jwt, key, "vpn.grants", "192.0.2.2", 1800000000));
  check(!verify(jwt+"=",1800000000) && !verify(jwt+".",1800000000));
  check(!verify(std::string(4097,'a'),1800000000));
  for (size_t i = 0; i < jwt.size(); ++i) {
    auto changed = jwt;
    changed[i] ^= 1;
    check(!verify(changed,1800000000));
    check(!verify(std::string_view(jwt).substr(0,i),1800000000));
  }
}
