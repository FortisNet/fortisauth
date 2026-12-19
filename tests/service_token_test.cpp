#include <fortisauth/authority.hpp>
// A synthetic account-page signing fixture. No private key is stored.
#include <fortisauth/product.hpp>
#include <array>
#include <stdexcept>

int main() {
  using fortis::auth::VerifyServiceToken;
  const std::array<unsigned char, 32> key{38,220,64,47,202,117,220,164,167,192,249,180,118,37,84,153,156,128,211,179,225,245,197,105,254,150,142,167,119,176,27,159};
  const std::string jwt = "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiZm9ydGlzYXV0aC1zZXJ2aWNlLXYxK2p3dCJ9.eyJpc3MiOiJodHRwczovL2FjY291bnQuZm9ydGlzbmV0LmlvIiwiYXVkIjoiMTkyLjAuMi4xIiwic2VydmljZSI6InZwbi5ncmFudHMiLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwMDAwMDkwMCwiZGF0YSI6IkZvcnRpc1dpcmUtdjEgMTkyLjAuMi4xIDEyMyAxODAwMDAwMDAwXG4ifQ.ldE6BrjI958KUNR5pJ4pZhsrjiZH5UlSplaw4NvGmTy-Ebexp2WTC7uUMOyc6_S2AeYyjKMLjN7wuXlZgcyVCw";
  const auto check = [](bool result) {
    if (!result) throw std::runtime_error("service credential mismatch");
  };
  const std::string root = "604708c4ee94bcab85c9c19e58f76e0c4ec4fa1d9689cfff708e8832393dcd3e";
  const std::string bundle = "FortisAuth-Authority-v1 https://account.fortisnet.io vpn 42 1800000000 1800000100 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n495db2a1899408426bd09597d819d174ea2081c8ba15efadcb2abc8a2ca5b4328acac9ef964fa6da48bb0bde571ab7d01bb1f8bed54b5e011c8da18baffc2406\n";
  const auto keys = fortis::auth::AuthenticateAuthority(bundle,root);
  check(keys && keys->revision==42 && keys->current(1800000000) &&
        !keys->current(1800000100) && !keys->current(1799999999));
  check(!fortis::auth::AuthenticateAuthority(bundle,std::string(64,'c')));
  check(!fortis::auth::AuthenticateAuthority(bundle+"x",root));
  auto tampered=bundle;
  tampered[60]^=1;
  check(!fortis::auth::AuthenticateAuthority(tampered,root));
  const std::array<unsigned char,32> product_key{37,247,186,156,209,162,205,37,243,25,54,98,160,226,255,171,218,49,119,12,233,185,220,184,58,30,41,75,132,86,188,238};
  const std::string product_token = "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiZm9ydGlzYXV0aC1zZXJ2aWNlLXYxK2p3dCJ9.eyJpc3MiOiJodHRwczovL2FjY291bnQuZm9ydGlzbmV0LmlvIiwiYXVkIjoidnBuIiwic2VydmljZSI6InByb2R1Y3QuYWNjZXNzIiwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDAwMDA5MDAsImRhdGEiOiJmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIDMifQ.w763jH4VNL57l_Npf3go8tawflE7Udgwlj8z_nMk_gKkSSDIia-w9yMrU2JbAYKydSpLQpen77yvJUAEPzEKBA";
  auto product = [&](std::string_view audience, char identity, long long at) {
    return fortis::auth::VerifyProduct(product_token, product_key, audience, std::string(64,identity), at);
  };
  const auto grant = product("vpn",'f',1800000000);
  check(grant && grant->id==std::string(32,'0') && grant->device_limit==3 && grant->expires==1800000900);
  check(!product("vpn",'f',1800000900) && !product("vpn",'f',1799999999));
  check(!product("ai",'f',1800000000) && !product("vpn",'a',1800000000));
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
