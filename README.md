# FortisAuth

A shared C++23 library for FortisNet identity and authentication. A service can verify that a peer controls all three registered signing keys without receiving private keys or contacting the account service for each challenge.

**Developer preview.** The identity code comes from [Node OS](https://github.com/FortisNet/node-os/tree/99dd57ae70a6ff49e6cdead5db98d157368c9153/keys). The channel-bound challenge protocol is new and needs independent review before production use. Existing deployments still use their own authentication paths.

## Responsibilities

| Component | Responsibility |
| --- | --- |
| FortisAuth | FDM2 public manifests, pq2 DIDs, labelled signatures, machine statements, log verification and one-time challenges |
| [Node OS](https://github.com/FortisNet/node-os) | Private key custody, signing service, sequence counters and signing logs |
| [Node](https://github.com/FortisNet/node) | Service registration, peer policy and deciding which identities to trust |
| Account and service issuers | Subscriptions, device limits, delegation, expiry and revocation |
| [FortisWire](https://github.com/FortisNet/fortiswire) | Tunnel handshake, session keys, encryption, replay protection and packet forwarding |

The three-signature profile requires ML-DSA-87, SQIsign-V and secp256k1 together. Use it during authentication in userspace. Keep per-packet processing in the transport. A valid proof establishes key possession. Each service still checks the requested permission and current entitlement.

## Build and test

Use a 64-bit Linux or macOS host, CMake 3.24+, C11 and C++23 compilers, and Python 3 for the Mbed TLS build. CMake checks the SHA-256 digest of the Mbed TLS 3.6.7 archive. For offline builds pass `-DFORTISAUTH_MBEDTLS_ARCHIVE=/absolute/path/mbedtls-3.6.7.tar.bz2` during configuration.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel --target fortisauth_tests
ctest --test-dir build --output-on-failure
```

For a standalone consumer, use `add_subdirectory(fortisauth)`, link `FortisAuth::auth` and include [fortisauth/auth.hpp](include/fortisauth/auth.hpp). Use one copy of the key client headers and one compatible Mbed TLS configuration per binary. Allow at least 512 KiB of thread stack for verification and 2 MiB for signing.

## Authentication flow

1. Provision a trusted peer record with a DID, machine ID and three runtime public keys. Validate the machine statement and pin the runtime keys through an authenticated registry.
2. Establish an authenticated secure channel. Both endpoints derive the same connection-specific binding locally.
3. The verifier creates a challenge. The signer checks the intended service, identity, binding and clock before calling the key service.
4. The verifier accepts the three proofs once and applies service policy. A reconnect requires another challenge.

```cpp
// Verifier
fortis::auth::Challenge challenge(trusted, "vpn", localBinding, issued);
send(challenge.message());

// Signer on the other endpoint
auto proof = fortis::auth::Respond(keyClient, received, localPeer, "vpn", ownBinding, now);
if (proof) sendProof(*proof);

// Original verifier on the same channel
if (challenge.Accept(receivedProof, currentTime())) checkServicePermissions();
```

The example omits transport and enrollment. Read the [protocol and deployment notes](docs/protocol.md) and [tests](tests/auth_test.cpp) before integrating.

[Apache 2.0](LICENSE) · [Upstream notices](NOTICE) · [Dependency inventory](third_party/crypto/MANIFEST.json)

## Integrations

See the [integration and review guide](docs/integration.md) for Node OS and Node registration, QR pairing and the optional FortisWire service JWT. To run the OpenSSL 3 adapter tests, configure with `-DFORTISAUTH_TEST_SERVICE_TOKEN=ON`, build both `fortisauth_tests` and `fortisauth_token_tests`, then run CTest.

### Product access v1

The optional OpenSSL adapter in [product.hpp](include/fortisauth/product.hpp)
checks a canonical service JWT from the account issuer with service
`product.access`. The verifier supplies the expected product audience,
trusted Ed25519 public key, current Unix time and lowercase SHA-256 digest
of the authenticated device's DER SubjectPublicKeyInfo. The signed data is
exactly 99 ASCII bytes, consisting of the 64-character digest, one space,
a random 32-character lowercase hexadecimal proof ID, one space and a
single device-limit digit from 1 through 9. The VPN accepts at most three.
The caller must authenticate key possession and enforce revocation,
service policy and route exclusivity. See the [synthetic compatibility
vector](tests/service_token_test.cpp).
