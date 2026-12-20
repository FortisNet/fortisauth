# FortisAuth

[AI agents · C++23 SDK and headless CLI](docs/agents.md) covers passkey-approved permissions, workload identities, single-use control requests and automatic metered lease renewal in the local lab.

FortisAuth is a C++23 library for checking identity and signed permissions across FortisNet. A VPN connection illustrates the two questions it helps answer.

- **Authentication** asks whether the connecting device controls the private key it claims to own.
- **Authorization** asks whether that device may use the VPN right now.

The [default direct VPN profile](#default-vpn-device-binding-and-optional-dual-authority) uses SQIsign-V for a post-quantum enrollment signature and P-256 for live device authentication.

Imagine that you have a VPN subscription on your phone and want to add your laptop. **Your phone approves the laptop. The laptop creates its own key. The account publisher signs a separate, short-lived permission for the laptop.** You can later revoke the laptop without copying or replacing the phone's private key.

**Architecture guide** · [View the five diagrams](docs/access-flow.md) · [Local routes, signed device registry and trust guide](docs/local-gateway.md) · [Earlier design PDF](docs/fortisauth-flow.pdf)

[First connection](#first-connection) · [Inside a JWT](#inside-a-product-jwt) · [Add a device](#add-a-device-by-qr-code) · [Delegation](#can-one-jwt-sign-another-jwt) · [Renewal](#renewal-and-revocation) · [Failover](#gateway-allocation-and-failover) · [Build](#build-and-test)

> **Developer preview.** This guide describes the staged direct VPN profile in the companion account, FortisWire and Flutter repositories. The client enables it with `FORTIS_DIRECT_PRODUCT`. Existing enrolled clients can use different profiles. The three-key machine challenge is a separate protocol that still needs independent review.

## Who trusts whom?

A **private key** creates signatures. Its matching **public key** lets others check them. A **signature** covers specific bytes. Changing the permission or its expiry invalidates the signature. A **fingerprint** is a fixed-size value computed from a key so two computers can compare it. An **issuer** is the authority that signs a permission. A **gateway** is the server that accepts VPN traffic and forwards it to the internet.

```mermaid
flowchart LR
    User["Account holder"] -->|Approves sign-in| Account["Account service"]
    Account -->|Eligible device request| Publisher["Isolated publisher"]
    Publisher -->|Signed permission via account API| Device["VPN app"]
    Publisher -->|Signed withdrawal updates| Gateway["FortisWire gateway"]
    Device -->|Permission and proof of key ownership| Gateway
    Directory["VPN directory"] -->|Locations and load| Device
    Gateway -->|Authorized traffic| Internet["Internet"]
```

| Component | What it does | What stays private |
| --- | --- | --- |
| [Account service](https://account.fortisnet.io) | Checks sign-in, subscription, device limits and pairing requests | Account sessions and billing records |
| Account publisher | Signs device permissions and gateway updates | Issuer signing keys |
| [VPN app](https://github.com/FortisNet/vpn) | Proves device identity and keeps a local copy of its credentials | Device private key in Android Keystore or Apple Secure Enclave |
| [VPN directory](https://vpn.fortisnet.io) | Helps the app choose a location and gateway | The directory needs no device signing key |
| [FortisWire](https://github.com/FortisNet/fortiswire) | Authenticates the tunnel, verifies access locally and forwards packets | Tunnel session keys |
| FortisAuth | Supplies the verification routines used by the caller | Verification needs only trusted public keys |

The issuer's public key must reach the gateway through trusted configuration. Accepting a key supplied by the connecting client would let that client invent its own issuer.

## First connection

A **JSON Web Token (JWT)** is a set of statements called *claims*. The product JWT says which device may use which service and for how long. The app also has an account session for interacting with the portal. The app presents the product proof to the gateway and keeps the account session private.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant App as VPN app
    participant API as Account service
    participant Issuer as Publisher
    participant GW as VPN gateway
    User->>App: Sign in and select a gateway
    App->>App: Create or reuse the device key
    App->>API: POST /v1/vpn/challenge
    API-->>App: One-time random challenge
    App->>API: POST /v1/vpn/bind with key, signature and product
    API->>API: Check session, signed registry, entitlement and quota
    API->>Issuer: Queue an eligible request
    Issuer-->>API: Signed product JWT and client certificate
    API-->>App: Device-bound VPN credential
    App->>App: Load catalogue pins under the provisioned gateway CA
    App->>GW: Establish DTLS and prove possession of the key
    App->>GW: Send JWT inside the encrypted control channel
    GW->>GW: Check signature, key, time and withdrawals. Claim local route
    alt All checks pass
        GW-->>App: Activate the tunnel route
    else Access denied
        GW-->>App: Reject the connection
    end
```

In the diagrams, **API** means the set of requests the app can send to a service. A **challenge** is a fresh random value. Signing it shows that the device can use the private key now. The bind challenge expires after two minutes and is consumed on success. The device signs the UTF-8 message `FortisNet device v1\n` followed by the challenge. Here and below, `\n` means one newline byte.

**DTLS** secures a connection over datagrams such as UDP packets. The client checks the gateway against a saved certificate, called a *pin*. A certificate links a public key to an identity under the signature of a trusted authority. The gateway checks the client certificate and the handshake signature. It then computes the fingerprint of the public key it actually authenticated and compares it with the JWT. Copying a JWT to a second laptop leaves that laptop unable to prove possession of the original key.

The direct path skips the VPN website's `/api/enroll` and `/api/lease` requests. The account service still handles initial sign-in, device binding and renewal. The gateway checks admission in userspace. The kernel packet path handles traffic after admission and never needs the account signing key.

## Inside a product JWT

The signed format has three parts separated by dots. The header identifies the format, the payload contains the claims, and the signature protects both. Base64url is a way to represent bytes as text. **Anyone holding this JWT can decode its claims.** Keep tokens, pairing secrets and full request bodies out of logs. See [RFC 7515, compact signatures](https://www.rfc-editor.org/rfc/rfc7515.html#section-3.1).

```text
base64url(header) . base64url(payload) . base64url(signature)
└──────────── signed bytes ───────────┘
```

FortisAuth v1 expects this exact protected header.

```json
{"alg":"Ed25519","typ":"fortisauth-service-v1+jwt"}
```

Here is the decoded payload from the [synthetic test vector](tests/service_token_test.cpp), spaced for reading. The wire format uses compact JSON and the field order shown. The sample fingerprint and proof ID are deliberately repetitive.

```json
{
  "iss": "https://account.fortisnet.io",
  "aud": "vpn",
  "service": "product.access",
  "iat": 1800000000,
  "exp": 1800000900,
  "data": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff 00000000000000000000000000000000 3"
}
```

| Claim | Question | Meaning in this example |
| --- | --- | --- |
| `iss` | Who issued it? | The configured FortisNet account issuer |
| `aud` | Which product may accept it? | VPN. An AI service expecting `ai` must reject it |
| `service` | What kind of message is it? | A product permission. A gateway update uses `vpn.grants` |
| `iat` | When did it start? | Unix time in seconds |
| `exp` | When does it stop? | Exactly 900 seconds later. At that second the token is already invalid |
| `data` | Which device, proof and limit? | Three fields described below |

The `data` string occupies exactly **99 ASCII bytes**.

| Byte positions, starting at 0 | Contents |
| --- | --- |
| 0–63 | Lowercase hexadecimal SHA-256 fingerprint of the device's public key in DER SubjectPublicKeyInfo (SPKI) format. SPKI is a standard encoding of a public key and its algorithm |
| 64 and 97 | One ordinary space at each position |
| 65–96 | Random 128-bit proof ID written as 32 lowercase hexadecimal characters. A withdrawal can name this ID |
| 98 | One device-limit digit. The generic parser accepts 1–9. The VPN profile accepts at most 3 |

The [service verifier](include/fortisauth/service_token.hpp) accepts up to 4,096 bytes. The direct VPN control message allows at most 768 bytes for the JWT. The [product verifier](include/fortisauth/product.hpp) returns the proof ID, expiry and limit. Its caller must still enforce the product's policy.

```mermaid
flowchart TD
    A["Authenticate the peer in DTLS"] --> B{"Expected signature, issuer, type and audience?"}
    B -->|Yes| C{"Issued already, unexpired and within the signed service lifetime limit?"}
    C -->|Yes| D{"Authenticated key matches the fingerprint?"}
    D -->|Yes| E{"Valid VPN limit, fresh checkpoint and proof still allowed?"}
    E -->|Yes| F{"Local slot available to this device?"}
    F -->|Yes| G["Allow the route"]
    B -->|No| X["Deny access"]
    C -->|No| X
    D -->|No| X
    E -->|No| X
    F -->|No| X
```

Supply the expected audience and trusted key from local policy. Derive the device fingerprint from the authenticated handshake. Reading these values from the unverified token would defeat the comparison. See [JWT validation guidance](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.12).

## Add a device by QR code

Suppose your phone is already signed in and your new laptop needs access. The QR code identifies a request. The laptop keeps a separate secret that it needs to finish pairing.

```mermaid
sequenceDiagram
    autonumber
    participant Laptop as New laptop
    participant Account as Account service
    participant Phone as Trusted browser on phone
    Laptop->>Laptop: Create a P-256 key pair
    Laptop->>Account: POST /v1/auth/delegate/request with public key
    Account-->>Laptop: Request code and separate redemption secret
    Laptop-->>Phone: Display QR containing the request code
    Phone->>Account: Begin approval for the displayed code
    Account-->>Phone: Fresh WebAuthn challenge
    Phone->>Phone: Compare the code and confirm with a passkey
    Phone->>Account: Finish approval with signed response
    Laptop->>Account: POST /v1/redeem with secret, public key and signature
    Account->>Account: Verify key and consume the pairing once
    Account-->>Laptop: VPN session bound to the laptop key
    Laptop->>Account: Complete the normal product bind
    Account-->>Laptop: Laptop's own credential if eligible
```

- The laptop displays a 12-character code. The pairing lasts five minutes. Compare the code on both screens before approving.
- The phone uses a **passkey**, a credential the browser can use to sign an account challenge after user verification. This approval has at most 90 seconds and cannot outlast the pairing. A synced passkey proves account approval. It cannot identify which physical phone approved the request.
- The laptop signs `FortisNet device v1\n` followed by its redemption secret. The server checks the key recorded when the request began and consumes the pairing in the same database transaction that creates the session.
- Pairing gives the laptop a way to request access. The account service checks the plan again at bind time. With a three-device plan, a phone and laptop use two allowances. A tablet can use the third. A fourth active device must wait for an allowance to become available.

See the [QR integration guide](docs/integration.md#pair-a-second-device) for the account and browser checks.

## Can one JWT sign another JWT?

**A JWT cannot sign anything. A private key signs.** An existing JWT can provide evidence that a signer is allowed to request or delegate access. The issuer must explicitly grant that power. The current product JWT grants no permission to issue child tokens.

```mermaid
flowchart TB
    subgraph Current["Implemented today"]
      A["Phone passkey approves pairing"] --> B["Account checks the laptop key and quota"]
      B --> C["Account publisher signs laptop JWT"]
      C --> D["Gateway trusts the account issuer"]
    end
    subgraph Future["Possible future profile"]
      E["Issuer signs a delegation grant for the phone"] --> F["Phone private key signs a narrower laptop grant"]
      F --> G["Laptop proves possession of its own key"]
      G --> H["Gateway verifies the entire chain"]
    end
```

### What a parent-signed design would require

This is a design example. **The v1 verifier rejects this format.** A future implementation would need a separately versioned protocol and review.

1. The account publisher would sign a parent grant naming the phone's public key, the VPN audience, a deadline and explicit permission to delegate once.
2. The phone would verify the laptop's key and use its own authorized private key to sign a child JWT. The child would identify the laptop key and refer to the exact signed parent, for example by a digest of the parent token.
3. The laptop would present both grants and prove control of the laptop key. The gateway would verify the parent with the account public key and the child with the phone key authorized by the parent.
4. The gateway would reject broader permissions, a different product, an expired or revoked ancestor, or another generation of delegation. If the parent expires at 14:15 and the child asks for 14:30, the gateway must reject the child.
5. A trusted allocator would still need to enforce the shared device limit. Two disconnected gateways cannot tell whether the same remaining allowance was promised to two different laptops just by examining signatures.

For now, central approval and separate issuer-signed JWTs let gateways check devices independently without accepting user devices as issuers. The general idea of binding a token to a key is described in [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800.html). FortisAuth v1 uses its own `data` layout.

## Renewal and revocation

A **successor** replaces a proof for the *same* device. A **delegated credential** would authorize a *different* device. The account database's `parent_proof` field tracks renewal only.

```mermaid
sequenceDiagram
    participant VPN as Native VPN service
    participant API as Account service
    participant Pub as Publisher
    participant GW as Gateway
    VPN->>VPN: Wake with about 290 seconds remaining
    VPN->>API: POST /v1/vpn/renew with proof ID, key and signature
    API->>API: Verify device, parent, session, registry and plan
    alt Still eligible and expiry can advance
        API->>Pub: Request one successor
        Pub-->>API: New device-bound JWT and certificate
        API-->>VPN: Same route with later expiry
        VPN->>VPN: Save and use on subsequent handshakes
    else Request unavailable
        VPN->>VPN: Keep the old proof only until its deadline
    end
    Pub-->>GW: Signed checkpoint including withdrawn proof IDs
    GW->>GW: Retire revoked or expired routes
```

The native Android VPN service and Apple packet tunnel can renew while the Flutter screen is suspended. The device signs `FortisNet renewal v1\n` followed by the current proof ID. The API accepts renewal in the final five minutes while the proof remains valid. A repeated request for an eligible parent can retrieve the same successor. The account publisher signs the new JWT.

| Clock | What happens |
| --- | --- |
| Up to 15 minutes for `product.access`, one hour for VPN-only `product.session` | A proof ends at the earliest of the token limit, account session expiry and subscription expiry |
| About 290 seconds left | The running tunnel attempts renewal. It can retry after 30 seconds |
| At expiry | The old proof stops working. A device that missed renewal needs a fresh signed-in bind |
| About every 20 seconds | The staged publisher targets a new signed gateway checkpoint. Delivery can take longer |
| 65 seconds since checkpoint issue | The gateway stops accepting direct access and retires affected routes if no fresh checkpoint arrives |

A **checkpoint** is a signed update for one gateway. The `D1` marker enables direct access and introduces the list of withdrawn proof IDs. The publisher repeats relevant withdrawals so a missed update need not lose a revocation. A missing marker disables direct access. The local clock also matters. A checkpoint more than five seconds in the future fails the freshness check.

## Gateway allocation and failover

Each gateway allocates a free route independently after authentication. Virtual slot 29 keeps the app address stable even if the two local routes differ. The app authenticates both connections, but only the active connection reads the device's outgoing packets. The standby uses a separate health check. **Two paths for one device consume one device allowance.**

```mermaid
flowchart LR
    Device["Laptop with one device key"] -->|Active traffic| A["London 01, local slot 30"]
    Device -.->|Authenticated standby| B["London 02, slot 29"]
    A --> Internet["Internet"]
    A -.->|If the active path fails| Switch["App checks standby health"]
    Switch -->|Transfer packet ownership| B
    B -->|After promotion| Internet
```

The [registry and trust guide](docs/local-gateway.md) explains the signature chain, the three-device limit and key rotation. The account hosts the ordered device history. Owners sign each revision with their passkey. The catalogue supplies public endpoint groups. Each gateway has up to three direct IPv4 routes in the current configuration, with slot 32 reserved for monitoring. A full gateway refuses new admissions without evicting a device. The JWT carries no route or gateway address.

| Failure | Expected behavior |
| --- | --- |
| Directory unavailable | A saved selection can suggest a pinned server. An unknown address cannot become trusted from the cache |
| Account API unreachable from the device | A valid cached proof can still authenticate while gateway checkpoints are fresh. New sign-in and renewal require the API |
| Active gateway unavailable | The app can promote a healthy authenticated standby. The public IP changes and existing TCP connections may need to reconnect |
| Another failure while the standby is rebuilding | Recovery can take longer. There is no guaranteed two-second bound |
| Publisher or checkpoint delivery unavailable | Access stops when the 65-second freshness limit is reached, even with time left on the JWT |

## Machine identity and three-key authentication

A node advertising VPN service has a separate identity from a customer using that service. A **decentralized identifier (DID)** identifies the node. FortisAuth derives its `did:fortis:pq2:` identifier from a SHA-512 digest of the canonical FDM2 public-key manifest. A trusted registry connects that identity to an approved machine and its runtime public keys.

| Task | Signing key or keys | Who verifies |
| --- | --- | --- |
| Machine challenge | ML-DSA-87, SQIsign-V **and** secp256k1 | Peer using the trusted registry |
| Account approval | User's WebAuthn passkey | Account service |
| Device bind, redemption and renewal | Device P-256 key | Account service |
| Product JWT | Publisher Ed25519 key | Gateway using the product verifier |

[Node OS](https://github.com/FortisNet/node-os) protects the machine keys, sequence counters and signing logs. [Node](https://github.com/FortisNet/node) applies registration and peer policy. The interactive challenge below is separate from registration and the VPN device handshake. Its identity code originated in [Node OS](https://github.com/FortisNet/node-os/tree/99dd57ae70a6ff49e6cdead5db98d157368c9153/keys).

## Interactive machine challenge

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

## Build and test

Use a 64-bit Linux or macOS host, CMake 3.24+, C11 and C++23 compilers, and Python 3 for the Mbed TLS build. CMake checks the SHA-256 digest of the Mbed TLS 3.6.7 archive. For offline builds pass `-DFORTISAUTH_MBEDTLS_ARCHIVE=/absolute/path/mbedtls-3.6.7.tar.bz2` during configuration.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel --target fortisauth_tests
ctest --test-dir build --output-on-failure
```

For a standalone consumer, use `add_subdirectory(fortisauth)`, link `FortisAuth::auth` and include [fortisauth/auth.hpp](include/fortisauth/auth.hpp). Use one copy of the key client headers and one compatible Mbed TLS configuration per binary. Allow at least 512 KiB of thread stack for verification and 2 MiB for signing.

### Test the optional JWT adapter

With OpenSSL 3 development files installed, run both test suites in a separate build directory.

```sh
cmake -S . -B build-jwt -DCMAKE_BUILD_TYPE=Release -DFORTISAUTH_TEST_SERVICE_TOKEN=ON
cmake --build build-jwt --parallel --target fortisauth_tests fortisauth_token_tests
ctest --test-dir build-jwt --output-on-failure
```

In [the token test](tests/service_token_test.cpp), look for `product("vpn",'f',1800000000)`. Change the audience to `ai`, the fingerprint character to `a`, or the time to `1800000900`. Predict which checks fail before reading the assertions.

[Integration guide](docs/integration.md) · [Machine challenge specification](docs/protocol.md) · [Monitor qualification](docs/monitor-qualification.md) · [Apache 2.0](LICENSE) · [Upstream notices](NOTICE) · [Dependency inventory](third_party/crypto/MANIFEST.json)

## Default VPN device binding and optional dual authority

**New direct VPN enrollments use SQIsign-V by default.** The app signs its P-256 public key once with SQIsign-V. The account owner approves the binding with a passkey. The gateway verifies the binding and matches it to the signed account token. This adds a post-quantum signature to enrollment without a SQIsign operation on every packet.

The online account signature and live P-256 proof still matter. Copying a reusable binding does not prove that the sender currently holds the SQIsign key. The UDP tunnel still uses classical ephemeral key exchange, so this profile does not provide post-quantum confidentiality for recorded VPN traffic.

The device signs once at enrollment. The owner signs the registry revision with a passkey. The account issues a certificate and a signed authorization token. During each handshake the device proves possession of its P-256 private key. The gateway can verify these checks locally while its withdrawal checkpoint is fresh.

```mermaid
sequenceDiagram
    participant D as Device
    participant A as Account
    participant O as Owner
    participant G as Gateway
    D->>A: P-256 public key and SQIsign-V binding
    O->>A: Approve registry revision with passkey
    A->>D: Ten-day certificate and short-lived JWT
    D->>G: Certificate, P-256 handshake and JWT
    G->>G: Check binding, token, expiry and withdrawals
    G->>D: Admit to a local route if authorized
```

[Binding v1](device/binding.cpp) signs the ASCII domain `FortisAuth/device-binding/v1/account.fortisnet.io/vpn/P256/SQIsign-V`, one LF byte and the 91-byte DER P-256 SubjectPublicKeyInfo. The proof contains version byte 1, a 169-byte SQIsign-V public key and a 406-byte signature. The account records it against the original device digest. The certificate carries those 576 bytes under noncritical OID `2.25.230453399895180247224528693288108241981`. For hybrid admission the JWT identifies SHA-256 of the DER key followed by the exact binding. Plain admission uses SHA-256 of the DER key alone.

The gateway caches only successful binding checks, up to 128 per thread for five minutes. The reusable signature attests to the enrollment binding. Live possession is checked through P-256. Replacing the binding requires signed removal and new approval. The three-device limit remains in force.

[Product verification](include/fortisauth/product.hpp) accepts the original 900-second `product.access` profile and the default direct VPN `product.session` profile capped at 3,600 seconds. Both require a valid account signature and matching device. [Authority v2](include/fortisauth/authority.hpp) adds an independently pinned ML-DSA-87 verification key to the offline Ed25519 root. Both signatures are mandatory with that pin set. Online JWTs continue to use Ed25519.
