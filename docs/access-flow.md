# FortisAuth · From sign-in to service access

**Developer preview** · See the [local-v1 implementation and trust guide](local-gateway.md). The earlier PDF describes the previous centrally allocated profile. Signed catalogue mirrors and fleet qualification remain proposals.

## 01 · How the first connection works

**Current direct profile** · A laptop signs in and chooses London. The account decides whether the laptop may use VPN. The selected gateway decides whether it can accept the connection.

```mermaid
sequenceDiagram
    autonumber
    participant App as VPN app
    participant Dir as VPN catalogue
    participant API as Account API
    participant Pub as Publisher
    participant A as Gateway A
    participant B as Standby B
    App->>Dir: Fetch available locations and load
    Dir-->>App: Candidate addresses and public server pins
    App->>API: Redeem owner-approved device pairing
    API-->>App: VPN session
    App->>API: Request a one-time challenge
    API-->>App: Random challenge
    App->>API: Public key, signed challenge and VPN
    API->>API: Check plan, quota and signed membership
    API->>Pub: Eligible device request
    Pub-->>API: Signed product JWT and client certificate
    API-->>App: Proof and client certificate
    par Active path
        App->>A: Pinned DTLS handshake, then encrypted JWT
        A->>A: Verify locally and allocate route
    and Optional standby
        App->>B: Independent handshake with the same proof
        B->>B: Verify and allocate independently
    end
    App->>A: Encrypted internet traffic
```

**What travels where?** The catalogue suggests addresses. The app checks the gateway certificate against a trusted copy called a pin. DTLS is the secure channel over UDP. A JWT is a signed set of claims. The account session stays on the app's side of the gateway connection.

**Which keys sign?** The laptop proves control of its P-256 private key. The account publisher signs the product JWT with Ed25519. Each gateway independently checks the JWT against the public key authenticated in its own handshake. The original sign-in signature never needs to be forwarded.

**Current dependency.** The account sequencer orders passkey-signed membership revisions. Each gateway must receive fresh signed withdrawal checkpoints. The direct client skips the VPN website's enrollment and lease calls. The account API, catalogue and standby do not forward the active path's user traffic.

## 02 · Adding a laptop and keeping access

**Current direct profile** · A phone can approve a new laptop through a QR code. Later, the laptop can renew its own proof while the Flutter screen is closed and the native tunnel is running.

```mermaid
sequenceDiagram
    participant P as Trusted phone
    participant L as New laptop
    participant API as Account service
    participant S as Publisher
    participant G as Gateways
    L->>L: Create a private key in protected storage
    L->>API: Register the public key for pairing
    API-->>L: Request code and separate secret
    L-->>P: Display QR containing only the request code
    P->>API: Approve the exact device revision with a passkey
    L->>API: Redeem once with secret and device signature
    API-->>L: Session bound to the laptop key
    L->>API: Bind and request a product proof
    API->>S: Check eligibility and request issuance
    S-->>L: Laptop credential through the API
    loop While eligible and near expiry
        L->>API: Sign the current proof ID with laptop key
        API->>S: Authorize one successor for this proof
        S-->>L: Renewed credential through the API
    end
    P->>API: Revoke laptop access
    API->>S: Mark the device ineligible
    S-->>G: Signed checkpoint with withdrawn IDs
    G->>G: Retire matching active and standby paths
```

| Event | Rule in the staged profile |
| --- | --- |
| Pairing | Request lasts five minutes. Approval challenge lasts at most 90 seconds. The laptop keeps the redemption secret. |
| Issuance | The earliest of session expiry, entitlement expiry and the profile limit caps the JWT (15 minutes by default or 60 minutes for VPN `product.session`). A phone and laptop count as two devices. |
| Renewal | The native service tries at about 290 seconds remaining. A retry can retrieve the same successor. A missed expiry requires another signed-in bind. |
| Withdrawal | Publisher targets a 20-second cadence. A gateway denies direct access once its signed checkpoint is 65 seconds old. |

**Renewal and delegation are different.** The database field `parent_proof` links successive credentials for one key. A JWT cannot sign another JWT. A private key signs, and the account publisher remains the only product issuer. The [pairing guide](integration.md#pair-a-second-device) explains how approval is bound to the new key.

## 03 · Move routing decisions to gateways

**Proposal** · Keep the account responsible for entitlement. Give gateways control of their own capacity. Allow the app to choose a new authorized gateway without asking the account to reassign it.

```mermaid
flowchart TB
    Root["Trusted issuer and registry keys"]
    Account["Account and publisher<br/>Plan, device quota and expiry"]
    Registry["Authorized gateway registry<br/>Identity, endpoints and service policy"]
    Mirrors["Catalogue mirrors and local cache<br/>Distribute signed records"]
    Feed["Checkpoint mirrors<br/>Distribute signed withdrawals"]
    App["Client<br/>Verify records and choose peers"]
    A["Gateway A<br/>Local session 41"]
    B["Gateway B<br/>Local session 8"]
    Net["Internet"]
    Root --> Account
    Root --> Registry
    Registry -->|Approved node records| Mirrors
    Mirrors --> App
    Account --> App
    Account -->|Signed state| Feed
    Feed -.-> A
    Feed -.-> B
    App ==>|Active encrypted path| A
    App -.->|Optional independent standby| B
    A ==> Net
```

**Read the arrows.** The client receives a device-bound grant from the account and gateway pins from signed records. The thick path carries user traffic. The dotted paths support availability and revocation. A mirror can distribute signed bytes without having authority to issue a credential. A node signature proves who signed an advertisement. A trusted registry must also approve that node for the service.

| Move | Practical effect |
| --- | --- |
| Signed gateway records | Clients can verify a cached or mirrored catalogue. Include service, gateway ID, endpoint, key pin, version, sequence and expiry. Reject unauthorized, stale or rolled-back records. |
| Local allocation | The account no longer chooses a route slot. Gateways can return busy and clients can try the next eligible peer. A disconnected client cannot reserve capacity forever. |
| Multiple mirrors | A gateway can obtain the same signed checkpoint from any mirror. Persist the highest accepted revision and keep the original freshness deadline. |

**Keep the trust boundary explicit.** The account still controls paid eligibility and the global device quota. Multiple mirrors do not solve an issuer outage. Extending the freshness deadline would also extend the time a revoked device might retain access.

## 04 · Switch gateways without central allocation

**Local-v1** · The app keeps virtual slot 29. The gateway assigns a private adapter after authentication. The diagram includes target recovery behaviour. Explicit busy responses and signed catalogue distribution remain future work.

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Gateway A
    participant B as Gateway B
    participant I as Internet probe
    C->>C: Select peers and load pins under the configured CA
    C->>A: Authenticate at advertised admission endpoint
    A->>A: Check token, device proof, withdrawals and capacity
    alt Busy or incompatible
        A-->>C: Decline without creating a route
        C->>C: Try another approved gateway
    else Accepted
        A-->>C: Bounded local session and route parameters
        C->>A: Start forwarding through A
        C->>B: Authenticate independently for standby
        B-->>C: Separate local session and route parameters
        C->>B: Probe on the standby control path
        B-->>C: Fresh authenticated response
        alt A fails and B is healthy
            C->>C: Stop A reading packets and promote B
            C->>B: Resume forwarding
            B->>I: Test outbound connectivity
            I-->>C: Verify new exit through B
            C->>C: Rebuild standby with bounded retries
        else Neither path is safe
            C->>C: Keep protected routes and block traffic
        end
    end
```

**Implementation choices.** Negotiate a versioned admission endpoint so a client need not guess a port. Apply cheap rate limits and address validation before expensive authentication. Allocate bounded state only after authorization. Reclaim abandoned reservations and cap parallel sessions per device locally.

**Address continuity is the hard part.** Define how gateways map a stable client-side tunnel address to their own internal routes. Test return routing, DNS, IPv4, IPv6, MTU and leak protection. Only one worker may read user packets at a time. A changed public exit IP can still break an existing TCP connection.

**Measure three clocks.** Record time to detect failure, time to verify internet access through the replacement, and time until a new standby is ready. Test another outage during rebuilding. A successful warm switch alone does not establish a recovery guarantee.

## 05 · Reuse the same verifier across products

**Proposal** · Keep FortisAuth small. Give it the expected service, a trusted issuer key, the authenticated device key and the current time. Each service decides what a verified grant permits.

```mermaid
flowchart LR
    Request["Device proof<br/>and JWT"] --> Verify["FortisAuth<br/>Key binding, signature,<br/>audience and time"]
    Verify -->|Valid| Policy["Service checks<br/>Revocation, permissions<br/>and capacity"]
    Verify -->|Invalid| Deny["Deny access"]
    Policy -->|Denied| Deny
    Policy -->|VPN| VPN["Allocate a tunnel"]
    Policy -->|AI| AI["Check model budget"]
    Policy -->|Storage| Storage["Check file permissions"]
```

**One verifier, separate permissions.** The current v1 JWT contains a product audience, a device-key fingerprint, a proof ID and a limit. It cannot express arbitrary actions. If finer permissions are needed, define a distinct version with an explicit service, resource and allowed operations. Reject cross-product reuse and unknown versions. Never reinterpret a failed v2 proof as v1.

| Priority | Change and acceptance test |
| --- | --- |
| 1 · Distribution | Sign and mirror catalogue records and withdrawal checkpoints. Remove one mirror, replay an older revision and present a substituted pin. Only fresh authorized data should survive. |
| 2 · Local allocation | Exercise different local IDs, a full node, simultaneous admissions and expiry. Switch twice during one outage. Confirm no address conflict, packet leak or account call on a gateway switch. |
| 3 · Shared verification | Run identical positive and negative vectors against each service. Reject an AI grant at a VPN gateway, a copied JWT without the device key and a revoked proof on both paths. |
| 4 · Optional delegation | Keep QR approval by default. Consider offline child grants only with a reviewed format, explicit authority, narrower scope, bounded depth, parent revocation and a way to enforce the shared quota. |

**A limit signatures cannot solve.** Two isolated gateways can independently verify the same permission. They cannot independently prove that no other gateway has already spent a global allowance. Keep strict global accounting coordinated. A standby is a second connection for one device, not an extra device.

For implementation details see the [product verifier](../include/fortisauth/product.hpp), [test vectors](../tests/service_token_test.cpp) and [README](../README.md). See also [RFC 7800 on key possession](https://www.rfc-editor.org/rfc/rfc7800.html) and [RFC 8725 on separate validation rules](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.12). These are design references. FortisAuth uses its own token profile.
