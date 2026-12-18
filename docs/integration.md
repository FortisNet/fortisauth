# FortisAuth integration and security review

This implementation has three independent trust decisions. An approved node can advertise a service. An account can authorize a new application session. A gateway can admit a certificate for a limited time. A success in one step never suffices for the other two.

## Who checks what

| Check | Signing authority | Verifier | Replay and expiry |
| --- | --- | --- | --- |
| Node registration | Node OS key service, ML-DSA-87 + SQIsign-V + secp256k1 | Node registration helper and directory | Directory epoch and increasing issue time, ten-second signature window |
| QR approval | Account holder's user-verified passkey | Account service | One-time challenge, at most 90 seconds, bound to browser session, request digest and device key |
| QR redemption | Requesting device's native P-256 key | Account service | Independent 32-byte secret, single use, five-minute pairing deadline |
| Gateway authorization | Isolated account publisher, Ed25519 | FortisWire supervisor | Audience, issue time, increasing snapshot revision, individual certificate and slot expiry |
| Device admission | Separate account publisher Ed25519 key | FortisWire association | Gateway, slot, pinned certificate, at most 60 seconds and a current lease |

Node OS consumes an offline source snapshot of FortisAuth e3538c080a01eaaeb843f5b4e75abf78703e9da5. The shared upstream C sources remain under third_party/crypto and have their own manifest. Node uses the same objects through the Node OS Makefile. The [interactive challenge](protocol.md) remains a separate protocol. Registration and default VPN handshakes keep their original wire formats. The optional ticket profile extends the encrypted control message.

## Pair a second device

1. On the new device choose **Continue and sign in** and **Show QR code instead**. The app asks its native key store for the public key. It sends the public key to the account service and retains the redemption secret in memory.
2. Scan the QR with a trusted device. The URL contains a 12-character request code in its fragment. The portal clears the fragment and waits for explicit confirmation. Compare the code with the one on the requesting device. Never approve a screenshot or a request from a stranger.
3. The browser signs a fresh WebAuthn challenge. The server checks the account, origin, relying party, session and user verification before updating the pending pairing. The manual approval endpoint cannot approve a QR request.
4. **Finish sign-in** asks the native device to sign the redemption secret in the existing device domain. The account service checks that key against the pending request. The database consumes the request and creates a VPN-scoped session in one transaction. Failed proof rolls back redemption.
5. Enrollment checks the same device digest again. Normal entitlement, registration, concurrent device and revocation rules still apply. Sharing never copies another device's certificate or private key.

The approving passkey can be synced. This flow proves account approval and control of the new key. It does not attest which physical device holds a passkey. The approval signature stays with the account verification flow. Gateways need no passkey or billing history.

## Signed service token v1

The optional [OpenSSL verifier](../include/fortisauth/service_token.hpp) accepts a single compact JWS profile. It uses the configured raw Ed25519 public key. The protected header is exactly `{"alg":"Ed25519","typ":"fortisauth-service-v1+jwt"}`. The payload fields are ordered `iss, aud, service, iat, exp, data` with compact JSON, canonical unpadded base64url, positive integer Unix times and no extra members. The issuer is `https://account.fortisnet.io`. The service and audience are independently supplied lowercase ASCII names. Data permits printable ASCII without quotes or backslashes and escaped newlines. Maximum lifetime is 900 seconds. The entire token fits in 4096 bytes.

For `vpn.grants`, the audience is one gateway IPv4 address. Data is the existing complete FortisWire lease snapshot. A revision covers withdrawals, overlap and standby as well as active slots. The verifier checks the envelope, matching issue times, the 30-second delivery window and the persisted revision under lock. Each slot still expires independently. The mobile app never sees the gateway's list of other device certificates. This profile retains publisher-to-gateway updates and the existing signed device lease request. The optional device profile below uses a separate signing key.

## Device admission in an isolated pool

1. The native client signs the existing lease request. Account checks the nonce, enrolled key, session, subscription and device quota. A standby request names both exits.
2. The isolated publisher computes the snapshot and per-device tickets from the same rows. After gateway acknowledgement, one database statement advances the gateway revision, replaces its ticket map and records delivery. An older revision cannot overwrite the result.
3. The API waits for delivery to all requested exits and returns only the calling device’s ticket for the requested destination. A standby request returns the standby ticket. Each exit needs its own ticket.
4. The client verifies the server and sends the compact JWT after the eight-byte control header inside the encrypted association. It repeats this during negotiation. The gateway validates the pinned client certificate, service, audience, signature, time and slot before accepting the candidate. It checks ticket expiry and paid authorization again before promoting it.
5. Active sessions use ordinary controls. Revocation, withdrawal and expiry continue to use the persistent lease and certificate policy. Kernel packet processing has no JWT parser or account credentials.

The service is `vpn.admit`. Audience is the gateway IPv4. Data is the decimal slot (1–32), a single ASCII space and the 64 lowercase hex digits of SHA-256 over the enrolled DER certificate. The compact JWT limit is 768 bytes. Expiry is the earliest of issue time plus 60 seconds, grant expiry and any applicable overlap deadline. Clocks must agree. The ticket can be reused within this interval by the same certificate holder. It cannot replace the device private key. The gateway verifies it locally, but acquiring or renewing a lease still requires account service and publisher connectivity.

### Deployment boundary

Use a separate test publisher and pool. Apply the account schema and role grants first. Set `ADMISSION_KEY` to a dedicated Ed25519 private key file on the publisher. Install its raw public key as 64 lowercase hex digits in root-owned `admission.pub` beside `gateway.conf`. Use `token-exit` in place of `paid-exit`, keep `lease.pub` and restart the gateway. This setting is independent of the snapshot encoding. Keep older clients out of this pool. For each `VPN_MONITOR` entry, upgrade both the C++23 canary image and its separately mounted FortisWire link executable. Start the canary with `--admission` after the gateway address. Keep London on paid exits until monitoring and failover are qualified.

To roll back, drain the test pool, remove the publisher’s admission setting, restore paid exits and restart both sides. Verify a fresh acknowledged revision with null tickets and a working signed withdrawal before returning clients. Retain the lease revision and deny records.

Design references include [JWT best current practices](https://www.rfc-editor.org/rfc/rfc8725.html) and [fully specified JOSE algorithms](https://www.rfc-editor.org/rfc/rfc9864.html). This is a deliberately restricted application profile.

## Rollout and rollback

- Apply the additive account schema before deploying the new API. Keep manual pairing available. An old API cannot enforce device binding. Before rolling it back, invalidate outstanding QR requests and revoke bound sessions and associated leases. Retain the schema columns.
- Deploy the verifier before enabling the new publisher format. The legacy format is the default. For an isolated test pool configure the root-owned lease.pub file as `fortisauth-v1 ` followed by 64 lowercase hexadecimal public key digits. Select `GRANT_FORMAT=fortisauth-v1` on that pool's publisher. Use a dedicated test key. All gateways on a publisher must agree on the format.
- Confirm fresh acknowledgements and a signed withdrawal. For rollback restore the previous publisher format and matching public key descriptor together. Preserve the monotonic database sequence, active lease file and denial records. Never disable paid mode. A format mismatch rejects new updates. Already installed grants can last until their recorded expiry.
- Keep private keys out of the web API, images, logs, QR data and test fixtures. Keep identity verification out of kernel packet processing.

## Dedicated monitor

The publisher reserves slot 32 only when its configured certificate is absent from customer records and the slot has no applicable customer lease, including standby. It uses one eligibility decision for the snapshot and ticket. Monitor tickets have their own database lookup prefix. They cannot be fetched by the device lease API.

Before starting the tunnel the monitor proves possession of its own P-256 key to `POST /internal/monitor-ticket` over HTTPS. Restrict this route to the management host. The proof covers five newline-separated fields with no final newline. They are `FortisWire monitor v1`, the destination IPv4, lowercase hex SHA-256 of the DER certificate, Unix seconds and 32 random bytes in lowercase hex. The signature is DER ECDSA with SHA-256. The API matches the pinned certificate from the acknowledged map, permits 30 seconds of clock skew and consumes the proof once. The publisher's policy expiry and 60-second admission ceiling both apply.

The canary sends the result through private local sockets to `fortis-link ticket-client`. The gateway still checks the certificate, the signed snapshot and the admission token before it activates the route. The monitor has no customer subscription and cannot request an arbitrary slot. Stop the monitor and withdraw its snapshot grant before retiring its certificate.

## Independent review required

The following checks require a reviewer independent of implementation before production activation.

- Reproduce the Node OS known-answer tests and compare serialized registration, withdrawal and malformed samples with a previous build. Audit enrollment and rotation of all three runtime pins.
- Review QR login phishing, code substitution, browser session changes, passkey counters, logout races, two concurrent redemptions and device-slot exhaustion. Verify actual Keychain and Android Keystore behavior on physical devices.
- Inspect canonical JWT parsing, cross-service and cross-gateway rejection, stale snapshots, key rotation, rollback after restart, clock drift, certificate expiry, revocation and lost publisher connectivity.
- Exercise both gateways, including standby and a second failure during renewal. Confirm real exit IP, DNS, leak protection and recovery after logout. Record platform builds and test dates separately.

Local tests and implementation review do not establish independent approval.

See the [monitor qualification record](monitor-qualification.md) for the local evidence and remaining release checks.
