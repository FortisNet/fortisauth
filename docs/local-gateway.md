# Direct VPN access with independent gateways

This is the local-v1 developer profile. The existing London measurements and the [earlier architecture PDF](fortisauth-flow.pdf) predate it. Use a clean test identity. No deployment or production root is implied.

A subscription answers “may this customer use VPN?” A registry revision answers “which devices did the owner approve?” A gateway answers “can I serve this device now?” Separating these questions lets two gateways make different capacity decisions about the same proof.

| Component | Decision | State it needs |
| --- | --- | --- |
| Account portal and publisher | Verify the passkey, subscription, quota and device binding. Issue or renew a VPN proof | Current registry, entitlement, sessions and proof IDs |
| VPN catalogue | Suggest a location and supply public server certificates | Availability and public endpoint groups |
| Node OS gateway | Admit a session and assign a free local route | Trusted keys, fresh withdrawals, local connections and adapters |
| FortisWire | Protect and forward packets | Authenticated transport, traffic keys and active route |
| FortisAuth | Verify the authority signature and scoped product JWT | Provisioned public root, policy, signed bytes and clock |

## One subscription, two independent routes

```mermaid
sequenceDiagram
    actor Owner
    participant App
    participant Account
    participant Catalogue
    participant A as Gateway A
    participant B as Gateway B
    App->>Account: Request pairing with device public key
    Owner->>Account: Passkey approval bound to device revision
    App->>Account: Redeem secret with device signature
    App->>Catalogue: Get locations and selected public pins
    App->>Account: Sign one-time challenge and request VPN
    Account-->>App: Client certificate and product JWT
    par Primary
        App->>A: Mutual DTLS then encrypted JWT
        A->>A: Check key, JWT and withdrawals. Claim local route 30
    and Standby
        App->>B: Separate mutual DTLS then same JWT
        B->>B: Check locally. Claim local route 29
    end
    App->>A: Forward packets
    opt Active path fails and standby is healthy
        App->>B: Move packet forwarding to standby
    end
```

The JWT has audience `vpn`, service `product.access`, a device key digest, a random proof ID, a device limit and validity times. It contains no IP, pool or route. The client must demonstrate possession of the corresponding private key in each handshake. Copying the JWT alone cannot open a route. Each association derives its own traffic keys.

The client uses UDP 41230 and virtual slot 29, giving it the stable IPv4 address `192.0.2.30`. In this example gateway A maps that address to `192.0.2.31` locally. B needs no translation. The public Internet sees the active gateway's exit address. Switching public IPs can interrupt existing TCP connections.

## Owner-signed device history

The host at account.fortisnet.io orders updates. An independent holder can verify a private copy. This is a single authoritative log with decentralized verification. A malicious host could withhold updates or give different readers different histories. Detecting that requires readers to exchange remembered heads or an independent transparency service.

1. The app creates a P-256 key and sends only its public part for pairing. A QR link contains the request code. The separate redemption secret remains in the app.
2. The portal constructs the next revision. It includes a service-specific account digest, revision, previous commitment, operation, target device and sorted member digests. Each digest is SHA-256 over the DER public key in SubjectPublicKeyInfo format. A plan can allow fewer than three devices.
3. The passkey signs a WebAuthn response whose challenge contains 32 random bytes followed by SHA-256 of the compact manifest. The server checks the origin, relying party, user verification, account session and exact pairing. Under the account lock it rebuilds the proposed revision. A stale approval has to start again.
4. The publisher checks the latest signed revision against the account credential, its predecessor and current eligibility before issuing. Removing a key makes earlier proofs ineligible even if the owner adds it again. Signed withdrawal checkpoints retire those proofs at gateways.
5. An authenticated account browser can read `GET /v1/vpn/registry?after=0` and continue after the last revision, 50 entries per page. Keep exports private. In account-page, use `src/registry.ts` and `verifyRevision` with the expected origin, account subject and an independently trusted passkey COSE key. Start at revision zero, 64 zeroes for the commitment and no members. Retain each verified head. Never use the export itself to establish the first trusted credential.

The subscription service still enforces the global device allowance. An active device and its standby consume one allowance and one local route on each gateway. A third party cannot enforce a global quota from a collection of uncoordinated offline claims alone.

## Trust and key rotation

```mermaid
flowchart LR
  Root[Offline authority] -->|Signs each revision| Bundle[Public key bundle]
  Image[Signed OS provisioning] -->|Pins public root| Verify[Gateway verifier]
  Bundle -->|HTTPS or mirror| Verify
  Verify -->|Grant key| JWT[Product JWT and checkpoint verification]
  Verify -->|Admission key| Admission[Legacy admission verification]
```

Pin the **offline Ed25519 root public key** through signed provisioning or a reviewed Node OS package. The root private key stays offline. The online grant and admission keys can rotate without compiling a new client. Flutter's gateway CA and the transport client CA have separate jobs. The blockchain Node process has no role in this trust decision.

An optional DNS TXT record can advertise a URL, revision or fingerprint. An ordinary TXT response cannot authorize a replacement trust anchor. DNSSEC can authenticate DNS data through its own chain of trust, described in [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033). The implemented verifier always uses the separately pinned root. No DNS lookup is required during admission.

### Operator procedure

1. Provision the gateway with the root's 64 lowercase hex digits in root-owned `/var/lib/fortis/fortiswire/authority-root.pub`. Use mode 0644 and directory mode 0711. Use separate online keys for the grant and admission roles. Stop or drain the gateway for initial provisioning.
2. On an offline signer run the following from account-page. Use Unix seconds and a strictly increasing revision. The validity window can span at most 90 days. The root public key is printed on standard error for comparison with the provisioning record.

```sh
node tools/sign-authority.mjs "$OFFLINE_PEM" "$REVISION" "$ISSUED" "$EXPIRES" \
  "$GRANT_PUBLIC_HEX" "$ADMISSION_PUBLIC_HEX" > authority.bundle
```

3. Copy only the signed bundle to the account host. Set `FORTISAUTH_AUTHORITY_FILE` to its path and allow the exact public well-known route. A management host can fetch the file on behalf of an appliance. The following assumes an HTTPS client is available on the gateway.

```sh
curl --fail --proto '=https' --max-time 10 --max-filesize 10000 \
  https://account.fortisnet.io/.well-known/fortisauth-v1 -o authority.download &&
  fortiswired --authority-update < authority.download
```

4. The importer locks the directory, checks the signature, audience, time and persisted revision, and atomically installs the bundle. Same bytes are idempotent. The same revision with other bytes, a lower revision or an expired bundle fails. Preserve the high-water mark across recovery. A new disk requires trusted provisioning of a current revision.
5. Coordinate rotation with the publisher. Restart the supervised gateway and deliver a fresh checkpoint for the new revision. The old worker stops authorizing traffic after seeing a changed or expired bundle. A new authority revision uses its own checkpoint file. Rotation has no overlapping-key grace period. To restore prior online keys, sign a higher revision. Replacing the root itself requires separate trusted provisioning.
6. Test an approved device, a removed device, a full gateway and a standby switch. Check the monitor independently. The well-known route and importer are available for operator wiring. No scheduled fetch, automatic installation or fleet rollout is included.

## Availability limits

A cached `product.access` proof lasts at most 15 minutes. The default direct VPN `product.session` profile permits up to one hour for VPN only. The signed withdrawal feed normally refreshes every 20 seconds and must be younger than 65 seconds. A phone can lose access to the account website while a gateway still receives updates. Losing the publisher for longer than this window closes access, even with a valid JWT. This safety choice bounds stale authorization at the cost of availability.

The current implementation keeps gateway-specific checkpoint distribution and three direct IPv4 routes per gateway. Fleet-scale operation needs replicated withdrawals, independent load testing of the shared ingress, and a signed catalogue with explicit freshness and location policy. A signed server certificate authenticates a key. It does not prove the physical location or load advertised by the catalogue.

### Dual offline authority

With OpenSSL 3.5 or later and ML-DSA-87 support, provision the Ed25519 public hex and ML-DSA-87 public SPKI hex on successive lines of the root file. Use the v2 endpoint `/.well-known/fortisauth-v2` with the same 10,000-byte fetch limit. Stage a bundle with a strictly higher revision first. Drain the gateway before changing pins. During import the previous v1 signature can establish the revision floor. The new bundle and every active bundle must verify with both pins. Restart only after importing the new bundle and matching signed leases. Test rollback in isolation and preserve the highest accepted revision.
