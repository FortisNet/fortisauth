# FortisAuth agents and metered VPN leases

An agent is a workload with its own signing key. A person approves its public identity, permitted operation, country and deadline. The agent never receives a human passkey, account cookie, VPN device private key or store receipt.

This is a local authorization lab. It answers “May this agent ask my VPN controller to perform this operation?” The [Linux controller](https://github.com/FortisNet/fortiswire/blob/main/docs/headless-agents.md) enforces a separate metered lease and uses its own VPN device credential. The lab never changes host routes. Its Ed25519 identities and issuer are a separate profile from the VPN hybrid device registry.

## Trust and control flow

```mermaid
sequenceDiagram
  participant S as Platform secret service
  participant A as Headless agent
  participant H as Account holder
  participant I as Local account service
  participant R as Resource controller
  S->>A: Dedicated agent key or signing callback
  A->>H: Public identity only
  H->>I: Approve region, operations and deadline with a passkey
  R->>A: Pending operation and single-use random challenge
  A->>I: Signed request
  I->>I: Check identity, grant, paid or trial coverage and nonce
  I-->>A: Signed operation JWT valid for at most 60 seconds
  A->>R: Present JWT
  R->>R: Verify pinned issuer and exact pending request
  R->>R: Atomically consume challenge before execution
  H->>I: Revoke agent
```

### Build and local qualification

Use CMake 3.24+, a C++23 toolchain, OpenSSL 3, POSIX and libcurl. Use the project's pinned mbedTLS archive as described in the [build guide](../README.md#build-and-test).

```sh
cmake -S . -B build-agent -DCMAKE_BUILD_TYPE=Release \
  -DFORTISAUTH_AGENTS=ON -DFORTISAUTH_TEST_SERVICE_TOKEN=ON \
  -DFORTISAUTH_MBEDTLS_ARCHIVE="$PWD/../node-os/.deps/mbedtls-3.6.7.tar.bz2"
cmake --build build-agent --parallel
ctest --test-dir build-agent --output-on-failure
export FORTISAUTH_AGENT_CLI="$PWD/build-agent/fortisauth-agent"
(cd ../account-page && npm test)
```

The account suite creates a disposable PostgreSQL cluster. With the CLI variable set it uses an ephemeral agent key and virtual WebAuthn authenticator, starts a temporary loopback HTTP server and tests the real CLI. No provider credentials or remote API are needed.

### Operate the lab

1. Configure a separate account test database and apply the schema and API grants. Use `ORIGIN=http://localhost:8780`, `BILLING_MODE=test` and `FORTISAUTH_AGENT_LAB=1`. The application refuses an agent issuer on a public origin. It creates an ephemeral signing key at startup. Never reuse a production issuer. Restarting requires a new pin in the agent and the controller.
2. Provision a dedicated Ed25519 key in the workload's secret service. The Unix CLI accepts exactly the 32 seed bytes from an inherited pipe or socket on file descriptor 3. Supply a fresh pipe for each signing command. It refuses regular files. Keep private bytes out of command arguments, shell variables and logs. A non-exportable key can use the SDK signing callback instead.
3. Run `fortisauth-agent register` with that descriptor. This prints the public identity for approval. No network registration occurs until the user approves the identity in the local portal.
4. Under **Security → AI agents**, check the identity with the workload operator. Enter a two-letter country code and 1–24 hours. The default permits status only. Control additionally allows connect and disconnect requests. Set a positive test credit budget for metered connections. Review the per-tunnel rate and quota before approving. Confirm with a passkey. The lab permits three active agent grants per account independently of the device limit. A guest setup window cannot authorize an agent.
5. Provision the local issuer's displayed hex public key independently in the controller and agent. Never derive trust from a JWT header. The resource controller generates a challenge with `fortisauth-agent challenge`, stores it with a short expiry and the exact pending operation, then gives the challenge to the agent.
6. With FD 3 supplied, run `fortisauth-agent authorize vpn.status GB "$NONCE" "$ISSUER"`. Pipe stdout directly to the controller. The CLI refuses to print the JWT to a terminal. It posts only to 127.0.0.1 on port 8780 or a supplied local test port, ignores proxies and rejects redirects. `prove` emits a signed JSON request for other transports. `inspect ISSUER ID OP REGION NONCE` reads a JWT from stdin and checks it without consuming it.
7. Revoke in the portal. The issuer checks live coverage and the current grant on every request. An already issued JWT can remain usable for up to 60 seconds. Recovery removes existing delegations. There is no automatic delegation renewal or child delegation.

### C++23 SDK

Link `FortisAuth::agent` and include `<fortisauth/agent.hpp>`. Integrate the controller with its own pending-request store.

```cpp
namespace agent = fortis::auth::agent;
agent::Request expected{approvedKeyHex, "vpn.status", "GB", agent::challenge()};
pending.insert(expected, now + 30);
// Send expected to the workload. It calls agent::prove(expected, signer).
// On return, reconstruct expected from the controller's original request.
bool permitted = agent::authorize(jwt, pinnedIssuer, expected, now,
  [&](const agent::Request& r) { return pending.consumeIfFresh(r); });
```

The storage calls illustrate the caller's interface. Use an atomic compare-and-delete across replicas and bind the request to the authenticated caller and resource. A missing, delayed or duplicate response must fail closed. Inspection alone is insufficient. Avoid forwarding bearer tokens to logs. Keep signing callbacks separate from the execution environment.

### Wire contract

All hex is lowercase. The identity is the 32-byte raw Ed25519 public key. The request message consists of the ASCII domain line, a single LF, and four space-separated fields without a trailing newline.

```text
FortisAuth agent request v1
<64 hex identity> <vpn.status|vpn.connect|vpn.disconnect> <2 uppercase letters> <64 hex nonce>
```

The JSON request carries `identity`, `operation`, `region`, `nonce` and the 128-hex Ed25519 `signature`. The account signs a FortisAuth service JWT with service `agent.v1`, audience `vpn-control` and the four fields as the data string. Its expiry is bounded by subscription coverage, delegation expiry and 60 seconds. The issuer stores a hash of identity and nonce for 24 hours. Only the resource knows whether the nonce is still pending. The normal FortisWire product verifier does not accept these tokens.

## Metered connect v2

Use `fortisauth-agent lease vpn.connect GB "$NONCE" "$ISSUER" [PORT]` for the Linux controller. The signed request includes the same four fields, a distinct domain line and the JSON flag `lease: true`. Rate and byte limits come from the owner's approved policy. A v1 connect decision cannot start this tunnel. Use v1 for status and disconnect.

The following is a compatibility vector with sample public fields. Each message has one LF after the domain and no terminal LF.

```text
FortisAuth agent lease v2
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa vpn.connect GB bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
```

The account signs service `agent.v2`, audience `vpn-control`. The exact data for 1,500 B/s and a 30,000-byte allowance is

```text
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa vpn.connect GB bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 1500 30000
```

The SDK in `agent_lease.hpp` rejects extra fields, noncanonical decimals, unexpected requests and lifetimes over 60 seconds. Use `authorize_lease` with a one-use challenge. The CLI's `inspect-lease` only inspects. For every active tunnel the controller must check both the deadline and available bytes when forwarding. A new lease needs a new challenge and another credit.

## Renewal v3

The long-running local CLI command `fortisauth-agent renew REGION ISSUER PORT` uses the same FD 3 key pipe as lease issuance. It accepts one line containing a previous challenge, a space and a fresh challenge. A trusted controller sends that line on its private signing socket. The signer verifies a successful response before writing the JWT and LF. Failure terminates the signer. No secrets belong in command arguments.

The signed input has no trailing newline. This vector uses a new challenge of 64 b characters and an existing challenge of 64 c characters. The signature covers the fresh challenge first.

```text
FortisAuth agent renewal v3
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa vpn.connect GB bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
```

POST the v2 fields plus `previous`. The service is `agent.v3`, audience `vpn-control`, and data is the second line followed by a space, rate, space and quota. The SDK requires the expected predecessor as the final argument to `inspect_lease`. A renewal cannot open a new tunnel. A v2 grant cannot renew one. The account atomically replaces the old challenge hash on the original reservation. A new grant after revocation has a new identifier and cannot continue that chain.

## Optional hybrid second factor

The separately tested SDK in `agent_hybrid.hpp` links against both FortisAuth::agent and FortisAuth::auth. A trusted provisioning service must pin both public keys alongside the Ed25519 workload identity. Use `authorize_hybrid` exclusively where required. Never retry a failed proof with the single-signature path.

Both signers receive the same bytes, with LF between lines and none at the end.

```text
FortisAuth agent hybrid v1
<65-byte uncompressed P-256 point in lowercase hex> <169-byte SQIsign-V public key in lowercase hex>
FortisAuth agent lease v2
<identity> vpn.connect <country> <challenge>
```

The verifier checks the account lease, ECDSA with SHA-256 and DER encoding, then a 406-byte SQIsign-V signature. The challenge is consumed only after both checks pass. The Apple adapter accepts a provisioned Secure Enclave SecKey and refuses a missing or software signer. The SQIsign-V signer remains a separate platform service responsibility.

The local controller uses Ed25519 leases. The optional hybrid SDK has software tests and no production enrollment or hardware attestation. It does not change tunnel key exchange. Before rollout, qualify key provisioning, physical device recovery, issuer rotation and a mandatory end-to-end hybrid policy.
