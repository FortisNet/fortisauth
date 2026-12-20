# FortisAuth agent v1

An agent is a workload with its own signing key. A person approves its public identity, permitted operation, country and deadline. The agent never receives a human passkey, account cookie, VPN device private key or store receipt.

This is a local authorization lab. It answers “May this agent ask my VPN controller to perform this operation?” A real controller must still decide whether to execute the command, hold a valid device entitlement and isolate the workload's traffic. The lab never changes host routes. Its Ed25519 identities and issuer are a separate profile from the VPN hybrid device registry.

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
4. Under **Security → AI agents**, check the identity with the workload operator. Enter a two-letter country code and 1–24 hours. The default permits status only. Control additionally allows connect and disconnect requests. Confirm with a passkey. The lab permits three active agent grants per account independently of the device limit. A guest setup window cannot authorize an agent.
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

Before production, qualify a dedicated issuer and key rotation, resource-bound execution in isolated network namespaces, non-exportable platform signers, quotas and spending controls. Verify the new trust boundary independently before allowing any controller to change network state.
