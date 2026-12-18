# FortisAuth challenge v1

This draft authenticates an enrolled signer to a verifier over an existing secure channel. It assumes an authenticated verifier, trusted clocks, a protected signing service and an independently authenticated registry. The transport must supply confidentiality, integrity and a unique channel binding. Do not use a connection ID chosen by a peer, a static server hash or an IP address as the binding.

## Identity

The FDM2 manifest starts with four ASCII bytes `FDM2`. Each row below contributes three length-prefixed fields in order. Every length is a four-byte unsigned big-endian byte count. Names are ASCII and keys are binary.

| Role | Algorithm name | Public key bytes |
| --- | --- | ---: |
| evm-account | secp256k1 | 65, starting with 04 hex |
| fortisnet-network | SQIsign-V-v3-p664_17 | 169 |
| did-update | ML-DSA-87 | 2592 |

Append the lowercase hexadecimal SHA-512 digest of the canonical manifest to `did:fortis:pq2:`. Parsing checks structure. Before trusting a peer, compare the DID with a trusted registry, verify the machine statement under the update root, match the machine ID, require the account key to equal the manifest account key and check both runtime post-quantum keys against the registry. The machine statement alone does not certify those two keys. Treat rotation as a separate authenticated operation.

See the [original Node OS specification](https://github.com/FortisNet/node-os/blob/99dd57ae70a6ff49e6cdead5db98d157368c9153/docs/fortis-did.md).

## Signed bytes

The verifier builds the following fields, using the same length encoding as FDM2.

| Order | Value |
| ---: | --- |
| 1 | ASCII `fortisauth.challenge.v1` |
| 2 | Service audience, 1–64 bytes matching `[a-z0-9._-]+` |
| 3 | Signer's full canonical DID |
| 4 | Machine ID, 16 bytes |
| 5 | Nonzero channel binding, 32 bytes |
| 6 | Fresh verifier nonce, 32 bytes from the OS random generator |

Follow the fields with the issue time in Unix seconds as an unsigned eight-byte big-endian integer without a length. No trailing bytes are allowed. The service chooses a distinct audience per environment and operation. Both sides independently derive the binding from their secure transport. Agree on the transport exporter, context and role before enabling any integration.

The signer checks the complete request using Respond. It asks its signing service to sign these bytes with label `fortisauth.challenge.v1` in the order below. Each proof field starts with a 32-byte stamp containing the machine ID, unsigned 64-bit sequence and unsigned 64-bit time in big-endian order. The labelled signature covers the stamp. The [existing framing](../src/key_algorithms.cpp) is preserved.

| Proof field | Signature after stamp |
| --- | ---: |
| ml_dsa87 | 4627 bytes |
| sqisign_v | 406 bytes |
| secp256k1 | DER, at most 72 bytes |

The application transports three separate binary fields. Enforce size limits before allocation and reject missing, duplicate or additional fields. Challenge v1 defines no generic transport envelope.

## Acceptance and deployment

- Keep one verifier object per pending challenge on the originating connection. Require a positive issue time and a current time in the half-open interval from issue through just before issue plus 60 seconds. Synchronize clocks. All three stamp times must fall between issue and verification, inclusive.
- Require the expected machine, strictly increasing nonzero sequences and all three valid signatures. Concurrent submissions allow one successful completion. Destroy pending state on disconnect, expiry, revocation or key change. In a cluster route replies to the original verifier.
- Bound pending state and rate-limit requests before cryptographic work. Do not log proof bodies or channel bindings. Recheck current permissions before granting access.
- VerifyAll is a low-level check for an application-defined record. It has no replay cache and does not interpret a DID inside the record. The caller must bind identity, purpose and freshness. Use Challenge for interactive authentication.
- Migrate one verifier at a time, comparing decisions with the existing verifier before switching. Keep the existing protocol version pinned until downgrade handling, key rotation, revocation and transport binding have independent review. Never silently retry a failed proof with fewer signatures.

Account tokens, device delegation by QR, billing and VPN lease policy remain separate. No authentication result on its own grants a subscription or installs a kernel route.
