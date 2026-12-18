# FortisAuth monitor qualification

Local lab run, 18 December 2026. This record covers the dedicated slot 32
monitor, an opt-in managed exit and the account publisher. It does not
certify a production build or a public exit.

## Inputs

- Apple Silicon, hardware-virtualized ARM64 guests, no guest network cards.
- Linux 6.18.66 from the pinned Node OS source archive. The test kernel
  used the ARM lab configuration with additional guest disk, filesystem
  and console support. The production x86-64 image was unchanged.
- Node OS driver inputs verified against FortisNet/fortiswire
  `8ec2a81bdfbb7c24c9143114be91f85583691696`. The daemon and native
  client included local admission changes. The driver sources were unchanged.
- libaegis `fb173f3ea32e16c1c93c43035804ba6daf3adc59`.
  The generated kernel input matched the pinned upstream header.
- The FortisNet ARM64 CI archive matched SHA-256
  `d4db2bcb36474ee25ae95df060deaad4c8aea9a4f838acfce4656b089ecd98c9`.
  Debian development headers were staged separately from signed indices.

## Checks and scope

| Test | Result |
| --- | --- |
| Account service and disposable PostgreSQL | 49 passed. A C++23 proof was accepted once. Concurrent replay returned HTTP 409. Wrong destination, timestamp, certificate, nonce and signature were rejected. |
| Customer priority | A customer reservation or overlapping standby on slot 32 suppressed monitor authorization. |
| Native link | The real executable received the ticket over its private control socket. Empty, malformed, oversized and incomplete frames failed. |
| Generic Linux ARM64 | The canary and monitor compiled, monitor self-test passed and the FortisWire `make check` suite passed. |
| Managed gateway | The signed grant enabled the pinned certificate. The gateway activated the TUN only after the client grant. The next signed revision removed the route. Reapplying the first revision failed. |
| FortisWire kernel | The AEGIS-128L known-answer check passed. The managed worker reported both kernel receive and kernel send for an echo through the TUN. |

The managed kernel test passed twice. The second build enabled KASAN and
UBSAN. Neither guest log contained a sanitizer report or a kernel warning
during admission, packet exchange or withdrawal. The test covers one
session per boot. It cannot establish memory safety across all workloads.

| ARM64 lab kernel | SHA-256 of Image |
| --- | --- |
| Ordinary test build | `488e431f79c51d2c1068cac7c858db2b460ae8e25e9a0855de857f548ec91b22` |
| KASAN and UBSAN | `35b81958041184a1d9a4fbce06af568509f3b1df086b72d5f1be9c2b8543f119` |

Both boots produced the following diagnostic lines. The stale snapshot
message comes from deliberately replaying the superseded revision through
the lease command. The running gateway remained available.

```text
fortiswire: AEGIS-128L KAT passed
FortisWire supervisor stopped (stale snapshot)
FortisWire kernel received IP record
FortisWire kernel sent IP record
Kernel monitor admission, bidirectional UDP and withdrawal passed
```

These were separate tests. The account integration used Fastify injection
and a real disposable database. The kernel guest consumed an independently
generated publisher fixture. The guest's echo endpoint was a local alias.
No external DNS, public IP change, physical phone, production HTTPS proxy
or London failover was tested by this run.

## Reproduction and release gates

Follow the monitor proof instructions in Node OS
`tools/fortiswire/discovery/README.md` and the kernel admission instructions
in FortisWire `vpn/README.md`. Generate fresh disposable credentials per run.
The guest needs a valid clock before loading any certificate. Never disable
clock checks to make a fixture work.

Before rollout, independently review the proof encoding, certificate
binding, signing-key separation, snapshot rollback and service isolation.
Test the actual restricted HTTPS route and automatic monitor restart across
both exits. Observe revocation while connected, repeat failover in both
directions and confirm public IPv4, DNS and leak protection on physical
Android and Apple devices. Retain paid mode until these gates pass.
