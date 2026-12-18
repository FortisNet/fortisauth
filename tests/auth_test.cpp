// Adapted from FortisNet Node OS tests/keys_test.cpp. See NOTICE.
#include <fortisauth/auth.hpp>
#include <thread>
namespace fa = fortis::auth;
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

using namespace fortis::keys;
namespace p = fortis::keys::primitives;

namespace {
int failures = 0;

void Expect(bool condition, const char* what) {
  if (!condition) {
    std::fprintf(stderr, "FAILED: %s\n", what);
    ++failures;
  }
}

Bytes Hex(std::string_view text) {
  if (text == "-") return {};
  Bytes out;
  if (text.size() % 2) std::abort();
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    std::abort();
  };
  for (size_t i = 0; i < text.size(); i += 2)
    out.push_back(static_cast<uint8_t>(nibble(text[i]) << 4 | nibble(text[i + 1])));
  return out;
}

View Text(std::string_view text) { return {reinterpret_cast<const uint8_t*>(text.data()), text.size()}; }

// A stamp as the key service would make one.
const Stamp kStamp{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, 42, 1764000000};

// A labelled signature made exactly as the key service makes it.
Bytes SignLabelled(Algorithm algorithm, View secret, std::string_view label, View message,
                   const Stamp& stamp = kStamp) {
  return p::SignLabelled(algorithm, secret, label, stamp, message);
}

struct Pair {
  Bytes pub, secret;
};
Pair Generate(Algorithm algorithm) {
  const auto sizes = SizesOf(algorithm);
  Pair pair{Bytes(sizes.public_key), Bytes(sizes.secret_key)};
  bool ok = false;
  switch (algorithm) {
    case Algorithm::MlDsa87:
      ok = p::MlDsa87KeyPair(std::span<uint8_t, 2592>(pair.pub), std::span<uint8_t, 4896>(pair.secret));
      break;
    case Algorithm::SqiSignV:
      ok = p::SqiSignVKeyPair(std::span<uint8_t, 169>(pair.pub), std::span<uint8_t, 549>(pair.secret));
      break;
    case Algorithm::Secp256k1:
      ok = p::Secp256k1KeyPair(std::span<uint8_t, 65>(pair.pub), std::span<uint8_t, 32>(pair.secret));
      break;
  }
  Expect(ok, "key generation");
  return pair;
}

void Labels() {
  Expect(ValidLabel("gossip"), "plain label");
  Expect(ValidLabel("a.b_c-9"), "label with punctuation");
  Expect(ValidLabel(std::string(64, 'x')), "64-byte label");
  Expect(!ValidLabel(""), "empty label refused");
  Expect(!ValidLabel(std::string(65, 'x')), "65-byte label refused");
  Expect(!ValidLabel("Gossip"), "upper case refused");
  Expect(!ValidLabel("a/b"), "slash refused");
  Expect(!ValidLabel(std::string_view("a\0b", 3)), "NUL refused");
  const auto domain = Domain("gossip");
  Expect(std::string(domain.begin(), domain.end()) == "fortis/app/gossip", "domain string");
  // The length prefix keeps (label, message) pairs apart: "ab"+"c" is not "a"+"bc".
  Expect(SqiSignAppMessage("ab", kStamp, Text("c")) != SqiSignAppMessage("a", kStamp, Text("bc")), "SQIsign framing");
  Expect(Secp256k1AppDigest("ab", kStamp, Text("c")) != Secp256k1AppDigest("a", kStamp, Text("bc")),
         "secp256k1 framing");
  // The stamp: 32 bytes, machine, then sequence and time big-endian, and back.
  const auto encoded = EncodeStamp(kStamp);
  Expect(encoded[16 + 7] == 42 && encoded[15] == 16, "stamp layout");
  Expect(DecodeStamp(encoded) == kStamp, "stamp round trip");
  Expect(!DecodeStamp(View(encoded).first(31)), "short stamp refused");
  const StampedSignature stamped{kStamp, Bytes{9, 8, 7}};
  const auto travelled = DecodeStamped(EncodeStamped(stamped));
  Expect(travelled && travelled->stamp == kStamp && travelled->signature == stamped.signature,
         "stamped signature round trip");
  Expect(!DecodeStamped(View(encoded)), "a stamp alone is not a stamped signature");
  Expect(AlgorithmFrom(1) == Algorithm::MlDsa87 && AlgorithmFrom(3) == Algorithm::Secp256k1, "wire numbers");
  Expect(!AlgorithmFrom(0) && !AlgorithmFrom(4), "unknown wire numbers");
}

void RoundTrips() {
  const auto message = Text("block 1042 received");
  for (const auto algorithm : kAlgorithms) {
    const std::string name(Name(algorithm));
    const auto pair = Generate(algorithm);
    const auto sig = SignLabelled(algorithm, pair.secret, "gossip", message);
    Expect(!sig.empty(), (name + ": signs").c_str());
    Expect(Verify(algorithm, pair.pub, "gossip", message, kStamp, sig), (name + ": verifies").c_str());
    Expect(Verify(algorithm, pair.pub, "gossip", message, EncodeStamped({kStamp, sig})),
           (name + ": verifies as it travels").c_str());
    for (const auto& changed :
         {Stamp{kStamp.machine, kStamp.sequence + 1, kStamp.time},
          Stamp{kStamp.machine, kStamp.sequence, kStamp.time + 1}, Stamp{{}, kStamp.sequence, kStamp.time}})
      Expect(!Verify(algorithm, pair.pub, "gossip", message, changed, sig), (name + ": changed stamp refused").c_str());
    Expect(!Verify(algorithm, pair.pub, "gossip2", message, kStamp, sig), (name + ": other label refused").c_str());
    Expect(!Verify(algorithm, pair.pub, "gossip", Text("block 1043 received"), kStamp, sig),
           (name + ": other message refused").c_str());
    Expect(!Verify(algorithm, pair.pub, "Bad label", message, kStamp, sig), (name + ": invalid label refused").c_str());
    auto bent = sig;
    bent[bent.size() / 2] ^= 1;
    Expect(!Verify(algorithm, pair.pub, "gossip", message, kStamp, bent),
           (name + ": changed signature refused").c_str());
    const auto other = Generate(algorithm);
    Expect(!Verify(algorithm, other.pub, "gossip", message, kStamp, sig), (name + ": other key refused").c_str());
    Expect(!Verify(algorithm, pair.pub, "gossip", message, kStamp, View(sig).first(sig.size() - 1)),
           (name + ": short signature refused").c_str());
  }
}

// An unlabelled signature, the kind the protocol messages use, is never a valid labelled one.
void DomainSeparation() {
  const auto message = Text("FORTIS-FIVE-SIGNATURE-HELLO-v1 transcript");
  const auto ml = Generate(Algorithm::MlDsa87);
  Bytes raw(kMlDsa87Sizes.signature);
  Expect(p::MlDsa87Sign(std::span<uint8_t, 4627>(raw), message, {}, ml.secret), "ML-DSA empty-context signature");
  Expect(p::MlDsa87Verify(raw, message, {}, ml.pub), "ML-DSA empty context verifies raw");
  Expect(!Verify(Algorithm::MlDsa87, ml.pub, "x", message, kStamp, raw), "ML-DSA raw is not labelled");
  const auto labelled = SignLabelled(Algorithm::MlDsa87, ml.secret, "x", message);
  Expect(!p::MlDsa87Verify(labelled, message, {}, ml.pub), "ML-DSA labelled is not raw");

  const auto k1 = Generate(Algorithm::Secp256k1);
  std::array<uint8_t, 32> digest{};
  digest.fill(0x42);
  Bytes sig(72);
  sig.resize(p::Secp256k1SignDigest(std::span<uint8_t, 72>(sig), digest, k1.secret));
  Expect(p::Secp256k1VerifyDigest(sig, digest, k1.pub), "secp256k1 raw digest verifies");
  Expect(!Verify(Algorithm::Secp256k1, k1.pub, "x", digest, kStamp, sig), "secp256k1 raw digest is not labelled");
}

void Secp256k1Vectors() {
  // The secret scalar 1 has the generator as its public point.
  const auto one = Hex("0000000000000000000000000000000000000000000000000000000000000001");
  Bytes pub(65);
  Expect(p::Secp256k1PublicKey(std::span<uint8_t, 65>(pub), one), "public key of 1");
  Expect(pub == Hex("0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
                    "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
         "public key of 1 is the generator");
  Expect(!p::Secp256k1PublicKey(std::span<uint8_t, 65>(pub), Bytes(32, 0)), "zero secret refused");
  Expect(!p::Secp256k1PublicKey(std::span<uint8_t, 65>(pub),
                                Hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")),  // n itself
         "secret n refused");

  // RFC 6979 with SHA-256, the widely published case: secret 1, message "Satoshi Nakamoto".
  Bytes digest(32);
  {
    const auto m = Text("Satoshi Nakamoto");
    (void)mbedtls_sha256(m.data(), m.size(), digest.data(), 0);
  }
  Bytes sig(72);
  sig.resize(p::Secp256k1SignDigest(std::span<uint8_t, 72>(sig), digest, one));
  // r has its top bit set, so DER gives it a leading zero byte; s does not.
  const auto expected =
      Hex("3045"
          "022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
          "02202442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5");
  Expect(sig == expected, "RFC 6979 signature of \"Satoshi Nakamoto\" with secret 1");
  const auto g =
      Hex("0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
          "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8");
  Expect(p::Secp256k1VerifyDigest(expected, digest, g), "it verifies");

  // The same signature with a high s (n - s) is valid ECDSA, and refused.
  const auto high =
      Hex("3046"
          "022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
          "022100dbbd3162d46e9f9bef7feb87c16dc13b4f6568a87f4e83f728e2443ba586675c");
  Expect(!p::Secp256k1VerifyDigest(high, digest, g), "high s refused");
  // Not minimal: a zero byte before s, whose top bit is clear.
  const auto padded =
      Hex("3046"
          "022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
          "0221002442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5");
  Expect(!p::Secp256k1VerifyDigest(padded, digest, g), "non-minimal integer refused");
  // Negative: r without its leading zero byte.
  const auto negative =
      Hex("3044"
          "0220934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8"
          "02202442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5");
  Expect(!p::Secp256k1VerifyDigest(negative, digest, g), "negative integer refused");
  auto trailing = expected;
  trailing.push_back(0);
  Expect(!p::Secp256k1VerifyDigest(trailing, digest, g), "trailing byte refused");
  auto compressed = g;
  compressed[0] = 0x02;
  Expect(!p::Secp256k1VerifyDigest(expected, digest, compressed), "compressed public key refused");
}

// A checkpoint signed as the key service signs it, with this machine key.
Bytes SignCheckpoint(const Pair& machine, const Checkpoint& checkpoint) {
  auto out = CheckpointBody(checkpoint);
  Bytes sig(kMlDsa87Sizes.signature);
  const std::string_view context = "fortis/signing-log";
  Expect(p::MlDsa87Sign(std::span<uint8_t, 4627>(sig), out, Text(context), machine.secret), "checkpoint signs");
  out.insert(out.end(), sig.begin(), sig.end());
  return out;
}

std::array<uint8_t, 16> MachineId(View public_key) {
  std::array<uint8_t, 64> digest{};
  (void)mbedtls_sha512(public_key.data(), public_key.size(), digest.data(), 0);
  std::array<uint8_t, 16> id{};
  std::copy(digest.begin(), digest.begin() + 16, id.begin());
  return id;
}

void CloneEvidence() {
  const auto digest = NextHead({}, {1, 2, Algorithm::Secp256k1, "gossip", {}});
  Expect(Bytes(digest.begin(),digest.end()) ==
         Hex("e9102cf065304b80611fd4821c014c2446f90f9c3cfc6f5718eca689dc1f721b"),
         "signing log framing against OpenSSL");
  const auto k1 = Generate(Algorithm::Secp256k1);
  auto record = [&k1](std::string_view message, const Stamp& stamp) {
    const Bytes m(message.begin(), message.end());
    return SignedRecord{Algorithm::Secp256k1, k1.pub, "vote", m,
                        EncodeStamped({stamp, SignLabelled(Algorithm::Secp256k1, k1.secret, "vote", m, stamp)})};
  };
  const auto a = record("block 7 is A", kStamp);
  const auto b = record("block 7 is B", kStamp);
  Expect(ProvesClone(a, b), "two signatures with one sequence number prove a clone");
  Expect(!ProvesClone(a, a), "one signature twice proves nothing");
  Expect(!ProvesClone(a, record("block 7 is B", Stamp{kStamp.machine, kStamp.sequence + 1, kStamp.time})),
         "different sequence numbers prove nothing");
  auto forged = b;
  forged.message.back() ^= 1;
  Expect(!ProvesClone(a, forged), "an invalid signature proves nothing");

  // Machine statements: the identity's ML-DSA-87 root vouches for a machine key.
  const auto root = Generate(Algorithm::MlDsa87);
  const auto machine = Generate(Algorithm::MlDsa87);
  const std::string did = "did:fortis:pq2:" + std::string(128, 'a');
  const MachineStatement statement{did, MachineId(machine.pub), machine.pub, 1764000000};
  auto signed_statement = StatementBody(statement);
  Bytes sig(kMlDsa87Sizes.signature);
  Expect(p::MlDsa87Sign(std::span<uint8_t, 4627>(sig), signed_statement, Text("fortis/machine-statement"), root.secret),
         "statement signs");
  signed_statement.insert(signed_statement.end(), sig.begin(), sig.end());
  const auto verified = VerifyStatement(signed_statement, root.pub, did);
  Expect(verified && verified->machine == statement.machine, "a machine statement verifies");
  Expect(!VerifyStatement(signed_statement, machine.pub, did), "only the identity's root makes one");
  Expect(!VerifyStatement(signed_statement, root.pub, "did:fortis:pq2:" + std::string(128, 'b')), "it names one DID");
  const Checkpoint checkpoint{statement.machine, 0, 1764000000, Hash{}, machine.pub};
  Expect(verified && VerifyCheckpoint(SignCheckpoint(machine, checkpoint), *verified).has_value(),
         "a checkpoint of the stated machine is tied to the identity");
  const auto stranger = Generate(Algorithm::MlDsa87);
  const Checkpoint foreign{MachineId(stranger.pub), 0, 1764000000, Hash{}, stranger.pub};
  Expect(verified && !VerifyCheckpoint(SignCheckpoint(stranger, foreign), *verified),
         "a checkpoint of another machine is not");
}

void Pq2Compatibility() {
  // Node OS test vector with a synthetic network root.
  std::array<uint8_t,32> seed{};
  std::ranges::copy(Hex("331718734d78c81d228b4013990f908f58e41126380e39f331339e35dbc42fa9"), seed.begin());
  std::array<uint8_t,2592> update{};
  std::array<uint8_t,4896> secret{};
  Expect(p::MlDsa87KeyPair(update, secret, &seed), "seeded update root");
  auto account = Hex("04ace2ae158fdb66c6680fd68f7e9d13286ea29c6b6e8d6dc75eded0701c6cf4dd"
                     "65f0d6dd9882029ba511fdccb103024516f76fb7be33f052e065ca3991686b56");
  ManifestKeys roots{account, Bytes(169,0x5a), Bytes(update.begin(),update.end())};
  auto manifest = fa::Manifest(roots).value();
  Expect(fa::Did(manifest) ==
             "did:fortis:pq2:fd0f984a85b4aa7dc58f8b8bfdc964af964b82753af89cbe4b9c5fe83890134144db7ecbaa0f4cc9bf"
             "2351c430e15a1ed6e81577e2c5fc36b8cfa0d5c4db62f0",
         "pq2: manifest and DID");
  manifest.push_back(0);
  Expect(!fa::Did(manifest), "trailing bytes");
  manifest.resize(manifest.size()-2);
  Expect(!fa::Did(manifest), "truncated manifest");
  roots.account[0] = 2;
  Expect(!fa::Manifest(roots), "invalid account prefix");
}

void Authentication() {
  const auto ml = Generate(Algorithm::MlDsa87);
  const auto sq = Generate(Algorithm::SqiSignV);
  const auto ec = Generate(Algorithm::Secp256k1);
  const fa::Peer peer{"did:fortis:pq2:" + std::string(128,'a'), kStamp.machine, ml.pub, sq.pub, ec.pub};
  const fa::Digest binding{1};
  const auto now = kStamp.time;
  fa::Challenge challenge(peer, "vpn", binding, now);
  auto wire = challenge.message();
  Expect(fa::MatchesChallenge(wire, peer, "vpn", binding, now), "local context matches");
  Expect(!fa::MatchesChallenge(wire, peer, "account", binding, now), "wrong audience");
  Expect(!fa::MatchesChallenge(wire, peer, "vpn", {2}, now), "wrong channel");
  Expect(!fa::MatchesChallenge(wire, peer, "vpn", binding, now+60), "expired request");
  Expect(!fa::MatchesChallenge(wire.first(wire.size()-1), peer, "vpn", binding, now), "short request");
  struct TestSigner {
    const Pair &ml, &sq, &ec;
    Stamp stamp = kStamp;
    StampedSignature Sign(Algorithm algorithm, std::string_view label, View message) {
      const auto& key = algorithm == Algorithm::MlDsa87 ? ml : algorithm == Algorithm::SqiSignV ? sq : ec;
      ++stamp.sequence;
      return {stamp, SignLabelled(algorithm, key.secret, label, message, stamp)};
    }
  } signer{ml,sq,ec};
  Expect(!fa::Respond(signer, wire, peer, "other", binding, now) &&
         signer.stamp == kStamp, "wrong service never invokes signer");
  const auto proof = fa::Respond(signer, wire, peer, "vpn", binding, now).value();
  for (auto field : {&fa::Proof::ml_dsa87, &fa::Proof::sqisign_v, &fa::Proof::secp256k1}) {
    auto bad = proof;
    (bad.*field).back() ^= 1;
    Expect(!challenge.Accept(bad,now), "one corrupt signature");
    (bad.*field).clear();
    Expect(!challenge.Accept(bad,now), "one missing signature");
  }
  fa::Challenge other(peer, "vpn", binding, now);
  Expect(!other.Accept(proof, now), "distinct verifier nonce");
  Expect(!challenge.Accept(proof,now-1) && !challenge.Accept(proof,now+60), "lifetime boundaries");
  Expect(!fa::VerifyAll(peer,"service.registration.v1",wire,proof,now,now), "cross-service reuse");
  std::atomic<int> accepted{};
  auto attempt = [&] { if (challenge.Accept(proof,now+1)) ++accepted; };
  std::thread first(attempt);
  attempt();
  first.join();
  Expect(accepted==1 && !challenge.Accept(proof,now+2), "one successful completion");
}
}  // namespace

int main() {
  Labels();
  Pq2Compatibility();
  RoundTrips();
  DomainSeparation();
  Secp256k1Vectors();
  CloneEvidence();
  Authentication();
  return failures ? 1 : 0;
}
