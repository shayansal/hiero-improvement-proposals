---
hip: 0000
title: Ledger-Bound ML-DSA-44 Transaction Signatures
author: Shayan Salehi (@shayansal)
requested-by: Shayan Salehi (ColdAI)
discussions-to: https://github.com/hiero-ledger/hiero-improvement-proposals/pull/1550
type: Standards Track
category: Core
needs-hiero-approval: Yes
needs-hedera-review: Yes
status: Draft
created: 2026-09-09
updated: 2026-10-01, 2026-12-03
---

## Abstract

This HIP proposes an opt-in post-quantum transaction signature profile for Hiero networks, named HCPQ v1. HCPQ v1 uses the standardized FIPS 204 ML-DSA-44 primitive and does not introduce a new signature primitive or hardness assumption. It adds an ML-DSA-44 public-key variant to `Key` and an ML-DSA-44 signature variant to `SignaturePair`. The 1,312-byte public key is stored in account or other entity state, while each transaction identifies that key with an exact 32-byte SHA3-256 identifier and carries the raw 2,420-byte signature.

The signed transcript binds the signature to the HCPQ version, the network's configured ledger identifier, and the exact canonical `TransactionBody` bytes. Nodes reject alternate protobuf encodings for HCPQ-signed transactions and never accept caller-selected ledger identifiers. HCPQ is disabled by default and bounded by a network-configured per-transaction signature limit. Existing Ed25519 and ECDSA(secp256k1) keys and transactions are unchanged.

This proposal defines wire encodings, canonical transaction rules, failure behavior, mixed-key semantics, and rollout gates. It does not claim that current Hedera throughput is preserved. Network activation requires independent cryptographic review, SDK and wallet support, fee and throttle calibration, cross-implementation vectors, and representative multi-node performance testing.

## Motivation

Ed25519 and ECDSA(secp256k1) rely on discrete-logarithm problems that a sufficiently capable quantum computer could solve with Shor's algorithm. A migration path must be designed and deployed before such a computer exists. On a Hiero network every account's public key is part of public state from the moment the account is created, so an adversary with such a computer could forge signatures for any account whose key policy still accepts a classical key alone.

On 2 December 2026 the U.S. National Security Agency (NSA) advised the owners, operators, and vendors of National Security Systems to accelerate their transition to post-quantum cryptography immediately, and published the advisory *Immediate Actions to Push Toward Post-Quantum* ([NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/), [advisory](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)). The NSA reports that frontier AI companies have responsibly disclosed to the U.S. government recent discoveries affecting the security of some cryptographic systems in use today, and it treats these discoveries, together with progress in quantum computing, as a significant threat to systems that protect sensitive information. A joint statement issued the same day by the Office of the National Cyber Director, the NSA, and CISA assesses that these advances do not present an immediate and widespread threat, and calls on industry and government to upgrade their digital infrastructure expeditiously ([joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)). The NSA asks system owners to inventory the public-key algorithms and digital signatures they depend on, and to give priority to quantum-resistant firmware signatures and hardware roots of trust, because those are hard to update once deployed.

Ledger account keys are hard to update for similar reasons. They are long-lived, they are public, and replacing them needs action from every key holder, which takes years across an ecosystem. The protocol support has to exist well before holders need it. This HIP provides that support for Hiero transaction signatures. It does not claim compliance with the NSA's CNSA 2.0 requirements for National Security Systems; see [Relation to CNSA 2.0 and current guidance](#relation-to-cnsa-20-and-current-guidance).

Post-quantum signatures impose meaningful costs. ML-DSA-44 public keys and signatures are much larger than their classical counterparts, and verification has a different CPU and implementation profile. Stateful hash-based signatures also create unsafe backup and recovery failure modes for ordinary wallets. A Hiero profile therefore needs more than a new algorithm tag: it needs deterministic wire rules, replay-domain separation, bounded verification work, safe activation, and an explicit accounting of network and storage costs.

HCPQ v1 chooses the finalized FIPS 204 ML-DSA-44 primitive as a conservative baseline. It stores the public key only in the entity's key structure and transmits a fixed 32-byte identifier in ordinary signature maps. Existing Hiero threshold and key-list structures can express a transition policy requiring both classical and post-quantum authorization without defining a new hybrid primitive.

## Rationale

### Why ML-DSA-44

ML-DSA is standardized in FIPS 204 and is intended for digital signature generation and verification in the presence of quantum-capable adversaries. ML-DSA-44 is the smallest standardized ML-DSA parameter set and is therefore the least costly FIPS 204 starting point for transaction authorization. It is also the only FIPS 204 parameter set for which two signatures fit in one transaction under the current size limit; see [Relation to CNSA 2.0 and current guidance](#relation-to-cnsa-20-and-current-guidance).

Falcon-512, the basis for the future FN-DSA standard, has substantially smaller signatures and fast verification. However, draft FIPS 206 remains under development at the time of this HIP, and secure signing has unusually demanding floating-point, sampling, fault, and side-channel requirements. HCPQ v1 reserves no Falcon wire identifier. A later HIP can define an FN-DSA profile after the standard and hardened implementations are stable.

### Relation to CNSA 2.0 and current guidance

The NSA's CNSA 2.0 suite specifies ML-DSA-87 for digital signatures in National Security Systems ([CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)). Hiero networks are not National Security Systems, and HCPQ v1 makes no claim of CNSA 2.0 compliance. The deciding constraint for a transaction profile is size. The table below gives serialized `Transaction` sizes for a 60-byte `CryptoTransfer` body, computed in the same way as the table in [Multi-signer transactions and the transaction size limit](#multi-signer-transactions-and-the-transaction-size-limit), against the default `transaction.maxBytes` of 6,144 bytes:

| Parameter set | NIST security category | Signature | Public key | One signature | Two signatures |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 2 | 2,420 bytes | 1,312 bytes | 2,528 bytes | 4,988 bytes |
| ML-DSA-65 | 3 | 3,309 bytes | 1,952 bytes | 3,417 bytes | 6,766 bytes (exceeds the limit) |
| ML-DSA-87 | 5 | 4,627 bytes | 2,592 bytes | 4,735 bytes | 9,402 bytes (exceeds the limit) |

With one signature, ML-DSA-65 leaves room for a `TransactionBody` of at most 2,786 bytes and ML-DSA-87 for at most 1,468 bytes. Neither allows a second post-quantum signer, so neither could serve a payer and a second HCPQ-keyed account in the same transaction.

The Cryptography Incident Review Group (CIRG), in its assessment of the lattice results published in November 2026, recommends that adopters use the highest security level their application can support ([CIRG statement](https://cirg.org/statements/1/)). HCPQ v1 keeps ML-DSA-44 because of the size constraint above, and its algorithm identifier registry (see [Key identifier](#key-identifier)) lets a later HIP add ML-DSA-65 or ML-DSA-87 with its own identifier and wire fields without changing HCPQ v1 transcripts. Whether v1 should also define ML-DSA-87 is listed under [Open Issues](#open-issues).

### Why the full public key remains in entity state

A separate global key registry adds lifecycle, proof-of-possession, rent, deletion, collision, and mirror-history rules. It also introduces a new dependency in every authorization path. HCPQ v1 instead reuses the existing `Key`, `KeyList`, and `ThresholdKey` state model. The public key is paid for when an entity stores it. A transaction then carries only the full 32-byte key identifier plus the signature.

### Why an exact key identifier instead of a prefix

Existing signature pairs permit variable-length public-key prefixes. For a large post-quantum key this would either repeat substantial key material or permit ambiguous matching. HCPQ uses a full SHA3-256 identifier and forbids shortening. This gives constant-size lookup material and removes prefix ambiguity within the HCPQ key type.

### Why canonical bytes and a ledger-bound transcript

Signing parsed semantic fields while accepting several protobuf encodings risks different nodes or clients disagreeing about the signed byte string. HCPQ signs a domain-separated digest of the exact `TransactionBody` bytes and only accepts those bytes if they are exactly the deterministic PBJ protobuf encoding of the parsed body. Binding the configured ledger identifier prevents a valid signature from being replayed unchanged onto another Hiero network.

## User stories

> As an account holder, I want to place an ML-DSA-44 key in my account policy so that I can authorize transactions with a standardized post-quantum signature.

> As a wallet developer, I want one exact signing transcript and canonical serialization rule so that independently developed clients produce signatures every conforming node verifies identically.

> As a network operator, I want HCPQ disabled by default with a bounded signature count so that the network can benchmark, price, and activate the feature safely.

> As an organization migrating gradually, I want to combine classical and HCPQ keys with existing threshold structures so that I can require both during a transition period.

## Specification

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** in this section and the rest of this HIP are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) when, and only when, they appear in all capitals.

### Primitive and encodings

HCPQ v1 uses ML-DSA-44 as specified by FIPS 204.

| Value | Size | Encoding |
|---|---:|---|
| ML-DSA-44 public key | 1,312 bytes | Raw FIPS 204 public-key encoding |
| ML-DSA-44 signature | 2,420 bytes | Raw FIPS 204 signature encoding |
| HCPQ key identifier | 32 bytes | Complete SHA3-256 output |

All integer values in HCPQ transcripts are unsigned and big-endian. `||` denotes concatenation. ASCII domain strings include their terminating zero byte where shown.

### Key identifier

For an ML-DSA-44 public key `pk`, nodes and clients MUST compute:

```text
key_id = SHA3-256(
    "HCPQ-SIG-KEY-ID\0" ||
    0x01 ||
    0x02 ||
    public_key_length:u64 ||
    pk
)
```

`0x01` is the HCPQ version. `0x02` identifies ML-DSA-44 inside the transcript. The public-key length MUST be 1,312. The complete 32-byte `key_id` MUST be used; prefix truncation is invalid.

The HCPQ version byte and the algorithm identifier byte are independent. The version byte changes only if the key-ID or transaction transcript framing changes. The algorithm identifier names the signature primitive and parameter set:

| Algorithm identifier | Meaning |
|---|---|
| `0x00` | Reserved; never valid |
| `0x01` | Reserved; never assigned, to avoid confusion with the HCPQ version byte `0x01` |
| `0x02` | ML-DSA-44 (this HIP) |
| `0x03`–`0xFF` | Unassigned |

Each new algorithm identifier MUST be allocated by a HIP that also defines the corresponding `Key` and `SignaturePair` oneof fields, exact key and signature lengths, and the FIPS or other standard it profiles. For example, a later FN-DSA or ML-DSA-65 HIP would take the next unassigned identifier and its own wire fields without changing HCPQ v1 transcripts. Identifiers are never reused after allocation, including after a profile is deprecated.

### Transaction transcript

Let `ledger_id` be the immutable ledger identifier supplied by node configuration, and let `body` be the exact canonical protobuf bytes of `TransactionBody`. Clients MUST compute:

```text
transaction_digest = SHA3-256(
    "HCPQ-SIG-HEDERA-TX\0" ||
    0x01 ||
    ledger_id_length:u16 ||
    ledger_id ||
    transaction_body_length:u64 ||
    body
)
```

The ledger identifier MUST contain between 1 and 65,535 bytes. Nodes MUST obtain it from trusted network configuration and MUST NOT accept it from a transaction or API caller.

HCPQ uses pure ML-DSA: FIPS 204 `ML-DSA.Sign` (Algorithm 2) and `ML-DSA.Verify` (Algorithm 3). The pre-hash variant HashML-DSA (Algorithms 4 and 5) MUST NOT be used, and a HashML-DSA signature MUST fail verification. The signer and verifier MUST use the 14-byte ASCII context string `HCPQ-SIG-TX-v1` and MUST sign or verify the 32-byte `transaction_digest` as the message. The value passed to the FIPS 204 internal functions is therefore:

```text
M' = 0x00 || 0x0e || "HCPQ-SIG-TX-v1" || transaction_digest
```

The leading `0x00` byte identifies pure ML-DSA, and `0x0e` is the context length. Libraries that cannot accept a context string MAY implement HCPQ by passing `M'` to `ML-DSA.Sign_internal` and `ML-DSA.Verify_internal`. The published vectors include `M'` for each valid signature.

Signers SHOULD use the hedged variant with cryptographically secure operating-system-backed randomness. Failure to obtain randomness MUST fail signing. The FIPS 204 deterministic variant produces signatures that verify identically and is used only to make test vectors reproducible.

The following derivation vectors are normative lowercase hexadecimal outputs. They test the HCPQ framing and SHA3-256 steps, not ML-DSA public-key validity:

| Input | Expected output |
|---|---|
| `ledger_id = 00`, `body = 0a0101` | `transaction_digest = b06481a311d5d184b1524f565611f20dd7a48c1f5fb1388fe26c963abb9d84f1` |
| `pk = 1312` zero bytes | `key_id = 12e887dd05eccac5b490be89fd73d070109cc7dccbc615d06d466bc5f0b9caac` |

The complete conformance vectors are published with the reference implementation in `cryptography/hedera-cryptography-hcpq/src/test/resources/hcpq-v1/` ([`hiero-cryptography` PR #693](https://github.com/hiero-ledger/hiero-cryptography/pull/693)):

- `signature-vectors.json` covers key identifiers for seeded ML-DSA-44 keys, transaction digests with multi-byte length prefixes, valid signatures over canonical transaction bodies, and invalid signatures. The invalid cases cover cross-ledger replay, modified bodies, wrong and empty contexts, HashML-DSA, signing the raw body instead of the digest, wrong keys, mismatched or truncated key identifiers, and malformed lengths.
- `canonical-transaction-body-vectors.json` covers canonical `TransactionBody` encodings and alternate encodings that nodes MUST reject.

Implementations MUST produce the accept and reject result given for every test in both files. The signature vectors have been checked with two independent ML-DSA implementations (Bouncy Castle and OpenSSL).

### Protobuf changes

Add a public-key alternative to the `Key` oneof in `basic_types.proto`:

```protobuf
bytes ML_DSA_44 = 9;
```

The field MUST contain exactly the 1,312-byte raw public key.

Add a signature alternative to the `SignaturePair` signature oneof:

```protobuf
bytes ML_DSA_44 = 7;
```

For this signature type, `pubKeyPrefix` MUST contain exactly the 32-byte HCPQ `key_id`; it is not a variable-length prefix. The signature field MUST contain exactly the 2,420-byte raw signature.

`Key` field 9 and `SignaturePair` field 7 were unassigned on `hiero-consensus-node` `main` on 2026-09-30 and were still unassigned on 2026-12-03. If either number is taken before this HIP is accepted, the next free number is used and this section is updated.

### Canonical `TransactionBody` rule

If a `SignedTransaction.sigMap` contains at least one HCPQ signature, the node MUST:

1. strictly parse `SignedTransaction.bodyBytes` as a `TransactionBody`, rejecting malformed data and unknown fields;
2. deterministically encode the parsed body with the network's canonical PBJ protobuf codec; and
3. reject the transaction unless the encoded result is byte-for-byte identical to the original `bodyBytes`.

This rejects duplicate fields, non-minimal varints, alternate field ordering, explicit encodings of default values, trailing data, and other alternate byte encodings. Verification MUST use the original accepted `bodyBytes`; a node MUST NOT silently replace them with re-encoded bytes before verification.

The new canonical rule applies only when an HCPQ signature is present. It does not change the historical encoding compatibility of transactions signed only with Ed25519 or ECDSA(secp256k1).

#### Canonical encoding profile

Clients do not need PBJ to produce canonical bytes. The PBJ encoding of a `TransactionBody` is the unique encoding that satisfies all of the following rules, at every level of nesting:

1. Fields appear in ascending field-number order. This is not the order of declaration in the `.proto` file. For example, `batch_key = 73` is declared before `contractCall = 7` in `TransactionBody` but is encoded after every lower-numbered field that is present.
2. Each non-repeated field appears at most once. The elements of a repeated field appear consecutively, in order.
3. A singular scalar, string, bytes, or enum field without explicit presence is omitted when it holds its default value (zero, `false`, empty, or the zero enum value).
4. A message-typed field that is set is always encoded, even when empty. A member of a `oneof` that is set is always encoded, even when it holds a default value. For example, an empty `UtilPrngTransactionBody` selected in the `data` oneof is encoded as a zero-length field.
5. Repeated numeric and enum fields use packed encoding.
6. Varints and length prefixes use the minimal number of bytes. `sint32` and `sint64` fields use ZigZag encoding.
7. Strings are valid UTF-8.
8. There are no unknown fields and no bytes after the last field.

Google's reference protobuf encoder (`protoc`) reproduces every accepted body in the published vectors byte for byte. Not every protobuf library follows all eight rules, though. An encoder that writes fields in declaration order, writes every field explicitly set on a message object even when the value is the default, or keeps unknown fields produces bytes that parse successfully but are rejected. SDKs MUST check their output against the canonical-body vectors.

### Expansion and verification

For each required `Key.ML_DSA_44` value, a node MUST:

1. reject a public key whose length is not exactly 1,312 bytes;
2. compute its complete HCPQ `key_id`;
3. match only a `SignaturePair.ML_DSA_44` with an exactly equal 32-byte `pubKeyPrefix`;
4. reject a signature whose length is not exactly 2,420 bytes;
5. compute the transaction transcript from the configured ledger ID and accepted canonical body bytes; and
6. verify the signature with ML-DSA-44 and context `HCPQ-SIG-TX-v1`.

Malformed keys, identifiers, signatures, contexts, ledgers, or public-key encodings MUST fail closed. Key-identifier comparison SHOULD use a constant-time equality function. HCPQ keys MUST participate in existing key-list, threshold-key, schedule-signature, consensus-submit-key, and authorization traversal rules in the same role as other primitive cryptographic keys.

The existing arbitrary-message `isAuthorized` system-contract path is outside HCPQ v1 because it has neither the transaction transcript nor the trusted ledger-domain API defined here.

### Activation and resource bound

Nodes MUST expose network-controlled configuration equivalent to:

```text
hcpq.enabled = false
hcpq.maxSignaturesPerTransaction = 1
```

When HCPQ is disabled, transactions containing HCPQ signatures and attempts to store new HCPQ keys MUST fail with `NOT_SUPPORTED`. When enabled, the node MUST reject any transaction exceeding the configured HCPQ signature count before cryptographic verification. The initial activation value SHOULD be one until fees, throttles, and representative network benchmarks justify a higher value.

#### Multi-signer transactions and the transaction size limit

Each HCPQ entry in a `SignatureMap` adds 2,460 bytes to the serialized transaction: the 2,420-byte signature, the 32-byte key identifier, and protobuf framing. Against the default `transaction.maxBytes` of 6,144 bytes, the serialized transaction sizes are:

| Signatures on a 60-byte `CryptoTransfer` body | Serialized `Transaction` |
|---|---:|
| 1 HCPQ | 2,528 bytes |
| 1 HCPQ + 1 Ed25519 | 2,630 bytes |
| 2 HCPQ | 4,988 bytes |
| 3 HCPQ | 7,448 bytes (exceeds the limit) |

The size limit therefore allows at most two HCPQ signatures in one transaction, whatever `hcpq.maxSignaturesPerTransaction` is set to. With two, the `TransactionBody` can be at most 1,215 bytes. With one, it can be at most 3,675 bytes.

With the initial `hcpq.maxSignaturesPerTransaction = 1`, a transaction that needs two HCPQ signatures is rejected. Examples:

- an HCPQ-keyed payer transferring from, or updating, a different HCPQ-keyed account;
- a token or topic operation where both the payer and an admin, treasury, or submit key are HCPQ keys;
- a `ThresholdKey` or `KeyList` that requires two HCPQ keys;
- a `ScheduleSign` that adds a second HCPQ signature in the same transaction.

Transactions that combine one HCPQ signature with any number of Ed25519 or ECDSA(secp256k1) signatures are unaffected. Until the limit is raised, the cases above can be split across transactions. For example, a scheduled transaction can collect its HCPQ signatures through several `ScheduleSign` transactions, each carrying at most one HCPQ signature, including the payer's. Wallets and SDKs SHOULD detect a second required HCPQ signature before submission and report it clearly. Raising the value to two is a governance decision that SHOULD be informed by benchmarks of two-signature verification cost. Going above two requires a separate change to the transaction size limit.

### Mixed and migration policies

Existing `KeyList` and `ThresholdKey` semantics are unchanged. For example, a two-of-two threshold containing one Ed25519 key and one HCPQ key requires both signatures over the same `TransactionBody`; each algorithm retains its own existing message processing and the HCPQ signature additionally applies its ledger-bound transcript.

Networks and wallets SHOULD support staged migration: add a post-quantum key under a multi-key policy, verify operational recovery, then consider removing the classical key only after the ecosystem and network have met their adoption criteria.

A policy that requires both an HCPQ signature and a classical signature stays secure as long as either the module-lattice assumptions behind ML-DSA or the discrete-logarithm assumption behind the classical key holds. When a wallet or SDK adds an HCPQ key to an entity, it SHOULD by default create such a policy, for example a `KeyList` containing the existing Ed25519 or ECDSA(secp256k1) key and the new HCPQ key. This follows the CIRG's recommendation to combine schemes with different mathematical foundations ([CIRG statement](https://cirg.org/statements/1/)). The policy needs one HCPQ signature and one classical signature per transaction, 2,630 bytes for a 60-byte body, so it works with the initial `hcpq.maxSignaturesPerTransaction = 1`. A policy that consists of an HCPQ key alone remains valid, but it SHOULD be an explicit choice of the key holder rather than a wallet default.

### Impact on Mirror Node

Mirror nodes and protobuf consumers must preserve and expose the new `Key.ML_DSA_44` and `SignaturePair.ML_DSA_44` fields. Public keys add 1,312 bytes wherever an entity key is stored or emitted. Each HCPQ signature adds 2,452 bytes of signature material and key identifier before protobuf tags and length prefixes. Unknown-field handling and software-version sequencing must prevent older consumers from silently misrepresenting these values.

### Impact on SDK

SDKs must add ML-DSA-44 key generation/import, secure private-key storage, exact public-key and signature encodings, HCPQ key-ID derivation, canonical `TransactionBody` serialization, ledger-ID selection from a trusted network profile, and the HCPQ transcript. SDKs must refuse shortened key identifiers and malformed lengths, and they must pass the published signature and canonical-body vectors. Hardware-wallet and remote-signer protocols require explicit support; software fallback is not evidence of side-channel-resistant signing.

## Backwards Compatibility

The protobuf additions use previously unassigned oneof field numbers. Existing Ed25519 and ECDSA(secp256k1) key and signature semantics remain unchanged, and their transactions do not acquire the new canonicalization requirement.

Activation requires a coordinated network upgrade. Older nodes that do not understand the new fields reject them during strict parsing, so HCPQ must remain disabled until every consensus node and required downstream consumer is upgraded. Once an entity changes its controlling policy to require HCPQ, older wallets and SDKs cannot authorize that entity; migration tooling must communicate this clearly and retain a tested recovery path.

## Network Optionality

HCPQ is optional for each network, following [HIP-1, Networks and HIP Adoption](./hip-1.md#networks-and-hip-adoption).

- **Mandatory or optional:** optional. No other functionality depends on HCPQ, and Ed25519 and ECDSA(secp256k1) keys, signatures, and transaction encodings behave the same whether or not a network enables it.
- **Configuration and defaults:** HCPQ is controlled by the network properties `hcpq.enabled` (default `false`) and `hcpq.maxSignaturesPerTransaction` (default `1`), described under [Activation and resource bound](#activation-and-resource-bound). A network that never changes them never accepts an HCPQ key or signature.
- **Networks that do not enable HCPQ:** transactions that carry an HCPQ signature, and transactions that would store a `Key.ML_DSA_44`, fail with `NOT_SUPPORTED`. No HCPQ keys or signatures enter state, records, block streams, or mirror-node data. SDKs SHOULD report `NOT_SUPPORTED` as "post-quantum signatures are not enabled on this network" rather than as a generic failure.
- **Code that ships to every network:** the new protobuf fields and the parsing and verification code are part of every Hiero release. The canonical `TransactionBody` rule applies only to transactions that carry an HCPQ signature, so it has no effect on a network that does not enable HCPQ.
- **Disabling after adoption:** while HCPQ is disabled, an entity whose key policy requires an HCPQ signature cannot authorize transactions. A network SHOULD NOT disable HCPQ once such entities exist, except as an emergency measure announced together with a recovery plan.
- **Independent adoption:** every HCPQ signature commits to the ledger identifier of the network it was made for, so enabling HCPQ on one network never makes its signatures valid on another, and each network can adopt it on its own schedule.

## Security Implications

HCPQ's post-quantum security is inherited from ML-DSA-44 and SHA3-256. This HIP does not provide a new security reduction and does not make ML-DSA signatures smaller.

The principal security considerations are:

- **Implementation and side channels:** signing code handles long-lived secret material and complex sampling. Production wallets, HSMs, and hardware devices require implementation-specific timing, power, electromagnetic, fault, and randomness review.
- **Denial of service:** signatures are large and verification consumes CPU before ordinary transaction handling. Default-off activation, strict size checks, a signature-count bound, ingress throttles, and fees calibrated to measured resource costs are required.
- **Canonicalization:** every implementation must agree on exact accepted bytes. The published canonical-body vectors cover duplicate fields, explicit default values, field ordering (including `.proto` declaration order), overlong varints and lengths, unpacked repeated fields, truncation, trailing bytes, invalid UTF-8, and unknown fields. Each alternate encoding in them parses to the same `TransactionBody` as a canonical one, so only the canonical rule rejects it.
- **Replay:** the configured ledger ID and purpose-specific domain/context prevent cross-ledger and cross-protocol reuse when implemented as specified.
- **Key identification:** complete 32-byte identifiers are mandatory. Implementations must never fall back to ordinary prefix matching.
- **Cryptanalytic progress against module lattices:** on 30 November 2026 Anthropic published results on lattice cryptography, including a quantum algorithm with better asymptotic scaling for problems on integral and module lattices, the problem family behind ML-DSA ([results and formal proofs](https://github.com/anthropics/formal-math/tree/main/lattices)). The CIRG's initial assessment calls the attack galactic, finds that it falls far short of compromising the current NIST standards, and puts its cost against ML-DSA-44 well beyond 2<sup>1000</sup> quantum operations even under assumptions favourable to the attacker ([CIRG statement](https://cirg.org/statements/1/)). The CIRG recommends continuing the migration to post-quantum cryptography, choosing the highest security level an application can support, combining schemes with different mathematical foundations, and building systems so that individual schemes can be replaced quickly. HCPQ answers the last two with the hybrid default in [Mixed and migration policies](#mixed-and-migration-policies) and the algorithm identifier registry in [Key identifier](#key-identifier). The security level is an open issue.
- **Migration:** post-quantum algorithms do not protect an account that still permits a vulnerable classical key alone. Conversely, prematurely requiring HCPQ can lock out unsupported wallets.
- **Provider isolation:** a reference implementation should avoid mutating a JVM-wide cryptographic-provider registry and must pin and review its provider version.

Independent cryptographic and implementation review is a prerequisite to production activation. Passing local unit tests or a single-node benchmark is not sufficient.

## Performance and capacity

An HCPQ signature pair carries 2,420 signature bytes and a 32-byte key identifier, versus a 64-byte Ed25519 signature and typically shorter key-prefix material. The 1,312-byte public key is stored in entity state rather than repeated in each transaction. The size limit allows at most two HCPQ signatures per transaction; see [Multi-signer transactions and the transaction size limit](#multi-signer-transactions-and-the-transaction-size-limit).

The reference code has local primitive microbenchmarks, but this HIP intentionally makes no claim that Hedera's advertised or observed transaction throughput is preserved. Before activation, operators must measure at minimum:

- sustained ingest, pre-handle, consensus, reconnect, and state-proof behavior on a representative multi-node network;
- transactions containing one HCPQ signature and mixed threshold policies;
- bandwidth, record/block-stream, mirror-node, and state growth;
- adversarial malformed inputs and signature floods;
- p50, p95, and p99 end-to-end latency and CPU headroom at target load; and
- wallet signing performance, power use, and entropy failure behavior.

The acceptance target and corresponding fee/throttle schedule are governance decisions informed by those measurements. A 10,000-transactions-per-second claim requires an end-to-end network test at that load; primitive verifications per second cannot establish it.

## How to Teach This

HCPQ v1 should be described as “a Hedera transaction profile for standardized ML-DSA-44,” not as a newly invented signature algorithm and not as Falcon. The shortest useful mental model is:

1. store the large ML-DSA public key once in the entity's normal key policy, by default next to the existing classical key;
2. put its full 32-byte HCPQ identifier beside each transaction signature;
3. sign one canonical, ledger-bound transaction digest; and
4. activate only after the network, wallets, fees, and audits are ready.

Developer documentation should include exact transcript vectors, canonical protobuf examples, migration examples using threshold keys, and conspicuous warnings against protecting real assets with unaudited or unsupported signers.

## Reference Implementation

The draft reference implementation is split so the primitive profile can be reviewed independently from consensus-node integration:

- [`hiero-cryptography` PR #693](https://github.com/hiero-ledger/hiero-cryptography/pull/693): Java ML-DSA-44 key generation, raw key encoding, key-ID derivation, transcript signing, and fail-closed verification, with unit tests. It also contains the conformance vectors described under [Transaction transcript](#transaction-transcript), a test that recomputes every value in them, and a script that re-checks the signature vectors with OpenSSL.
- [`hiero-consensus-node` PR #27253](https://github.com/hiero-ledger/hiero-consensus-node/pull/27253): protobuf fields, exact-key-ID expansion, ledger-bound verification, canonical transaction enforcement, entity-key validation, mixed-key traversal, default-off configuration, signature-count bounds, and integration tests.

Neither draft is a production activation recommendation.

## Rejected Ideas

### Inventing a new post-quantum primitive

Designing a new hardness assumption or signature construction would require years of public cryptanalysis and standardization. HCPQ deliberately composes a standardized primitive with Hiero-specific transcript and wire rules.

### Falcon-512 or pre-standard FN-DSA in v1

The smaller signature is attractive, but draft-standard churn and signing-side implementation risks are inappropriate for the first production-oriented profile. A later HIP can add final FN-DSA under a new, explicit algorithm and wire version.

### Stateful hash-based signatures

XMSS and LMS require durable one-time state coordination. Wallet restore, multi-device use, concurrent signing, and backup rollback can cause catastrophic state reuse. These schemes are not proposed for general account transaction signing.

### Stateless hash-based signatures (SLH-DSA) in v1

SLH-DSA, standardized in FIPS 205, depends only on the security of its hash function, so pairing it with ML-DSA would give a hybrid of two post-quantum schemes with different mathematical foundations. Its smallest standardized signatures, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, are 7,856 bytes each, which exceeds the 6,144-byte transaction limit on its own. SLH-DSA would therefore need large-transaction support and is left to a future HIP that can allocate its own algorithm identifier.

### A global public-key registry

A registry avoids storing the full key in every entity but adds a new state authority, proof-of-possession ceremony, rotation and deletion rules, rent, collision behavior, and historical lookup requirements. Reusing the existing entity key model is smaller in protocol surface and keeps authorization self-contained.

### Repeating the full public key in every transaction

This would add 1,312 bytes to each signature pair. The exact 32-byte identifier provides unambiguous matching to the public key already present in required-key state.

### Requiring a new bespoke hybrid signature

Existing threshold and key-list policies already express classical-plus-post-quantum authorization. A new hybrid primitive would duplicate policy semantics and complicate recovery and fee calculation.

## Open Issues

- Run the published signature and canonical-body vectors in at least two independent SDK implementations, and extend them with any cases those implementations find. The vectors now cover the transcript, key identifiers, deterministic signatures, invalid signatures, and canonical and non-canonical `TransactionBody` encodings. Cross-language agreement on canonical bytes is the main prerequisite for SDK support.
- Determine fees and ingress throttles from representative multi-node capacity tests.
- Decide the initial network value for `hcpq.maxSignaturesPerTransaction` (one or two) after mixed-key and two-signature benchmarks. More than two requires a separate change to `transaction.maxBytes` or to large-transaction support.
- Decide whether HCPQ v1 should also allocate ML-DSA-87, the CNSA 2.0 parameter set, or ML-DSA-65 under the algorithm identifier registry. Both give a higher NIST security category, as the CIRG recommends, but each fits only one signature per transaction within the current size limit (see [Relation to CNSA 2.0 and current guidance](#relation-to-cnsa-20-and-current-guidance)).
- Define SDK, remote-signer, HSM, hardware-wallet, and key-backup interoperability profiles.
- Specify mirror-node presentation and historical key-query behavior.
- Decide whether a future HIP should extend arbitrary-message and smart-contract authorization APIs with a trusted ledger-bound HCPQ domain.
- Complete independent cryptographic, JVM-provider, side-channel, and consensus-integration review before any production activation.

## References

- [NIST FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST Post-Quantum Cryptography project status](https://csrc.nist.gov/Projects/post-quantum-cryptography)
- [NSA, "NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems", press release, 2 December 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [NSA, "Immediate Actions to Push Toward Post-Quantum", cybersecurity advisory, December 2026](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
- [ONCD, NSA, and CISA, "Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities", 2 December 2026](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [NSA, Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
- [Cryptography Incident Review Group, "Initial Assessment of Anthropic's Findings on Lattice Cryptography", 30 November 2026](https://cirg.org/statements/1/)
- [Anthropic, lattice cryptography results and formal proofs](https://github.com/anthropics/formal-math/tree/main/lattices)
- [Hiero Improvement Proposal Process](./hip-1.md)
- [Hedera `basic_types.proto`](https://github.com/hiero-ledger/hiero-consensus-node/blob/main/hapi/hedera-protobuf-java-api/src/main/proto/services/basic_types.proto)
- [Discussion and review history of this HIP: pull request #1550](https://github.com/hiero-ledger/hiero-improvement-proposals/pull/1550)

## Copyright/license

This document is licensed under the Apache License, Version 2.0 —
see [LICENSE](../LICENSE) or <https://www.apache.org/licenses/LICENSE-2.0>.
