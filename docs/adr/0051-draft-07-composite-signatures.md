# ADR 0051: Draft-07 composite signatures replace draft-03

Status: Accepted

Date: 2026-12-03

## Context

`jose-rs` 0.13.1 implements the six combinations from
`draft-ietf-jose-pq-composite-sigs-03`. The `-07` revision, published on
2026-11-23, selects five combinations and delegates the aggregate key,
signature, and message-representative rules to RFC 10073. The retained ECDSA
algorithm names have incompatible wire encodings: public points gain the X9.62
uncompressed prefix, private scalars become exact DER `ECPrivateKey` values,
and signatures become variable-length canonical DER values.

The reviewed normative snapshot is
`specs/draft-ietf-jose-pq-composite-sigs-07.html`, SHA-256
`b9a8a5502498b3ff89134496eb23e3c4787da8f6736e44d4d60bf66a6c868687`.
RFC 10073 defines composite processing and RFC 9964 defines AKP JWKs and pure
ML-DSA. Composite `-07` remains an Internet-Draft and is not described as an
RFC.

## Decision

The `post-quantum` feature exposes exactly these five draft-07 composites:

- `ML-DSA-44-ES256`
- `ML-DSA-65-ES256`
- `ML-DSA-65-ES384`
- `ML-DSA-87-ES384`
- `ML-DSA-44-Ed25519`

Draft-07 is the only meaning of the retained names. Normal verification does
not retry draft-03 after a failure, and key import does not infer a legacy
revision from lengths. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are removed
from parsing, capability reports, and public enum variants. A future legacy
reader would require a separate explicit compatibility design and ADR.

`kryptering` owns the closed variant set, exact RFC 10073 component encodings,
key validation, message representative, signing, and verification. `jose-rs`
owns JOSE identifiers, AKP JWK conversion and policy, protected bytes, and JWS
serialization. No DER, curve, or signature-combining logic is duplicated in
the JOSE layer.

Composite components remain inseparable. Generation creates both components
together. Aggregate import/export does not expose component private keys or
invent a PKCS#8/SPKI wrapper. Imported keys require external provenance that
the components were generated together and are not reused, as required by
draft-07 section 6.2 and RFC 10073.

This is a breaking release boundary. `kryptering` 0.8.0 provides the backend
surface, and the matching `jose-rs` release must not be a patch release.

## Security boundaries

Both component signatures must verify. Malformed ECDSA DER, non-canonical
points or private keys, component corruption, key/algorithm mismatch, and
draft-03 encodings are rejected without fallback. JWK `alg`, `use`, and
`key_ops` pins and caller algorithm allow-lists remain enforced by the shared
JWS paths. Original protected bytes remain the authenticated input.

Secret aggregate private material remains in zeroizing owners and diagnostics
do not include it. Existing token and key limits are applied before expensive
cryptography. Pure RFC 9964 ML-DSA behavior is unchanged.

## Consequences

ECDSA composite keys and signatures created under draft-03 cannot be relabeled
or verified by the draft-07 implementation. Deployments must generate new
ECDSA composite keys and new thumbprint-derived `kid` values, then coordinate a
cutover because the retained `alg` strings carry no revision signal.

`ML-DSA-44-Ed25519` keeps compatible component encodings, but compatibility is
claimed only where the draft-07 vector and current combiner behavior verify.
Capability documentation and tests now cover five composites. The draft-07
Appendix A.1 examples are pinned as independent acceptance vectors.
