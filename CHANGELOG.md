# Changelog

All notable changes to `jose-rs` from the `0.5.0` release onward are documented here.

## [0.14.0] - 2026-12-03

### Added

- Add draft-07 `ML-DSA-65-ES384` composite signatures through AKP JWK,
  compact/JSON JWS, detached RFC 7797 payloads, and JWT paths.
- Pin all five Appendix A.1 vectors from
  `draft-ietf-jose-pq-composite-sigs-07` and record the boundary in ADR 0051.

### Changed

- **Source and wire breaking:** replace the six draft-03 composites with the
  five draft-07 combinations backed by kryptering 0.8.0 and RFC 10073.
  `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are removed; exhaustive
  `JwsAlgorithm` matches must add `MlDsa65Es384` and remove those variants.
- ECDSA composite public keys now use uncompressed X9.62 points, private keys
  use exact DER `ECPrivateKey`, and signature components use variable-length
  canonical DER. Draft-03 ECDSA keys and signatures are not retried.

### Security

- Deployments upgrading composite ECDSA keys must generate fresh keys and new
  thumbprint-derived `kid` values. The retained `alg` names do not identify a
  draft revision, so draft-03 and draft-07 verification cannot be mixed safely.

## [0.13.1] - 2026-11-27

### Changed

- Raise `MAX_TOKEN_BYTES` from 1 MiB to 4 MiB to accommodate larger
  post-quantum and proof payloads and their JWE envelopes. Limits derived from
  this constant also increase, including the default JWK Set byte budget from
  4 MiB to 16 MiB. Applications should account for the higher memory budget.
  No public API signatures, dependencies or MSRV changed.

### Fixed

- Scale oversized PEM, JWT payload and JWK Set regression fixtures with their
  configured limits. The JWK Set regression now verifies rejection by the byte
  budget before parsing, rather than by the entry-count limit.

## [0.13.0] - 2026-11-23

### Added

- Added the `rsa-oaep` feature for peers requiring RSA-OAEP with SHA-1. The existing `deprecated` feature includes it.

## [0.12.1] - 2026-11-18

### Added

- Implement `std::str::FromStr` for `JwsAlgorithm`, `JweAlgorithm` and
  `JweEncryption`. Callers can use `"Ed448".parse::<JwsAlgorithm>()` or the
  existing inherent `from_str` methods. Both use the same exact wire names,
  feature gates and `JoseError::UnsupportedAlgorithm` errors.

## [0.12.0] - 2026-11-17

### Added

- Standalone pure Ed448 signatures with empty context: `JwsAlgorithm::Ed448`,
  `generate_ed448()`, `KeyGeneration::Ed448`, OKP JWK conversion and RFC 8410
  PKCS#8/SPKI/PEM import/export. Uses the existing kryptering 0.7.1 primitive.
- Authenticated JWT verification with JWK Sets, with legacy and explicit bounded
  selection variants and `Authenticated::verified_key_index()` (ADR 0044).
- `UnverifiedJwt` inspection followed by bounded verification, and synchronous
  `decode_self_signed` for embedded candidate-key discovery. Neither establishes
  issuer trust or fetches keys. The deprecated inspection API remains available.
- `Validation::signature_only()`, `without_exp()`, `without_nbf()` and
  `without_iat_future_check()`; normal validation defaults are unchanged (ADR 0046).

### Changed / migration

- Edwards JWK pins accept `EdDSA` and the matching curve-specific name in either
  direction, with strict curve/key-operation checks. JWT algorithm allowlists
  still compare wire names exactly. This supersedes ADR 0006's spelling restriction
  (ADR 0043); use an allowlist when requiring fully specified headers.
- **Source breaking:** `Claims.extra` and `JoseHeader.extra` are now sorted
  `BTreeMap`s. Convert HashMaps with `.into_iter().collect()` (ADR 0045).
- **Source breaking:** exhaustive `JwsAlgorithm`/`KeyGeneration` matches need an
  Ed448 arm. `Authenticated` has private verification-index metadata: external
  construction/exhaustive struct patterns must use the verification APIs/accessors.
- Keep PKCS#11 enabled by default; document `default-features = false` for software
  consumers. No crypto dependencies or MSRV changes; lockfile diffs only bump this package.

### Fixed

- Add blocking independent PBES2 vectors at 1 000 and 2 048 iterations for all
  three PBES2 algorithms, plus bidirectional non-default-count peer checks.
- Make the PBES2 timing-ratio check advisory so shared-runner timing noise cannot
  fail CI. Remove the misleading malformed-DER timing assertion; deterministic
  PBES2 and PKCS#8 work-budget regressions remain required (ADR 0048).

### Security

- Reject duplicate JSON members at every JWT discovery payload depth before
  normalizing claims. Embedded key-policy ambiguity now fails before the
  self-signed selector runs; ordinary JWT claims parsing is unchanged (ADR 0047).

- Correct stale audit guidance: RustSec lists `rsa >=0.10.0` as patched for
  RUSTSEC-2023-0071; the locked 0.10.0 needs no exception. Both signing and
  decryption use the patched private-operation implementation. No advisory ignores
  remain. Historical ADRs retain their contemporaneous advisory assessments.

## [0.11.0] - 2026-11-10

### Changed

- Raised the minimum supported Rust version from 1.88 to 1.89. Users on Rust
  1.88 must stay on jose-rs 0.10.x. The new floor allows AES 0.9.4. See ADR 0041.
- Updated Kryptering to 0.7.1, RSA to stable 0.10.0, base64 to 0.23.1,
  and compatible direct and transitive dependencies. Updated the interop
  harness lockfile to match.

### Security

- Updated `crypto-bigint` and `ctutils` to patched releases, clearing their
  RustSec advisories. `cargo audit --deny warnings` passes without advisory
  ignores. The locked `rsa 0.10.0` is in RustSec's patched range for the
  RSA timing advisory (corrected in the 0.12.0 documentation review).

## [0.10.0] - 2026-10-20

### Fixed

- Preserve the relative order of retained private members when a flattened JWE is
  serialized, matching the `FlattenedJwe::other` round-trip contract.
- Preserve arbitrary-precision numbers in unregistered JWT claims instead of allowing
  repeated parse/serialize cycles to change their value.

### Security

- Bound attacker-controlled work before cryptography: JSON duplicate tracking is linear,
  General JWS applies its signature ceiling before result/key construction, JWE checks
  algorithms, encoded sizes, plaintext limits and external AAD before body decoding or
  key recovery, and JSON password decryption now accepts a per-call PBES2 budget. RSA
  generation/import uses one 2048–8192-bit policy and a 64-KiB DER input ceiling. See
  ADR 0038.
- Flattened and General JWS verification now rejects protected/unprotected header-name
  collisions using the original protected JSON member set, including members whose value
  is `null`. See ADR 0039.
- Private PEM/PKCS#8 buffers and X25519 scalar temporaries are zeroizing. Encrypted
  PKCS#8 maps all failures after CBC decryption begins to one coarse error, closing the
  padding-versus-inner-format distinction. `Password::from_bytes` now takes a borrowed
  slice; use `Password::from(Vec<u8>)` or `Password::from(String)` to transfer an owned
  input without an unwiped copy. See ADR 0040.

### Changed

- Bumped the crate version to `0.10.0`.
- Upgraded Kryptering to 0.7 and moved direct RustCrypto dependencies to its coordinated
  trait-version family. Resolver 3 preserves the declared Rust 1.88 floor (selecting
  `aes` 0.9.2 there), `rand` 0.8 and `num-bigint-dig` leave the graph, and classical and
  post-quantum PKCS#8 use one dependency. See ADR 0037.

- JWT claim parsing and serialization are now unambiguous by construction (L1):
  `Claims::from_json_bytes` rejects payloads with duplicate top-level members
  (naming the member) and enforces `MAX_TOKEN_BYTES` before parsing, and
  `Claims::to_json_vec` refuses to serialize a claim set whose unregistered map
  repeats a registered name — which would have emitted the member twice. All JWT
  entry points, including nested and inspection paths, go through these.
  `Claims::from_json_value` documents that a `Value` has already resolved any
  duplicate. Documented semantics: `null` registered claims read as absent,
  unregistered claims keep their `null`, NumericDate and large integers keep
  exact precision. See ADR 0029.

### Added

- A checked dependency, MSRV and platform record (Q2): `docs/dependencies.md` states the
  declared MSRV and the rule that raising it is breaking, the backend as the ceiling on
  feature work (A0-A3, each naming the missing primitive), the feature-to-dependency
  mapping, every direct dependency with its locked version, the unified RustCrypto trait
  family, the coordinated-upgrade sequence, the
  compile-time refusals that make SHA-1/DES/3DES key-encryption schemes unreachable, and
  the single advisory ignore with its mitigation. `tests/dependency_policy.rs` (8 tests)
  asserts all of it against `Cargo.toml`, `Cargo.lock` and `.cargo/audit.toml` - including
  that `dev-dependencies` stays empty and `src/` contains no `unsafe`, process, network or
  filesystem access. `scripts/dependency-report.sh` regenerates the inputs. See ADRs 0036
  and 0037.

- A performance baseline harness and its invariants (Q1): `examples/perf_baseline.rs`
  measures the axes the roadmap names — recipient counts, repeated key conversion, KDF
  cost, post-quantum encodings, the new parsers — printing markdown or `--json` with a
  `per unit` column; `docs/performance-baseline.md` records the procedure and why
  machine-specific numbers are not committed; and `tests/perf_baselines.rs` (5 tests)
  enforces four self-calibrated shapes in CI: single-recipient decrypt does not scale
  with recipient count, key conversion is not super-linear, password derivation follows
  the caller's budget, and an oversized document is refused before it is parsed. See
  ADR 0035, including the correction it documents: `SetLimits`'s byte budget can fire
  pre-parse and its entry budget cannot, so their contracts are asserted separately.

- Fuzz coverage for the parsers added since the harnesses were written (Q0): eight new
  harnesses (`jwk_from_pem`, `jwk_from_der`, `certificate_extract`, `encrypted_pkcs8`,
  `jwkset_select`, `jwe_json_flattened`, `jwe_json_general`, `jwt_claims`), a
  checked-in seed corpus generated by `examples/fuzz_seeds.rs` (byte-stable, fixed key
  material), and `tests/fuzz_regressions.rs` (17 tests), which mirrors every harness's
  input sequence and replays each seed plus deterministic mutations on stable — so fuzz
  logic executes in CI rather than only building there. Two mechanical checks keep the
  copies together: every entry point a harness calls must appear in the mirror (skips
  need a written reason and fail once stale), and every harness is syntax- and
  `[[bin]]`-checked. `./scripts/gate.sh` now also fails if the corpus drifts from its
  generator. See ADR 0034.

- A runnable definition of done (Q3): `scripts/gate.sh` (`just gate`,
  `just gate-quick`, `just gate-interop`) runs fmt, tests and Clippy across all five
  CI feature configurations, strict rustdoc, and a drift check on the generated
  capability tables — printing per-configuration totals as evidence.
  `docs/definition-of-done.md` holds the full checklist, with the judgement calls
  the script deliberately does not fake. See ADR 0033.

- Authenticated results (L4): `jose_rs::Authenticated<T>` returns the verified
  payload/claims together with the protected header the signature or AEAD tag
  actually covered, and keeps unauthenticated metadata in a separately named
  field (`unprotected`) that is never merged into the authenticated view.
  Available from `jws::compact::{verify_authenticated, verify_with_jwk_authenticated}`,
  `jws::json::verify_flattened_with_jwk_authenticated`,
  `jwt::decode_with_jwk_authenticated`,
  `jwe::compact::decrypt_with_jwk_authenticated`,
  `jwe::json::decrypt_flattened_with_jwk_authenticated` and
  `jwe::general::decrypt_general_with_jwk_authenticated`. No existing signature
  changed. See ADR 0032 and `cargo run --example trust_boundary`.
- Stable error categories: `ErrorCategory` (`#[non_exhaustive]`) via
  `JoseError::category()`, plus `JoseError::is_authentication_failure()` and the
  `SIGNATURE_VERIFICATION_FAILED` constant. The split between "the integrity check
  failed" and "the backend refused the input on the way there" is deliberately
  *not* exposed — it is a probeable oracle — and `is_authentication_failure()`
  answers the merged question instead.

- Explicit bounded JWK Set selection (L3): `jwk::selection` with
  `SelectionPolicy` (attempt budget, `Fallback::{Refuse,
  TryWhenUnaddressable, TryAll}`, `require_kid`), `select`/`JwkSet::select`
  returning a deterministic candidate list, `SetLimits` +
  `JwkSet::from_json_with_limits`, and three-state `EntryStatus` diagnostics
  (`Usable` / `Unsupported` / `Invalid`) that describe every entry and keep its
  identifiers instead of filtering it out. `jwt::decode_with_jwkset_policy` is
  the policy-aware decode. Existing entry points (`from_json`,
  `decode_with_jwkset`) keep their current unbounded behaviour. See ADR 0031.

- JWK-aware JSON JWS APIs (L2): `jws::json::{sign_flattened_with_jwk,
  sign_flattened_with_jwk_opts, sign_flattened_detached_with_jwk,
  sign_flattened_detached_with_jwk_opts, verify_flattened_with_jwk,
  verify_flattened_detached_with_jwk, verify_flattened_with_jwk_opts,
  sign_general_with_jwk_pairs, sign_general_with_jwks, verify_general_with_jwks,
  verify_general_with_jwk_any, verify_general_with_jwk_all}` plus
  `SignaturePolicy`, `GeneralJwkSigner`, `JwkSignatureResult`,
  `GeneralVerifyReport` and `MAX_CANDIDATE_KEYS`. These share the compact
  path's key rule set *by calling the same function*, so `use`/`key_ops`,
  pinned-`alg` matching and per-algorithm strength checks cannot drift
  between serializations. Multi-signature success is now an explicit
  `SignaturePolicy::Any`/`All` choice, and the per-signature report
  distinguishes "rejected" from "not attempted". The low-level
  `&dyn Signer`/`&dyn Verifier` APIs are unchanged. See ADR 0030.

- Executable capability reporting (L0): `jose_rs::capability` reports, for this build,
  what each identifier can do — `Supported`, `RequiresFeature`, `RecognizedNotSupported`
  and `RefusedByPolicy(reason)` — across JWS algorithms, JWE key management and content
  encryption, key formats, and key types/curves, plus `features()` saying which Cargo
  features this build has. The tables are read-only (no registration mechanism) and are
  checked by `tests/capability_report.rs`, which performs every advertised operation and
  attempts every advertised refusal, in all five feature configurations.
  `docs/capabilities.md` is generated by `cargo run --example capabilities` and a test
  fails if it goes stale. See ADR 0028.

- JWK Thumbprint URIs (RFC 9278, L5): `jwk::thumbprint::thumbprint_uri` /
  `thumbprint_uri_sha256` build them, and `JwkThumbprintUri::parse` validates one —
  prefix, the IANA *Hash Name String* identifier (`sha-256`/`sha-384`/`sha-512`,
  hyphen included; others refused per RFC 9278 §4), unpadded base64url, and a
  decoded length that must equal the named digest. `JwkThumbprintUri::matches`
  compares under the algorithm the URI itself named. SHA-256 remains the default.
  Output is byte-identical to `jose`'s `calculateJwkThumbprintUri` and reproduces
  the RFC's §6 example exactly. See ADR 0027.
- Typed key generation: `jwk::KeyGeneration` + `generate_key`, with `EcCurve` as an
  enum (an unsupported curve is unrepresentable, and text conversions are refused
  naming the input) and `Oct { size }` limited to the sizes JOSE algorithms use
  (16/24/32/48/64). Existing per-type generators are unchanged and are what this
  reuses, so the RSA bit floor and curve set are stated once. No post-quantum
  variant: a feature-gated enum variant would make callers' matches
  non-exhaustive (ADR 0027).

- X.509 subject public-key extraction (RFC 5280 §4.1, I4):
  `jwk::public_jwk_from_certificate_der` / `public_jwk_from_certificate_pem` locate
  `subjectPublicKeyInfo` positionally (handling the index shift when the optional
  `[0] version` element is absent) and route it through the existing SPKI importer,
  so unsupported and restricted key types are refused with the same messages as
  everywhere else. Input is bounded by `MAX_CERTIFICATE_DER_BYTES` and parsed as
  DER per RFC 5280 Appendix A.1 — definite lengths, low tag numbers, minimal
  lengths, no trailing bytes — which is stricter than OpenSSL and matches
  `cryptography`. A PEM file must hold exactly one `CERTIFICATE` block; a chain is
  refused with its block count rather than silently using the first certificate.
  **Extraction does not validate anything**: no signature, issuer, validity or
  chain check, and `x5c` binding remains a separate feature. See ADR 0026.
- `jwk_from_pem` now refuses a `CERTIFICATE` block naming
  `public_jwk_from_certificate_pem`, continuing the label-dispatch rule of ADR 0022.

- Password-encrypted PKCS#8 key files (RFC 5958 §3, I3):
  `jwk::jwk_from_encrypted_pkcs8_der`/`_pem` (plus `*_with_options` for the work
  budget) and `jwk::encrypted_pkcs8_der_from_jwk`/`encrypted_pkcs8_pem_from_jwk`
  with an explicit `Pkcs8Encryption` scheme. Reading checks the file's scheme
  against an allow-list **before** deriving any key: PBES2 with
  PBKDF2-HMAC-SHA256/384/512 and AES-128/256-CBC is accepted; PBES1, scrypt,
  HMAC-SHA1/SHA-224 PRFs and DES/3DES are refused naming the scheme. Iteration
  counts are bounded (`PKCS8_MIN_ITERATIONS` 2 048 — the count OpenSSL and
  `cryptography` emit by default — up to `PKCS8_DEFAULT_MAX_ITERATIONS`
  10 000 000 ≈ 1.7 s measured), and exported files use
  `PKCS8_DEFAULT_ITERATIONS` 600 000 with fresh salt and IV. There is no
  fallback in either direction: the password door refuses an unencrypted block
  and `jwk_from_pem` refuses an encrypted one, naming the function that reads it.
  See ADR 0025.
- `Password` moved to the crate root (`jose_rs::Password`, re-exported from
  `jwk` and `jwe`) because two features now take one. `jwe::Password` and
  `jwe::password::*` paths are unchanged.
- Enabling the `encryption` feature of `pkcs8` (already a dependency, `rsa`'s
  feature) is the scheme allow-list at compile time: HMAC-SHA1, DES and 3DES sit
  behind `pkcs5`'s separately-named `-insecure`/`3des` features, which this crate
  does not enable, so those schemes are unreachable by any input.

- Flattened JWE JSON Serialization (RFC 7516 §7.2.2) in the new
  `jose_rs::jwe::json` module: `encrypt_flattened*`, `decrypt_flattened*`,
  `FlattenedJwe::from_json`/`to_json`, and `to_compact`/`from_compact` for
  lossless conversion to and from the compact form. Every key-management and
  content algorithm already supported by `jose_rs::jwe` works, and messages
  produced by either serialization are readable by the other.
  `protected` is required (so `alg` is always integrity protected) and
  `unprotected`, `header` and `recipients` are refused by name rather than
  ignored; the parser also rejects duplicate JSON member names, non-string
  member values and non-canonical base64url. See ADR 0011.
- External additional authenticated data for the JSON serializations:
  `JweEncryptOptions::with_external_aad` / `JweDecryptOptions::with_external_aad`
  bind out-of-band bytes to the ciphertext through the `aad` member (RFC 7516
  §7.2.1). The data is authenticated but not encrypted, message/caller
  disagreement is reported by name instead of as a generic authentication
  failure, an empty value is refused, and the compact serialization refuses the
  option because it cannot represent it. See ADR 0012.
- The unprotected header members of the JSON serializations (`unprotected`
  shared, `header` per-recipient) are now read, with the parameter-name
  disjointness RFC 7516 §7.2.1 requires, so RFC 7516 §A.5's own flattened
  example decrypts. An `alg` conveyed there is accepted only when the caller's
  JWK pins the same algorithm; the raw-key APIs refuse it, and `enc`, `zip`,
  `crit` and the unimplemented key-agreement parameters are refused in
  unprotected positions outright. jose-rs never emits unprotected parameters.
  See ADR 0013.
- The **General JWE JSON Serialization** (RFC 7516 §7.2.1, multiple recipients
  sharing one ciphertext) is implemented in `jwe::general`: `GeneralJwe` parses
  and re-serializes it, `encrypt_general*` addresses several recipients with one
  CEK and one content encryption, and decryption is scoped to a recipient the
  caller names — an element index, or the key's own `kid` — because the header
  the content tag is validated under is per-recipient. Recipient arrays are
  bounded at `MAX_RECIPIENTS = 32`, per-recipient header names must be disjoint
  from the shared ones, and `dir` cannot address two recipients. See ADR 0014.
- JWE callers can now declare critical header extensions:
  `Jwe{Encrypt,Decrypt}Options::with_understood_crit`. The default remains "no
  extension is understood", so a message carrying `crit` is still refused unless
  the caller names the parameter; when it does, the RFC 7515 §4.1.11 structure is
  enforced identically on emit and receive, and both `crit` and the parameter it
  names are required to be integrity protected. Added
  `JweDecryptOptions::pinned_to_jwk`,
  `json::decrypt_flattened_with_jwk_options` and
  `general::decrypt_general_with_jwk_options` so the opt-in is reachable on every
  path. See ADR 0015.
- **PBES2 password-based key management (`PBES2-HS256+A128KW`, `+HS384+A192KW`,
  `+HS512+A256KW`, RFC 7518 §4.8)** in the compact and flattened serializations, which
  completes the RFC 7518 key-management registry. A password is a new input type
  (`jose_rs::jwe::Password`), not a string and not an `oct` JWK: a password is
  low-entropy and only ever an input to a key derivation, so the same value accepted by
  `A128KW` as a key would be a confusion rather than a convenience — and the refusal runs
  both ways, with the password entry points accepting only the PBES2 family and the key
  entry points refusing to build PBES2 material from a JWK. The salt input (`p2s`) and
  iteration count (`p2c`) are generated here and published in the integrity-protected
  header, read from nowhere else, since they are the derivation's inputs. The work budget
  is enforced on both ends from measurements: 1 000 is the floor (RFC 7518's own
  recommendation), 8 192 the emitted default, 1 000 000 the received ceiling — and the
  emitted default is 8 192 rather than a cost-optimal 100 000 because panva refuses a
  `p2c` above 10 000 and jwcrypto above 16 384, so a more careful default would simply
  produce messages neither peer can open. Several recipients stay refused, naming
  `p2s and p2c`. Decrypts RFC 7520 §5.3's message; interoperates with panva and jwcrypto
  in both directions. See ADR 0021.
- **AES-GCM key management (`A128GCMKW`, `A192GCMKW`, `A256GCMKW`, RFC 7518
  §4.7)** in the compact and flattened serializations: the content key is carried,
  encrypted with the algorithm's own key, and the wrap's IV and authentication tag
  travel as `iv` and `tag` **header members** (§4.7.1) — the same two names the
  envelope uses for the content encryption's own values, which is why both pairs are
  asserted to exist and to differ. Both members are generated here and placed in the
  integrity-protected header, a caller cannot supply either one for any algorithm, and
  both are mandatory with their RFC sizes on receipt. The key length follows `alg` and
  the content key length follows `enc`, and because AES-GCM does not expand, a
  delivered key is exactly the CEK's length. Several recipients stay refused:
  per-recipient `iv`/`tag` have no authenticated home. Interoperates with panva and
  jwcrypto in both directions, including unwrapping the header's key wrap in Python and
  decrypting the content with the result. See ADR 0020.
- **X25519 agreement keys** (`kty: OKP`, `crv: X25519`, RFC 8037 §2) for all four
  ECDH key-management modes, plus a public `generate_x25519()` key generator. An
  X25519 public value is a bare 32-octet u-coordinate rather than a SEC1 point, so
  both the `epk` a sender publishes and the peer value a recipient validates use
  the OKP shape; because the backend imports `d` and `x` independently and agrees
  with `d` while the message publishes `x`, this crate now refuses a JWK whose
  private scalar does not derive its own public value (Ed25519 import has always
  done this). Ed25519/Ed448 are refused as signing curves and X448 as an
  agreement curve this backend cannot perform, each by name. Decrypts nothing
  pre-computed — RFC 8037 Appendix A.6 stops at the shared secret — but
  interoperates with panva and jwcrypto in both directions and both serializations.
  See ADR 0019.
- **ECDH key agreement with key wrapping (`ECDH-ES+A128KW`, `+A192KW`,
  `+A256KW`, RFC 7518 §4.6)** in the compact and flattened serializations: the
  agreement output is a key-encryption key of the length the algorithm names, the
  content encryption key is generated normally and carried wrapped under it, the
  Concat KDF's AlgorithmID input is the ASCII `alg` rather than `enc`, and the
  mode's whole key schedule is independent of direct agreement's, so a message
  cannot be read under the other mode's key. One recipient per message for now —
  several recipients need one `epk` each, and RFC 7516 gives a recipient element
  no protected header of its own (ADR 0018). Decrypts RFC 7520 §5.4's message;
  interoperates with panva in both directions and with jwcrypto (whose JSON
  serialization ships `epk` unprotected, as for `ECDH-ES`). See ADR 0018.
- **Direct ECDH key agreement (`ECDH-ES`, RFC 7518 §4.6)** in both JWE
  serializations: the content encryption key is agreed with the recipient rather
  than carried, so nothing is conveyed as the encrypted key, an ephemeral key pair
  is generated per message and published as `epk` in the protected header, and the
  recipient's key is consumed as a peer value with its point validated. It is
  reachable only through the JWK APIs (a `&[u8]` cannot name a curve), its
  operation permission is `deriveKey` rather than `encrypt`/`wrapKey`, it addresses
  exactly one recipient, `epk` is read from the integrity-protected header only,
  and `apu`/`apv` are honoured as Concat KDF inputs. `ECDH-ES+A128KW`/`+A192KW`/
  `+A256KW` remain unimplemented. Decrypts RFC 7520 §5.5's message; interoperates
  with panva in both directions and with jwcrypto (whose JSON serialization ships
  `epk` unprotected, a refusal that is documented and asserted). See ADR 0017.
- The **key-agreement boundary** in the new `jose_rs::jwk::agreement` module:
  `agreement_key()` prepares one's own half (curve support, `use`/`key_ops`
  permitting `deriveKey`, an `alg` pin that names a key-agreement algorithm, and
  the presence of private material are all enforced), `peer_key()` prepares the
  other half (public material only, point validated, no policy read from a
  sender-controlled key), and `AgreementKey::derive_key` performs agreement and
  RFC 7518 §4.6.2's Concat KDF in one step so the raw shared secret never has to
  be handled as a key. Curve mismatches are refused, and agreement is verified
  against RFC 7518 Appendix C. This is infrastructure for the `ECDH-ES*`
  key-management modes, which remain unimplemented. See ADR 0016.

- **PEM (RFC 7468) import and export for JWKs** in the new `jose_rs::jwk::pem` module:
  `jwk_from_pem`, the format-explicit `jwk_from_pkcs8_pem`/`jwk_from_spki_pem`, and separate
  `private_pem_from_jwk`/`public_pem_from_jwk` exports. The type label decides the parse and
  nothing is guessed: `RSA PRIVATE KEY` (PKCS#1), `EC PRIVATE KEY` (SEC1), `CERTIFICATE` and
  a password-encrypted `ENCRYPTED PRIVATE KEY` are refused **by name** with the entry point
  that will serve them, and legacy `Proc-Type`/`DEK-Info` headers are refused as what they
  are — an encrypted key — rather than failing as corruption. Two blocks are refused with a
  count, text before `-----BEGIN` and after `-----END` is refused (RFC 7468 permits a
  preamble; reading a key out of a document that happens to contain one is how "which key
  did they mean?" becomes a silent decision) while whitespace around the block is accepted,
  as are CRLF endings and canonical base64 only. The DER importers' own refusals still apply
  through the armor. On export, Ed25519's PKCS#8 is normalized from `OneAsymmetricKey`
  (version 1, public key in an attribute — which OpenSSL reads and `cryptography` refuses,
  measured) down to `PrivateKeyInfo` (version 0), the form every peer emits; the version-1
  form still imports. X25519 public export is refused by name rather than emitting a file
  that claims an SPKI it does not have. Interoperates byte-for-byte with OpenSSL and with
  `cryptography`-generated files in both directions. See ADR 0022.

- **PKCS#1 (RFC 8017 §A.1.2) RSA import**: `jwk_from_pkcs1_der` and
  `jwk_from_pkcs1_public_der`, with the `RSA PRIVATE KEY` / `RSA PUBLIC KEY` PEM labels now
  routed to them. Decoding is not validation here: the key is rebuilt from `n, e, d, p, q`
  (which requires the primes to multiply to the modulus and `d·e ≡ 1 (mod p−1)` for each),
  the file's own CRT members are then **compared** against what the key implies and a
  mismatch is refused naming the member — neither trusted nor silently repaired — and the
  result is normalized to PKCS#8 and run through the existing PKCS#8 import, so the modulus
  floor and the backend's checks are the same code path every RSA import uses. Multi-prime
  keys are refused by name: RFC 7518 gives an RSA JWK `p` and `q` and no member for a third
  factor, so importing one would yield a different key that verifies nothing. PKCS#1, PKCS#8
  and SPKI imports of one RSA key produce the same JWK and the same RFC 7638 thumbprint.
  PEM armor also now names RFC 7468 §3's 64-column line limit when a file exceeds it (a
  generic base64 writer emits 76-column lines, and "invalid base64" was not a useful answer).
  See ADR 0023.

- **SEC1 (RFC 5915) EC private-key import**: `jwk_from_sec1_der`, with the
  `EC PRIVATE KEY` PEM label routed to it. SEC1's curve and public point are OPTIONAL members,
  and each has a permissive reading that is wrong, so all three are refused: a scalar with no
  curve (guessing one reads a P-256 secret as a P-384 key), explicit curve parameters
  (RFC 5915's full domain-parameter block would import a key whose curve is asserted by the
  file rather than named — anomalous and unsafely-generated curves are why that matters), and a
  public point that does not belong to the scalar (a JWK whose public half verifies nothing).
  An unsupported named curve is refused naming its OID. What survives is normalized to PKCS#8
  and run through the shared importer, so SEC1, PKCS#8 and SPKI imports of one EC key yield the
  same JWK, the same RFC 7638 thumbprint and byte-identical signatures. The explicit-parameter
  refusal reads the `parameters [0]` member's tag to name the structure — a classifier that can
  only sharpen a refusal, never grant an acceptance. See ADR 0024.

### Internal

- `jose_rs::jwe` is split into `content` (AEAD / AES-CBC-HMAC), `internal`
  (envelope parsing, header policy, key management, encryption core) and the
  `compact` / `json` serialization front ends, so both share one policy
  implementation. No public API change.
- New internal `MemberMap`: strict JSON object parsing that preserves member
  order and rejects duplicate members instead of applying `serde_json`'s
  last-key-wins default.

### Fixed

- Updated the yanked `inout` 0.2.3 transitive dependency to 0.2.4 in the main
  and interop lockfiles so `cargo audit --deny warnings` remains clean.
- Percent-encoded filesystem-reserved characters in generated interop vector
  filenames while preserving the original semantic cell IDs in reports, so
  GitHub Actions can upload ECDH and other compound-algorithm artifacts.



## [0.9.0] - 2026-10-01

### Breaking

- `Claims::{exp, nbf, iat}` now use `Option<NumericDate>` instead of
  `Option<u64>`. Migrate integer assignments to `Some(seconds.into())`.
  JSON dates retain up to nanosecond precision instead of being floored.
  Nonzero subnanosecond values, negative zero, encodings over 128 bytes,
  and exponents outside the signed 32-bit range are rejected explicitly.
  Integer dates retain the full u64 range. Missing/null optional dates retain
  their existing absence semantics.
- Expiration now rejects at `now == exp + leeway`, as required by RFC 7519.
  The system clock and all time checks retain their fractional component.
  Not-before, future-issued-at, and maximum-age checks no longer floor dates.

### Fixed

- JWT JWK Set decoding rejects multiple entries matching the token's `kid`
  instead of selecting the first. This includes identical or unsupported keys.
  Mixed sets still retain unsupported entries; unknown-kid and unlabelled-set
  fallback rules are unchanged. `JwkSet::find_unique_by_kid` exposes the same
  unambiguous lookup for callers; legacy `find_by_kid` remains first-match.

- JWK-based JWS verification now selects symmetric key material using the
  actual signature algorithm and enforces HS256/384/512 minimum key lengths
  even when the JWK omits `alg`. Valid unpinned 256-bit HMAC keys no longer
  get misclassified as AES keys. JWT JWK/JWKSet verification inherits the fix.

### Added

- `JweDecryptOptions::with_max_plaintext` sets an inclusive plaintext-byte
  limit for option-aware JWE and nested JWT decryption. Oversized messages
  fail without returning plaintext. Existing algorithm policy, token-size
  bounds, and default behavior are unchanged; compression remains unsupported.

- `jwt::NumericDate` provides exact decimal JSON parsing/serialization and
  integer/Duration conversions. `Validation::validate_at` accepts a trusted
  explicit timestamp for deterministic validation and boundary testing.

- `jwk::thumbprint::thumbprint` with `ThumbprintHash::{Sha256, Sha384, Sha512}`.
  The existing `thumbprint_sha256` function and SHA-256 default retain their
  outputs and errors. All supported hashes share the same required-member
  canonicalization; legacy hashes are not exposed by this API.

- Explicit `JwsAlgorithm::Ed25519` wire-name support for compact/JSON JWS
  and JWT, using the existing Ed25519 backend. JWK `alg: "Ed25519"` now
  requires OKP/Ed25519 material. `EdDSA` remains supported but is not an
  alias in JWK pins or JWT allowlists. Downstream exhaustive matches on
  `JwsAlgorithm` must handle the new variant. No dependency or feature change.

- `jwk::jwk_to_signature_key(jwk, alg, op)` for bindings and explicit JWS
  operations. It checks algorithm pins, operation permissions, key type/curve,
  HMAC strength, and private material for signing without modifying the JWK.
  Generic material conversion and one-shot signing's required `alg` pin are
  unchanged. Callers remain responsible for selecting an allowed algorithm
  and using the returned key with the same algorithm and operation.

## [0.8.0] - 2026-10-01

`0.7.2` was prepared on the release branch but never published; its changes
ship here. The header-policy changes below reject inputs that `0.7.1`
accepted, hence the minor-version bump.

### Breaking

- Signing (every `jws::compact`, `jws::json` and `jwt::encode*` entry point)
  and JWE encryption with a caller-supplied header now reject protected
  headers that `0.7.1` accepted:
  - a `JoseHeader::extra` entry that repeats a typed member (`alg`, `enc`,
    `kid`, `typ`, `cty`, `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256`,
    `crit`). Previously this emitted a duplicate JSON member; set the typed
    field instead. Other `extra` names (including `b64`) are unaffected.
  - the key-reference members `jku`, `jwk`, `x5u` and `x5c`, unless the new
    `allow_key_reference_headers` opt-in is set. Code signing a header built
    with `jws::x5::bind_cert_to_header` must opt in, e.g.
    `SignOptions::new().with_key_reference_headers(true)` with
    `sign_with_options`, `sign_flattened_opts`, `jwt::encode_with_options`,
    `jwt::encode_nested_with_options`, or a `GeneralSigner`.
  - headers or tokens larger than `MAX_TOKEN_BYTES`, which this crate's
    decoders already refused (`InvalidHeader` for the header,
    `InvalidToken` for the token or a JWS JSON payload or signature
    member; the signature is checked after signing because a custom or HSM
    `Signer` controls its length).
- JWS signing (every `jws::compact`, `jws::json` and `jwt::encode*` entry
  point, including nested JWT) additionally rejects:
  - JWE-only members (`enc`, `zip`, `epk`, `apu`, `apv`, `iv`, `tag`, `p2s`,
    `p2c`) in the protected header, whether set through the typed `enc`
    field or through `extra`. RFC 7516 §9 identifies a JWE header by the
    presence of `enc`, so a signed JWS header carrying it claimed to be a
    JWE; the others describe processing a JWS never performs (IANA JOSE
    header registry, usage location "JWE").
  - a `crit` list naming a header parameter registered by RFC 7515,
    RFC 7516 or RFC 7518 (e.g. `crit: ["kid"]`), even if the caller lists it
    in `SignOptions::understood_crit`, and a `crit` list naming any
    parameter twice. RFC 7515 §4.1.11: producers "MUST NOT include Header
    Parameter names defined by this specification or [JWA] for use with
    JWS, duplicate names, ... in the `crit` list". RFC 7797 `b64` is still
    allowed (and required with `b64: false`). Verification is unchanged: a
    peer's token with a registered name in `crit` still verifies when the
    caller declares it understood, as §4.1.11 only says recipients MAY
    reject it.
- JWS JSON signing (`sign_flattened_opts`, `sign_flattened_detached_opts`,
  `sign_general_full`) now validates the unprotected `header` member: it must
  be a JSON object whose member names are disjoint from the protected header
  (RFC 7515 §7.2.1), must not contain `crit` or `b64` (which must be
  integrity protected) or any JWE-only member (`zip`, `enc`, `epk`, ...), and
  follows the key-reference opt-in.
- `jws::SignOptions` and `jwe::JweEncryptOptions` are now
  `#[non_exhaustive]`, so future policy switches are not breaking changes.
  Outside this crate they can no longer be built with a struct literal,
  including `..SignOptions::new()` update syntax. Start from `new()` and use
  the new builders (`with_b64`, `with_understood_crit`,
  `with_key_reference_headers`), or assign the public fields on a `mut`
  binding. `SignOptions` also has a new public field,
  `allow_key_reference_headers`.

### Added

- Expose `jwe::encrypt_with_header` and `jwe::encrypt_with_jwk_header`, also
  available through `jwe::compact`, so bindings and applications can encrypt
  with authenticated custom protected headers without patching or vendoring
  the backend. Algorithm/header consistency and JWK operation permissions
  remain enforced. The header must not repeat a typed member in `extra`,
  carry `crit`, or carry a registered member this crate does not implement
  for JWE compact (`zip`, `b64`, `epk`, `apu`, `apv`, `p2s`, `p2c`, `iv`,
  `tag`), so these APIs never emit a token that the decrypt side refuses or
  that a peer implementing those members would read differently.
- `jwe::JweEncryptOptions` with `jwe::encrypt_with_header_options` and
  `jwe::encrypt_with_jwk_header_options`, to opt in to key-reference members.
- `jws::compact::sign_with_jwk_options`, `jwt::encode_with_options`,
  `jwt::encode_with_jwk_options`, `jwt::encode_nested_with_options` and
  `jwt::encode_nested_with_jwk_options`, so every JWK and JWT signing path,
  nested JWT included, can take `SignOptions` (e.g. to emit an `x5c` chain
  in the inner JWS header). The options apply to the inner JWS only; the
  outer JWE header is still built by the library.
- Builders `SignOptions::with_b64`, `SignOptions::with_understood_crit`,
  `SignOptions::with_key_reference_headers` and
  `JweEncryptOptions::with_key_reference_headers`.
- `header::KEY_REFERENCE_MEMBERS`, the list of members covered by the opt-in,
  and `header::JWE_ONLY_MEMBERS`, the members JWS signing refuses.
- `rfcs/rfc8725.txt` (JWT Best Current Practices) for reference.
- Interop matrix (`interop/`): custom protected-header JWS cells, JWE compact
  cells (`dir` and `A256KW` with `A256GCM` / `A128CBC-HS256`, both
  directions), and duplicate-member cells. The latter confirm that
  panva/jose accepts a validly signed header with a duplicated `kid` or
  `alg` and uses the last value, while jose-rs rejects it; a duplicated
  extension member resolves to the last value in both.

### Security

- Reject protected headers whose `extra` map repeats a member already
  serialized by a typed `JoseHeader` field. `extra` is flattened into the
  same JSON object, so such a header was signed with a duplicate member,
  e.g. `{"alg":"HS256","alg":"none"}`. The sign-side `alg` and `crit` checks
  only saw the typed field, while last-key-wins parsers (JavaScript
  `JSON.parse`, panva/jose) read the `extra` value. This crate's own
  verifier already rejected such tokens as duplicate fields.
- Every caller-supplied protected header is now serialized through a single
  checked path (`JoseHeader::to_protected_b64`), so a new signing or
  encryption path cannot skip the duplicate-member, key-reference or size
  rules.
- Refuse key-reference members (`jku`, `jwk`, `x5u`, `x5c`) on emit unless
  opted in. This crate never dereferences them, but a peer might (RFC 8725
  §2.9 / §3.10), so an application forwarding caller-controlled data into a
  header could otherwise mint key references under a trusted key.
- Enforce `MAX_TOKEN_BYTES` on emit, before any signing or encryption where
  possible, so the crate never produces a token (for example from a large
  caller-supplied header value) that its own decoders refuse.
- Refuse JWS JSON unprotected headers that contradict or duplicate the
  protected header, or that carry members which must be integrity
  protected, closing the unprotected-header variant of the same ambiguity.
- Refuse JWE-only members in JWS headers (protected and unprotected), so a
  signed JWS header can no longer claim to be a JWE (RFC 7516 §9).
- Enforce the RFC 7515 §4.1.11 producer rules for `crit` (no registered
  names, no duplicates) on every signing path.

### Tests

- Table-driven regression tests across all 18 public JWS/JWT signing entry
  points and all 4 JWE header-encryption entry points: duplicate members,
  key-reference opt-in, header and token size limits, unprotected-header
  rules, JWE-only members in JWS headers, registered and duplicate `crit`
  names, and unimplemented JWE members. Every token the JWE tests emit is
  also decrypted. A nested-JWT round trip checks that an opted-in `x5c`
  chain survives sign, encrypt, decrypt and verify. Each test's rustdoc
  cites the RFC section it enforces.
- `tests/header_parsing.rs` pins the decode-side half of the design: a
  duplicated typed member (including the `\u0061lg` escape) fails to parse,
  and every JWS/JWT verify and JWE decrypt entry point rejects a token with
  such a header even when its signature is valid.
- A unit test keeps the reserved member list in sync with the `JoseHeader`
  fields; unit tests pin the registered-name set used for `crit`, and that
  verification still accepts a peer's registered `crit` name when declared
  understood.

### Changed

- Bumped the crate version to `0.8.0` (from `0.7.1`; `0.7.2` was not
  released).

## [0.7.1] - 2026-09-28

### Security

- Reject RSA-PSS-specific PKCS#8 and SPKI imports instead of silently losing
  their PSS-only and parameter restrictions during JWK conversion. This also
  rejects PSS wrappers with absent parameters. Ordinary `rsaEncryption` DER
  remains supported for RS* and PS* algorithms.
- Add regression coverage for mixed-case, whitespace, and escaped `alg`
  values across JWS and JWT verification APIs.

### Documentation

- Document the RSA-PSS import restriction and the security invariants checked
  by the new test helpers and regression tests.

### Changed

- Bumped the crate version to `0.7.1`.
- Updated `kryptering` from `0.5` to `0.6` in the library, fuzz targets, and
  interop harness, and refreshed the dependency lockfiles.
- Kept transitive `aes` at `0.9.2` in the lockfiles to preserve Rust 1.88
  compatibility (`0.9.3` requires Rust 1.89).
- Updated compatible dependencies, including `rand`, `serde`, `serde_json`,
  `thiserror`, and `cryptoki`.
- Replaced the yanked transitive `spin 0.9.8` dependency with `0.9.9` and
  removed its obsolete CI audit warning exception.

## [0.7.0] - 2026-08-05

### Changed

- Bumped the crate version to `0.7.0`.

### Security

- Changed `jwt::decode_with_jwkset` to return a hard error when the token
  header pins a `kid` that matches no JWK in the set, instead of falling
  through and trying every key. The try-all fallback now applies to kid-less
  tokens, and to kid-pinned tokens against a set in which no JWK carries a
  `kid` at all — such a set cannot be addressed by name, so the pinned `kid`
  selects nothing and no pinning is weakened by trying each key. Sets that
  label at least one JWK with a `kid` are treated as addressable and reject
  an unmatched `kid`.
- Added `jwt::Validation::require_kid()`, which rejects tokens whose protected
  header carries no `kid`. `decode_with_jwkset` enforces it before trying any
  key, closing the path where an attacker holding one key in a JWK Set omits
  `kid` to reach the try-every-key fallback and be accepted under that key.
  Off by default — `kid` is optional in RFC 7515 §4.1.4.
- Rejected JWE tokens whose protected header declares a `zip` member, since
  content compression is not implemented and the compressed bytes would
  previously have been returned as plaintext.
- Rejected empty-but-present `crit` header arrays on JWE decrypt per
  RFC 7515 §4.1.11.

### Documentation

- Added ADRs 0002–0004 under `docs/adr/` covering the three security fixes
  above.

## [0.6.0] - 2026-08-04

### Added

- Added all six composite ML-DSA JWS algorithms from
  `draft-ietf-jose-pq-composite-sigs-03`, including strict AKP aggregate-key
  import/export, key generation, JWS/JWT signing and verification, thumbprints,
  draft Appendix A vectors, and a composite verification fuzz target.

### Changed

- Bumped the crate version to `0.6.0`.
- Updated to kryptering 0.5's opaque software-key API and raised the minimum
  supported Rust version to 1.88.

### Security

- Changed RSA-OAEP CEK recovery to use implicit rejection: failed unwraps and
  incorrectly sized CEKs now continue through content authentication with a
  random zeroizing fallback CEK instead of exposing a distinct early error.

### Documentation

- Completed documentation for the public Rust API and enabled the
  `missing_docs` lint so new exported items remain documented.

## [0.5.1] - 2026-07-07

### Changed

- Bumped the crate version to `0.5.1`.
- Updated `kryptering` from `0.3` to `0.4` and refreshed the dependency lockfile.

## [0.5.0] - 2026-06-24

### Added

- Added expanded JWS JSON Serialization support, including flattened and general serialization helpers, detached payload support, multi-signature verification results, and signer configuration helpers.
- Added compact JWS signing and verification options with `SignOptions`, `VerifyOptions`, and `LIB_UNDERSTOOD_CRIT`.
- Added RFC 7797 unencoded payload support for `b64: false`.
- Added `jws::x5` helpers for certificate thumbprints, x5c leaf extraction, and protected-header certificate binding checks.
- Added JWK import helpers for PKCS#8 and SPKI DER inputs.
- Enabled PKCS#8 support for P-256 and P-384 key handling.

### Security

- Hardened JWS `crit` validation by rejecting empty lists, unsupported extensions, absent critical parameters, and invalid `b64` usage.
- Bounded General JWS signing and verification to 64 signatures and added size checks on JSON serialization inputs.
- Required consistent `b64` policy across General JWS signatures before verifier-specific algorithm matching.
- Strengthened JWT validation with `typ` pinning, signing-algorithm allow-lists, required timestamp claim options, and `with_max_age` enforcement that requires `iat`.
- Required symmetric JWE one-shot JWK APIs to use `kty: "oct"` for `dir` and AES Key Wrap algorithms.
- Rejected sub-2048-bit RSA keys during PKCS#8 and SPKI DER import.

### Fixed

- Avoided exposing a General JWS payload unless at least one signature verifies.
- Preserved payload signing input during verification instead of re-encoding it, including for unencoded payload flows.
