#![cfg(feature = "post-quantum")]

use jose_rs::jwk::{generate_composite_mldsa, jwk_to_software_key, software_key_to_jwk, Jwk};
use jose_rs::{base64url, jws, JoseHeader, JwsAlgorithm};
use kryptering::CompositeMlDsaVariant as Variant;
use serde::Deserialize;

const DRAFT_VECTORS: &str = include_str!("fixtures/composite-draft-07.json");
const PAYLOAD: &[u8] = b"It's a dangerous business, Frodo, going out your door.";

const DRAFT_SOURCE: &str =
    "https://datatracker.ietf.org/doc/html/draft-ietf-jose-pq-composite-sigs-07#appendix-A.1";
const DRAFT_SNAPSHOT_SHA256: &str =
    "b9a8a5502498b3ff89134496eb23e3c4787da8f6736e44d4d60bf66a6c868687";

#[derive(Deserialize)]
struct DraftJoseFixtures {
    source: String,
    snapshot_sha256: String,
    vectors: Vec<DraftJoseVector>,
}

#[derive(Deserialize)]
struct DraftJoseVector {
    jwk: Jwk,
    jws: String,
}

fn variant(name: &str) -> Variant {
    match name {
        "ML-DSA-44-ES256" => Variant::MlDsa44Es256,
        "ML-DSA-65-ES256" => Variant::MlDsa65Es256,
        "ML-DSA-65-ES384" => Variant::MlDsa65Es384,
        "ML-DSA-87-ES384" => Variant::MlDsa87Es384,
        "ML-DSA-44-Ed25519" => Variant::MlDsa44Ed25519,
        other => panic!("unexpected draft algorithm: {other}"),
    }
}

fn jose_vectors() -> Vec<DraftJoseVector> {
    let fixture: DraftJoseFixtures =
        serde_json::from_str(DRAFT_VECTORS).expect("valid draft-07 fixture JSON");
    assert_eq!(fixture.source, DRAFT_SOURCE);
    assert_eq!(fixture.snapshot_sha256, DRAFT_SNAPSHOT_SHA256);
    assert_eq!(
        fixture.vectors.len(),
        5,
        "all five JOSE examples must be pinned"
    );
    fixture.vectors
}

fn with_large_stack(test: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name("composite-jose-test".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn appendix_a_jose_vectors_verify_and_roundtrip() {
    with_large_stack(|| {
        for vector in jose_vectors() {
            let algorithm = vector.jwk.alg.as_deref().expect("AKP alg");
            let variant = variant(algorithm);

            assert_eq!(vector.jwk.kty, "AKP");
            assert_eq!(
                base64url::decode(vector.jwk.pub_.as_deref().expect("pub"))
                    .unwrap()
                    .len(),
                variant.public_key_len()
            );
            assert_eq!(
                base64url::decode(vector.jwk.priv_.as_deref().expect("priv"))
                    .unwrap()
                    .len(),
                variant.private_key_len()
            );
            assert_eq!(
                JwsAlgorithm::from_str(algorithm)
                    .unwrap()
                    .to_crypto()
                    .unwrap(),
                kryptering::SignatureAlgorithm::CompositeMlDsa(variant)
            );

            let signature = vector.jws.rsplit('.').next().expect("signature segment");
            let signature_len = base64url::decode(signature).unwrap().len();
            let (minimum, maximum) = variant.signature_len_bounds();
            assert!(
                (minimum..=maximum).contains(&signature_len),
                "{} signature length is outside draft-07 bounds",
                variant.name()
            );

            let public_jwk = vector.jwk.to_public_jwk();
            assert_eq!(
                jws::compact::verify_with_jwk(&public_jwk, &vector.jws).unwrap(),
                PAYLOAD
            );
            assert_eq!(
                jose_rs::jwk::thumbprint::thumbprint_sha256(&public_jwk).unwrap(),
                vector.jwk.kid.as_deref().expect("thumbprint kid")
            );

            let key = jwk_to_software_key(&vector.jwk).unwrap();
            assert_eq!(
                key.algorithm(),
                kryptering::KeyAlgorithm::CompositeMlDsa(variant)
            );
            assert!(key.has_private_key());
            let roundtripped = software_key_to_jwk(&key).unwrap();
            assert_eq!(roundtripped.alg, vector.jwk.alg);
            assert_eq!(roundtripped.pub_, vector.jwk.pub_);
            assert_eq!(roundtripped.priv_, vector.jwk.priv_);
        }
    });
}

#[test]
fn generated_composite_jwks_sign_and_verify_for_every_variant() {
    with_large_stack(|| {
        for variant in Variant::ALL {
            let private_jwk = generate_composite_mldsa(variant).unwrap();
            let public_jwk = private_jwk.to_public_jwk();
            let header = JoseHeader::new(variant.name());
            let token = jws::compact::sign_with_jwk(&private_jwk, PAYLOAD, &header).unwrap();

            assert_eq!(
                jws::compact::verify_with_jwk(&public_jwk, &token).unwrap(),
                PAYLOAD
            );
            assert!(public_jwk.priv_.is_none());
            assert_eq!(
                base64url::decode(public_jwk.pub_.as_deref().unwrap())
                    .unwrap()
                    .len(),
                variant.public_key_len()
            );
            let signature_len = base64url::decode(token.rsplit('.').next().unwrap())
                .unwrap()
                .len();
            let (minimum, maximum) = variant.signature_len_bounds();
            assert!(
                (minimum..=maximum).contains(&signature_len),
                "{} signature length is outside draft-07 bounds",
                variant.name()
            );
        }
    });
}

#[test]
fn ecdsa_composite_rejects_malformed_der_and_corrupted_ecdsa_component() {
    with_large_stack(|| {
        let vector = jose_vectors()
            .into_iter()
            .find(|vector| vector.jwk.alg.as_deref() == Some("ML-DSA-44-ES256"))
            .expect("draft-07 ES256 vector");
        let public_jwk = vector.jwk.to_public_jwk();
        assert_eq!(
            jws::compact::verify_with_jwk(&public_jwk, &vector.jws).unwrap(),
            PAYLOAD
        );

        let mut parts: Vec<String> = vector.jws.split('.').map(str::to_owned).collect();
        let original = base64url::decode(&parts[2]).unwrap();
        let ecdsa_offset = Variant::MlDsa44Es256.ml_dsa_signature_len();
        assert_eq!(original[ecdsa_offset], 0x30, "ECDSA signature is DER");
        let ml_dsa_component = original[..ecdsa_offset].to_vec();

        let mut rejects = |signature: Vec<u8>| {
            assert_eq!(
                &signature[..ecdsa_offset],
                ml_dsa_component,
                "the ML-DSA component must remain unchanged"
            );
            parts[2] = base64url::encode(&signature);
            assert!(jws::compact::verify_with_jwk(&public_jwk, &parts.join(".")).is_err());
        };

        let mut bad_tag = original.clone();
        bad_tag[ecdsa_offset] = 0x31;
        rejects(bad_tag);

        let mut trailing_byte = original.clone();
        trailing_byte.push(0);
        rejects(trailing_byte);

        let mut corrupted_ecdsa = original;
        *corrupted_ecdsa.last_mut().expect("ECDSA signature byte") ^= 1;
        rejects(corrupted_ecdsa);
    });
}

#[test]
fn es384_composite_exercises_detached_unencoded_general_and_jwt_paths() {
    with_large_stack(|| {
        use jose_rs::jws::json::{GeneralJwkSigner, SignaturePolicy};
        use jose_rs::jws::{SignOptions, VerifyOptions};
        use jose_rs::jwt::{Claims, Validation};

        let mut es384 = generate_composite_mldsa(Variant::MlDsa65Es384).unwrap();
        es384.kid = Some(jose_rs::jwk::thumbprint::thumbprint_sha256(&es384).unwrap());
        let es384_public = es384.to_public_jwk();

        let mut unencoded_header = JoseHeader::new(Variant::MlDsa65Es384.name());
        unencoded_header.kid.clone_from(&es384.kid);
        unencoded_header.crit = Some(vec!["b64".into()]);
        unencoded_header
            .extra
            .insert("b64".into(), serde_json::Value::Bool(false));
        let options = SignOptions::new().with_b64(false);
        let detached = jws::json::sign_flattened_detached_with_jwk_opts(
            &es384,
            PAYLOAD,
            &unencoded_header,
            None,
            &options,
        )
        .unwrap();
        assert!(detached.payload.is_none());
        assert_eq!(
            jws::json::verify_flattened_detached_with_jwk(&es384_public, &detached, PAYLOAD)
                .unwrap(),
            PAYLOAD
        );
        assert!(jws::json::verify_flattened_detached_with_jwk(
            &es384_public,
            &detached,
            b"altered"
        )
        .is_err());

        let mut ed25519 = generate_composite_mldsa(Variant::MlDsa44Ed25519).unwrap();
        ed25519.kid = Some(jose_rs::jwk::thumbprint::thumbprint_sha256(&ed25519).unwrap());
        let ed25519_public = ed25519.to_public_jwk();
        let mut es384_header = JoseHeader::new(Variant::MlDsa65Es384.name());
        es384_header.kid.clone_from(&es384.kid);
        let mut ed25519_header = JoseHeader::new(Variant::MlDsa44Ed25519.name());
        ed25519_header.kid.clone_from(&ed25519.kid);
        let entries = [
            GeneralJwkSigner::new(&es384, &es384_header),
            GeneralJwkSigner::new(&ed25519, &ed25519_header),
        ];
        let general = jws::json::sign_general_with_jwks(&entries, PAYLOAD, true).unwrap();
        let report = jws::json::verify_general_with_jwks(
            &[&es384_public, &ed25519_public],
            &general,
            None,
            &VerifyOptions::new(),
            SignaturePolicy::All,
        )
        .unwrap();
        assert_eq!(report.payload.as_deref(), Some(PAYLOAD));
        assert!(report.results.iter().all(|result| result.verified));

        let claims = Claims {
            sub: Some("draft-07".into()),
            ..Claims::default()
        };
        let jwt = jose_rs::jwt::encode_with_jwk(&es384, &es384_header, &claims).unwrap();
        let decoded = jose_rs::jwt::decode_with_jwk(
            &es384_public,
            &jwt,
            &Validation::signature_only().with_allowed_algorithms(vec![JwsAlgorithm::MlDsa65Es384]),
        )
        .unwrap();
        assert_eq!(decoded.sub.as_deref(), Some("draft-07"));

        let denied = Validation::signature_only()
            .with_allowed_algorithms(vec![JwsAlgorithm::MlDsa44Ed25519]);
        assert!(jose_rs::jwt::decode_with_jwk(&es384_public, &jwt, &denied).is_err());
    });
}

#[test]
fn composite_flattened_and_general_jws_preserve_certificate_binding() {
    with_large_stack(|| {
        let variant = Variant::MlDsa44Ed25519;
        let private_jwk = generate_composite_mldsa(variant).unwrap();
        let public_jwk = private_jwk.to_public_jwk();
        let algorithm = JwsAlgorithm::MlDsa44Ed25519.to_crypto().unwrap();
        let signer =
            kryptering::SoftwareSigner::new(algorithm, jwk_to_software_key(&private_jwk).unwrap())
                .unwrap();
        let verifier =
            kryptering::SoftwareVerifier::new(algorithm, jwk_to_software_key(&public_jwk).unwrap())
                .unwrap();

        let certificate = b"test composite certificate DER";
        let mut header = JoseHeader::for_alg(JwsAlgorithm::MlDsa44Ed25519);
        jws::x5::bind_cert_to_header(&mut header, certificate);

        // `x5c` is a key-reference member: refused by default, emitted only
        // with an explicit opt-in.
        assert!(matches!(
            jws::json::sign_flattened(&signer, PAYLOAD, &header),
            Err(jose_rs::JoseError::InvalidHeader(_))
        ));
        let opts = jws::SignOptions::new().with_key_reference_headers(true);

        let flattened =
            jws::json::sign_flattened_opts(&signer, PAYLOAD, &header, None, &opts).unwrap();
        assert_eq!(
            jws::json::verify_flattened(&verifier, &flattened).unwrap(),
            PAYLOAD
        );
        let protected: JoseHeader =
            serde_json::from_slice(&base64url::decode(&flattened.protected).unwrap()).unwrap();
        jws::x5::verify_cert_binding(&protected, certificate).unwrap();

        let entry = jws::json::GeneralSigner {
            options: opts,
            ..jws::json::GeneralSigner::new(&signer, &header)
        };
        let general = jws::json::sign_general_full(&[entry], PAYLOAD, true).unwrap();
        assert_eq!(
            jws::json::verify_general(&verifier, &general).unwrap(),
            PAYLOAD
        );
    });
}

#[test]
fn composite_jws_rejects_tampering_algorithm_confusion_and_bad_keys() {
    with_large_stack(|| {
        let mut vectors = jose_vectors();
        let vector = vectors.remove(0);
        let public_jwk = vector.jwk.to_public_jwk();

        let mut parts: Vec<String> = vector.jws.split('.').map(str::to_owned).collect();
        let mut signature = base64url::decode(&parts[2]).unwrap();
        signature[0] ^= 1;
        parts[2] = base64url::encode(&signature);
        let tampered = parts.join(".");
        assert!(jws::compact::verify_with_jwk(&public_jwk, &tampered).is_err());

        let mut wrong_algorithm = public_jwk.clone();
        wrong_algorithm.alg = Some("ML-DSA-44-Ed25519".into());
        let error = jws::compact::verify_with_jwk(&wrong_algorithm, &vector.jws)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match token header alg"));

        let mut short_public = public_jwk.clone();
        let mut public = base64url::decode(short_public.pub_.as_deref().unwrap()).unwrap();
        public.pop();
        short_public.pub_ = Some(base64url::encode(&public));
        assert!(jwk_to_software_key(&short_public).is_err());

        let mut short_private = vector.jwk;
        let mut private = base64url::decode(short_private.priv_.as_deref().unwrap()).unwrap();
        private.pop();
        short_private.priv_ = Some(base64url::encode(&private));
        assert!(jwk_to_software_key(&short_private).is_err());
    });
}
