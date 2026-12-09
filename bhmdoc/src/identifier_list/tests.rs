// Copyright (C) 2020-2026  The Blockhouse Technology Limited (TBTL).
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
// or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Affero General Public
// License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use std::{
    collections::HashMap,
    sync::atomic::{AtomicUsize, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use bh_jws_utils::{Es256Signer, Es256SignerWithChain, Es256Verifier, Signer as _};
use bh_status_list::StatusClaim;
use bhx5chain::{X509Trust, X5Chain};
use coset::{iana::Algorithm, AsCborValue as _, CoseSign1, CoseSign1Builder, Header, Label};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    sign::Signer,
    x509::{
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectKeyIdentifier,
        },
        X509NameBuilder,
    },
};

use super::*;
use crate::{
    models::{
        data_retrieval::Claims,
        mdl::{MDL_DOCUMENT_TYPE, MDL_NAMESPACE},
        DeviceRequest, DeviceResponse, DocRequest,
    },
    utils::test::{device_signer, dummy_device_key, validity_info},
    Device, Issuer, Verifier,
};

const URI: &str = "https://example.com/identifierlists/1";
const ID: &[u8] = &[0, 0xff, 0x80];

struct TestCertificate {
    cert: X509,
    key: PKey<Private>,
}

impl TestCertificate {
    fn new(
        name: &str,
        ca: bool,
        issuer: Option<&Self>,
        key: PKey<Private>,
        eku: Option<&str>,
    ) -> Self {
        static NEXT_SERIAL: AtomicUsize = AtomicUsize::new(1);
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("C", "HR").unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();

        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial = NEXT_SERIAL.fetch_add(1, Ordering::Relaxed) as u32;
        let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(issuer.map_or(subject.as_ref(), |issuer| issuer.cert.subject_name()))
            .unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(7).unwrap())
            .unwrap();
        cert.set_pubkey(&key).unwrap();
        let mut constraints = BasicConstraints::new();
        let mut usage = KeyUsage::new();
        if ca {
            constraints.ca();
            usage.key_cert_sign().crl_sign();
        } else {
            usage.digital_signature();
        }
        cert.append_extension(constraints.critical().build().unwrap())
            .unwrap();
        cert.append_extension(usage.critical().build().unwrap())
            .unwrap();
        if let Some(eku) = eku {
            cert.append_extension(ExtendedKeyUsage::new().other(eku).build().unwrap())
                .unwrap();
        }
        let ski = SubjectKeyIdentifier::new()
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(ski).unwrap();
        if let Some(issuer) = issuer {
            let aki = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&cert.x509v3_context(Some(&issuer.cert), None))
                .unwrap();
            cert.append_extension(aki).unwrap();
        }
        cert.sign(
            issuer.map_or(&key, |issuer| &issuer.key),
            MessageDigest::sha256(),
        )
        .unwrap();
        Self {
            cert: cert.build(),
            key,
        }
    }

    fn ec(name: &str, ca: bool, issuer: Option<&Self>) -> Self {
        Self::new(name, ca, issuer, ec_key(Nid::X9_62_PRIME256V1), None)
    }

    fn der(&self) -> Value {
        Value::Bytes(self.cert.to_der().unwrap())
    }
}

fn ec_key(curve: Nid) -> PKey<Private> {
    let curve = EcGroup::from_curve_name(curve).unwrap();
    PKey::from_ec_key(EcKey::generate(&curve).unwrap()).unwrap()
}

fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

fn reference_fields(certificate: Option<&TestCertificate>) -> Value {
    let mut fields = vec![
        ("id".into(), Value::Bytes(ID.to_vec())),
        ("uri".into(), URI.into()),
    ];
    if let Some(certificate) = certificate {
        fields.push(("certificate".into(), certificate.der()));
    }
    Value::Map(fields)
}

fn verify_token(bytes: &[u8], trust_point: &X509) -> Result<IdentifierListStatus> {
    let reference = ciborium::from_reader(cbor(&reference_fields(None)).as_slice()).unwrap();
    let reference =
        VerifiedIdentifierListReference::new(reference, Some(trust_point.clone()), "client")?;
    ParsedIdentifierListToken::parse(bytes)?.verify_with_certificate(&reference, 150)
}

fn claims(uri: &str, exp: u64, identifiers: &[&[u8]]) -> Vec<(Value, Value)> {
    let entries = identifiers
        .iter()
        .map(|id| (Value::Bytes(id.to_vec()), Value::Map(vec![])))
        .collect();
    vec![
        (2.into(), uri.into()),
        (4.into(), exp.into()),
        (6.into(), (exp - 60).into()),
        (65534.into(), 10.into()),
        (
            65530.into(),
            Value::Map(vec![
                ("identifiers".into(), Value::Map(entries)),
                (
                    "aggregation_uri".into(),
                    "https://example.com/aggregation".into(),
                ),
            ]),
        ),
    ]
}

fn signed_token(
    signer: &TestCertificate,
    algorithm: Algorithm,
    chain: Value,
    claims: Vec<(Value, Value)>,
    protect_chain: bool,
) -> CoseSign1 {
    let mut protected = Header {
        alg: Some(coset::Algorithm::Assigned(algorithm)),
        rest: vec![(Label::Int(16), IDENTIFIER_LIST_MEDIA_TYPE.into())],
        ..Header::default()
    };
    let mut unprotected = Header::default();
    let chain_header = if protect_chain {
        &mut protected
    } else {
        &mut unprotected
    };
    chain_header.rest.push((Label::Int(33), chain));
    CoseSign1Builder::new()
        .protected(protected)
        .unprotected(unprotected)
        .payload(cbor(&Value::Map(claims)))
        .create_signature(&[], |data| sign(algorithm, &signer.key, data))
        .build()
}

fn sign(algorithm: Algorithm, key: &PKey<Private>, data: &[u8]) -> Vec<u8> {
    let digest = match algorithm {
        Algorithm::ES256 => MessageDigest::sha256(),
        Algorithm::ES384 => MessageDigest::sha384(),
        Algorithm::ES512 => MessageDigest::sha512(),
        Algorithm::EdDSA => {
            return Signer::new_without_digest(key)
                .unwrap()
                .sign_oneshot_to_vec(data)
                .unwrap();
        }
        _ => unreachable!("unsupported algorithm in fixture"),
    };
    let der = Signer::new(digest, key)
        .unwrap()
        .sign_oneshot_to_vec(data)
        .unwrap();
    let signature = EcdsaSig::from_der(&der).unwrap();
    let width = key.ec_key().unwrap().group().degree().div_ceil(8) as i32;
    [
        signature.r().to_vec_padded(width).unwrap(),
        signature.s().to_vec_padded(width).unwrap(),
    ]
    .concat()
}

fn token_bytes(token: CoseSign1) -> Vec<u8> {
    cbor(&Value::Tag(18, Box::new(token.to_cbor_value().unwrap())))
}

#[test]
fn accepts_all_draft_algorithm_and_curve_pairs() {
    let root = TestCertificate::ec("root", true, None);
    let algorithms = [
        (Algorithm::ES256, ec_key(Nid::X9_62_PRIME256V1)),
        (Algorithm::ES256, ec_key(Nid::BRAINPOOL_P256R1)),
        (Algorithm::ES384, ec_key(Nid::SECP384R1)),
        (Algorithm::ES384, ec_key(Nid::BRAINPOOL_P320R1)),
        (Algorithm::ES384, ec_key(Nid::BRAINPOOL_P384R1)),
        (Algorithm::ES512, ec_key(Nid::SECP521R1)),
        (Algorithm::ES512, ec_key(Nid::BRAINPOOL_P512R1)),
        (Algorithm::EdDSA, PKey::generate_ed25519().unwrap()),
        (Algorithm::EdDSA, PKey::generate_ed448().unwrap()),
    ];
    for (algorithm, key) in algorithms {
        let leaf = TestCertificate::new(
            "signer",
            false,
            Some(&root),
            key,
            Some("1.3.6.1.5.5.7.3.45"),
        );
        let token = signed_token(&leaf, algorithm, leaf.der(), claims(URI, 200, &[ID]), true);
        let tagged = Value::Tag(18, Box::new(token.clone().to_cbor_value().unwrap()));
        for value in [
            token.to_cbor_value().unwrap(),
            tagged.clone(),
            Value::Tag(61, Box::new(tagged)),
        ] {
            assert_eq!(
                verify_token(&cbor(&value), &root.cert).unwrap(),
                IdentifierListStatus::Revoked,
            );
        }
    }
}

#[test]
fn rejects_invalid_tokens() {
    use Algorithm::ES256;
    let root = TestCertificate::ec("root", true, None);
    let leaf = TestCertificate::ec("signer", false, Some(&root));
    let make = |claims| signed_token(&leaf, ES256, leaf.der(), claims, true);
    let valid_claims = || claims(URI, 200, &[ID]);
    let mut wrong_subject = valid_claims();
    wrong_subject[0].1 = "https://EXAMPLE.com/identifierlists/1".into();
    let mut wrong_audience = valid_claims();
    wrong_audience.push((3.into(), Value::Array(vec!["other-client".into()])));
    let mut missing_iat = valid_claims();
    missing_iat.remove(2);
    let mut bad_ttl = valid_claims();
    bad_ttl[3].1 = 0.into();
    let mut forbidden_status_list = valid_claims();
    forbidden_status_list.push((65533.into(), Value::Map(vec![])));
    let mut duplicate_id = valid_claims();
    duplicate_id[4].1 = Value::Map(vec![(
        "identifiers".into(),
        Value::Map(vec![
            (Value::Bytes(ID.to_vec()), Value::Map(vec![])),
            (Value::Bytes(ID.to_vec()), Value::Map(vec![])),
        ]),
    )]);
    let mut duplicate_claim = valid_claims();
    duplicate_claim.push((4.into(), 300.into()));
    let mut tampered = make(valid_claims());
    tampered.payload = Some(cbor(&Value::Map(claims(URI, 200, &[]))));
    let mut wrong_media_type = make(valid_claims());
    wrong_media_type.protected.header.rest[0].1 = "application/statuslist+cwt".into();
    let mut misplaced_type = make(valid_claims());
    misplaced_type
        .unprotected
        .rest
        .push(misplaced_type.protected.header.rest.remove(0));
    let unprotected_chain = signed_token(&leaf, ES256, leaf.der(), valid_claims(), false);
    let mismatched_algorithm =
        signed_token(&leaf, Algorithm::ES384, leaf.der(), valid_claims(), true);
    let invalid_tokens = [
        make(wrong_subject),
        make(wrong_audience),
        make(missing_iat),
        make(bad_ttl),
        make(forbidden_status_list),
        make(duplicate_id),
        make(duplicate_claim),
        make(claims(URI, 150, &[ID])),
        tampered,
        wrong_media_type,
        misplaced_type,
        unprotected_chain,
        mismatched_algorithm,
    ];
    for token in invalid_tokens {
        assert_eq!(
            verify_token(&token_bytes(token), &root.cert)
                .unwrap_err()
                .error,
            MdocError::IdentifierList,
        );
    }

    let mut matching_audience = valid_claims();
    matching_audience.push((
        3.into(),
        Value::Array(vec!["other-client".into(), "client".into()]),
    ));
    let matching_audience = token_bytes(make(matching_audience));
    assert_eq!(
        verify_token(&matching_audience, &root.cert).unwrap(),
        IdentifierListStatus::Revoked,
    );

    let mut trailing_bytes = token_bytes(make(valid_claims()));
    trailing_bytes.push(0);
    assert!(verify_token(&trailing_bytes, &root.cert).is_err());
}

fn presentation(
    intermediate: &TestCertificate,
    identifier_list: Option<Value>,
    include_bit_reference: bool,
    now: u64,
) -> DeviceResponse {
    let doc_signer = TestCertificate::ec("document signer", false, Some(intermediate));
    let x5chain = X5Chain::new(vec![doc_signer.cert.clone(), intermediate.cert.clone()]).unwrap();
    let pem = doc_signer.key.private_key_to_pem_pkcs8().unwrap();
    let signer =
        Es256Signer::from_private_key_pem(String::new(), std::str::from_utf8(&pem).unwrap())
            .unwrap();
    let issuer = Es256SignerWithChain::new(signer, x5chain).unwrap();
    let (_, device_key) = dummy_device_key();
    let bit_reference = include_bit_reference
        .then(|| StatusClaim::new("https://example.com/statuslists/1".parse().unwrap(), 11));
    let issued = Issuer
        .issue(
            MDL_DOCUMENT_TYPE.into(),
            Claims(HashMap::from([(
                MDL_NAMESPACE.into(),
                HashMap::from([("lastName".into(), "Doe".into())]),
            )])),
            device_key,
            &issuer,
            &mut rand::thread_rng(),
            validity_info(now),
            bit_reference,
        )
        .unwrap();
    let device = Device::verify_issued(
        &issued.serialize_issuer_signed().unwrap(),
        MDL_DOCUMENT_TYPE.into(),
        now,
        |_| Some(&Es256Verifier),
    )
    .unwrap();
    let request = DeviceRequest::new(vec![DocRequest::builder(MDL_DOCUMENT_TYPE.into())
        .add_name_space(
            MDL_NAMESPACE.into(),
            HashMap::from([("lastName".into(), false.into())]),
        )
        .build()]);
    let response = device
        .present(
            now,
            &request,
            "client",
            "response",
            "nonce",
            None,
            &device_signer(),
        )
        .unwrap();
    let Some(identifier_list) = identifier_list else {
        return response;
    };
    let mut documents = response.into_documents().unwrap();
    let auth = &mut documents[0].issuer_signed.issuer_auth.0;
    let tag: Value = ciborium::from_reader(auth.payload.as_deref().unwrap()).unwrap();
    let Value::Tag(24, bytes) = tag else {
        panic!("expected tagged MSO")
    };
    let Value::Map(mut mso) = ciborium::from_reader(bytes.as_bytes().unwrap().as_slice()).unwrap()
    else {
        panic!("expected MSO map");
    };
    let list_field = ("identifier_list".into(), identifier_list);
    if let Some((_, Value::Map(status))) = mso
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("status"))
    {
        status.push(list_field);
    } else {
        mso.push(("status".into(), Value::Map(vec![list_field])));
    }
    auth.payload = Some(cbor(&Value::Tag(
        24,
        Box::new(Value::Bytes(cbor(&Value::Map(mso)))),
    )));
    auth.signature = issuer.sign(&auth.tbs_data(&[])).unwrap();

    let response = DeviceResponse::new(documents);
    // Exercise decoding a presentation as received over the wire.
    DeviceResponse::from_base64_cbor(&response.to_base64_cbor().unwrap()).unwrap()
}

struct Client {
    bytes: Vec<u8>,
    calls: AtomicUsize,
}

impl Client {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            calls: AtomicUsize::new(0),
        }
    }
}

impl IdentifierListClient for Client {
    async fn get(&self, uri: &UriBuf) -> Result<Vec<u8>> {
        assert_eq!(uri.as_str(), URI);
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.bytes.clone())
    }
}

fn verifier() -> Verifier {
    Verifier::from_parts(
        "client".to_owned(),
        "response".to_owned(),
        "nonce".to_owned(),
    )
}

#[test]
fn verifies_cached_token_for_each_authenticated_reference() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = TestCertificate::ec("root", true, None);
    let issuer = TestCertificate::ec("issuer", true, Some(&root));
    let other_issuer = TestCertificate::ec("other issuer", true, Some(&root));
    let trust = X509Trust::new(vec![root.cert.clone()]);
    let mut second_reference = reference_fields(None).into_map().unwrap();
    second_reference[0].1 = Value::Bytes(vec![0x42]);
    let presentations = [
        presentation(&issuer, Some(reference_fields(None)), false, now),
        presentation(&issuer, Some(Value::Map(second_reference)), false, now),
        presentation(&other_issuer, Some(reference_fields(None)), false, now),
    ];
    let references = presentations.map(|response| {
        verifier()
            .verify_identifier_list_references(response, now, None, &trust, |_| {
                Some(&Es256Verifier)
            })
            .unwrap()
            .pop()
            .unwrap()
            .identifier_list
            .unwrap()
    });
    let [revoked, active, unrelated] = &references;

    let signer = TestCertificate::ec("list signer", false, Some(&issuer));
    let mut claims = claims(URI, now + 60, &[ID]);
    claims[1].1 = Value::Float(now as f64 + 0.5);
    claims.push((5.into(), now.into()));
    let bytes = token_bytes(signed_token(
        &signer,
        Algorithm::ES256,
        signer.der(),
        claims,
        true,
    ));
    let client = Client::new(bytes.clone());
    let fetched = tokio_test::block_on(revoked.fetch(&client)).unwrap();
    assert_eq!(
        fetched.verify_with_certificate(revoked, now).unwrap(),
        IdentifierListStatus::Revoked
    );
    assert_eq!(
        fetched.timing(),
        IdentifierListTokenTiming {
            iat: CwtNumericDate::Integer(now.into()),
            nbf: Some(CwtNumericDate::Integer(now.into())),
            exp: CwtNumericDate::Float(now as f64 + 0.5),
            ttl: Some(10),
        }
    );

    let cached = ParsedIdentifierListToken::parse(&bytes).unwrap();
    assert_eq!(
        cached.verify_with_certificate(active, now).unwrap(),
        IdentifierListStatus::NotRevoked
    );
    assert!(cached.verify_with_certificate(unrelated, now).is_err());
    assert!(cached.verify_with_certificate(active, now - 1).is_err());
    assert!(cached.verify_with_certificate(active, now + 1).is_err());
    assert_eq!(client.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn verifies_presentations_using_both_trust_paths() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = TestCertificate::ec("document root", true, None);
    let intermediate = TestCertificate::ec("document intermediate", true, Some(&root));
    let unrelated = TestCertificate::ec("unrelated trusted CA", true, None);
    let trust = X509Trust::new(vec![root.cert.clone(), unrelated.cert.clone()]);

    let run = |response, client: &Client| {
        tokio_test::block_on(verifier().verify_with_identifier_lists(
            response,
            now,
            None,
            &trust,
            |_| Some(&Es256Verifier),
            client,
        ))
    };

    let response = presentation(&intermediate, Some(reference_fields(None)), true, now);
    let leaf = TestCertificate::ec("list signer", false, Some(&intermediate));
    let bytes = token_bytes(signed_token(
        &leaf,
        Algorithm::ES256,
        leaf.der(),
        claims(URI, now + 60, &[ID]),
        true,
    ));
    let client = Client::new(bytes);
    let result = run(response.clone(), &client).unwrap();
    assert_eq!(
        result[0].identifier_list_status,
        IdentifierListStatus::Revoked
    );
    assert_eq!(result[0].claims.status.as_ref().unwrap().idx(), 11);
    assert_eq!(result[0].identifier_list.as_ref().unwrap().id(), ID);
    assert_eq!(client.calls.load(Ordering::Relaxed), 1);

    let delegated = TestCertificate::ec("explicit trust point", true, Some(&unrelated));
    let list_ca = TestCertificate::ec("list intermediate", true, Some(&delegated));
    let leaf = TestCertificate::ec("delegated list signer", false, Some(&list_ca));
    let chain = Value::Array(vec![leaf.der(), list_ca.der()]);
    let bytes = token_bytes(signed_token(
        &leaf,
        Algorithm::ES256,
        chain,
        claims(URI, now + 60, &[&[0, 0xff, 0x81]]),
        true,
    ));
    let client = Client::new(bytes);
    let explicit = presentation(
        &intermediate,
        Some(reference_fields(Some(&delegated))),
        false,
        now,
    );
    let result = run(explicit.clone(), &client).unwrap();
    assert_eq!(
        result[0].identifier_list_status,
        IdentifierListStatus::NotRevoked
    );
    assert!(result[0].claims.status.is_none());

    let unrelated_leaf = TestCertificate::ec("unauthorized signer", false, Some(&unrelated));
    let bytes = token_bytes(signed_token(
        &unrelated_leaf,
        Algorithm::ES256,
        unrelated_leaf.der(),
        claims(URI, now + 60, &[]),
        true,
    ));
    let client = Client::new(bytes);
    assert_eq!(
        run(response.clone(), &client).unwrap_err().error,
        MdocError::IdentifierList
    );

    let root_leaf = TestCertificate::ec("root's list signer", false, Some(&root));
    let bytes = token_bytes(signed_token(
        &root_leaf,
        Algorithm::ES256,
        root_leaf.der(),
        claims(URI, now + 60, &[]),
        true,
    ));
    let client = Client::new(bytes);
    assert_eq!(
        run(response, &client).unwrap_err().error,
        MdocError::IdentifierList
    );

    let fallback_leaf = TestCertificate::ec("fallback signer", false, Some(&intermediate));
    let bytes = token_bytes(signed_token(
        &fallback_leaf,
        Algorithm::ES256,
        fallback_leaf.der(),
        claims(URI, now + 60, &[]),
        true,
    ));
    let client = Client::new(bytes);
    assert_eq!(
        run(explicit, &client).unwrap_err().error,
        MdocError::IdentifierList
    );
}

#[test]
fn verifies_mdoc_before_any_fetch() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root = TestCertificate::ec("root", true, None);
    let intermediate = TestCertificate::ec("document intermediate", true, Some(&root));
    let response = presentation(&intermediate, Some(reference_fields(None)), false, now);
    let client = Client::new(vec![]);
    let untrusted = X509Trust::new(vec![]);
    let verify = |response, trust| {
        tokio_test::block_on(verifier().verify_with_identifier_lists(
            response,
            now,
            None,
            trust,
            |_| Some(&Es256Verifier),
            &client,
        ))
    };
    assert_eq!(
        verify(response.clone(), &untrusted).unwrap_err().error,
        MdocError::X5Chain
    );

    let mut documents = response.into_documents().unwrap();
    let mut bad_document = documents[0].clone();
    bad_document.issuer_signed.issuer_auth.0.signature[0] ^= 1;
    documents.push(bad_document);
    let trusted = X509Trust::new(vec![root.cert.clone()]);
    assert_eq!(
        verify(DeviceResponse::new(documents), &trusted)
            .unwrap_err()
            .error,
        MdocError::InvalidSignature
    );
    let malformed = Value::Map(vec![
        ("id".into(), "legacy-text-id".into()),
        ("uri".into(), URI.into()),
    ]);
    let response = presentation(&intermediate, Some(malformed), true, now);
    assert_eq!(
        verify(response.clone(), &trusted).unwrap_err().error,
        MdocError::IdentifierList
    );
    let claims = verifier()
        .verify(response, now, None, Some(&trusted), |_| {
            Some(&Es256Verifier)
        })
        .unwrap();
    assert_eq!(claims[0].status.as_ref().unwrap().idx(), 11);

    let response = presentation(&intermediate, None, false, now);
    let result = verify(response, &trusted).unwrap();
    assert_eq!(
        result[0].identifier_list_status,
        IdentifierListStatus::NoIdentifierList
    );
    assert!(result[0].identifier_list.is_none());
    assert_eq!(client.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn rejects_signers_with_incompatible_certificate_key_usage() {
    let root = TestCertificate::ec("root", true, None);
    let only_ca = TestCertificate::ec("certificate signer", true, Some(&root));
    let only_tls = TestCertificate::new(
        "TLS server",
        false,
        Some(&root),
        ec_key(Nid::X9_62_PRIME256V1),
        Some("1.3.6.1.5.5.7.3.1"),
    );
    for leaf in [only_ca, only_tls] {
        let bytes = token_bytes(signed_token(
            &leaf,
            Algorithm::ES256,
            leaf.der(),
            claims(URI, 200, &[ID]),
            true,
        ));
        assert_eq!(
            verify_token(&bytes, &root.cert).unwrap_err().error,
            MdocError::IdentifierList,
        );
    }
}
