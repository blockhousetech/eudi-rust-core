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
    sha::sha256,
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
    verifier::VerifiedClaims,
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

fn reference_fields(id: &[u8], certificate: Option<&TestCertificate>) -> Value {
    let mut fields = vec![
        ("id".into(), Value::Bytes(id.to_vec())),
        ("uri".into(), URI.into()),
    ];
    if let Some(certificate) = certificate {
        fields.push(("certificate".into(), certificate.der()));
    }
    Value::Map(fields)
}

fn verify_token(bytes: &[u8], trust_point: &X509) -> Result<IdentifierListStatus> {
    let reference = reference_fields(ID, None).deserialized().unwrap();
    let reference = IdentifierList::new(reference, Some(trust_point.clone()), true, "client")?;
    ParsedIdentifierListToken::parse(bytes)?.verify_with_certificate(&reference, 150)
}

fn claims(exp: u64, identifiers: &[&[u8]]) -> Vec<(Value, Value)> {
    let entries = identifiers
        .iter()
        .map(|id| (Value::Bytes(id.to_vec()), Value::Map(vec![])))
        .collect();
    vec![
        (2.into(), URI.into()),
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
    chain: Value,
    claims: Vec<(Value, Value)>,
    protect_chain: bool,
) -> CoseSign1 {
    let mut protected = Header {
        alg: Some(coset::Algorithm::Assigned(Algorithm::ES256)),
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
        .create_signature(&[], |data| sign_es256(&signer.key, data))
        .build()
}

fn sign_es256(key: &PKey<Private>, data: &[u8]) -> Vec<u8> {
    let key = key.ec_key().unwrap();
    let signature = EcdsaSig::sign(&sha256(data), &key).unwrap();
    let width = key.group().degree().div_ceil(u8::BITS) as i32;
    [
        signature.r().to_vec_padded(width).unwrap(),
        signature.s().to_vec_padded(width).unwrap(),
    ]
    .concat()
}

fn token_bytes(token: CoseSign1) -> Vec<u8> {
    cbor(&Value::Tag(18, Box::new(token.to_cbor_value().unwrap())))
}

fn es256_token(signer: &TestCertificate, chain: Value, claims: Vec<(Value, Value)>) -> Vec<u8> {
    token_bytes(signed_token(signer, chain, claims, true))
}

#[test]
fn accepts_es256_cwt_envelopes() {
    let root = TestCertificate::ec("root", true, None);
    let leaf = TestCertificate::new(
        "signer",
        false,
        Some(&root),
        ec_key(Nid::X9_62_PRIME256V1),
        Some("1.3.6.1.5.5.7.3.45"),
    );
    let token = signed_token(&leaf, leaf.der(), claims(200, &[ID]), true);
    let bare = token.to_cbor_value().unwrap();
    let tagged = Value::Tag(18, Box::new(bare.clone()));
    for value in [bare, tagged.clone(), Value::Tag(61, Box::new(tagged))] {
        assert_eq!(
            verify_token(&cbor(&value), &root.cert).unwrap(),
            IdentifierListStatus::Revoked,
        );
    }
}

#[test]
fn rejects_invalid_tokens() {
    let root = TestCertificate::ec("root", true, None);
    let leaf = TestCertificate::ec("signer", false, Some(&root));
    let make = |claims| signed_token(&leaf, leaf.der(), claims, true);
    let valid_claims = || claims(200, &[ID]);
    let with_claims = |edit: fn(&mut Vec<(Value, Value)>)| {
        let mut claims = valid_claims();
        edit(&mut claims);
        make(claims)
    };
    let reject = |case, token| {
        assert_eq!(
            verify_token(&token_bytes(token), &root.cert)
                .unwrap_err()
                .error,
            MdocError::IdentifierList,
            "{case}",
        );
    };
    let reject_claims = |case, edit| reject(case, with_claims(edit));
    reject_claims("subject mismatch", |claims| {
        claims[0].1 = "https://EXAMPLE.com/identifierlists/1".into();
    });
    reject_claims("audience mismatch", |claims| {
        claims.push((3.into(), Value::Array(vec!["other-client".into()])));
    });
    reject_claims("missing iat", |claims| {
        claims.remove(2);
    });
    reject_claims("fractional exp", |claims| claims[1].1 = Value::Float(200.5));
    reject_claims("floating-point iat", |claims| {
        claims[2].1 = Value::Float(140.0);
    });
    reject_claims("fractional nbf", |claims| {
        claims.push((5.into(), Value::Float(149.5)));
    });
    reject_claims("negative iat", |claims| claims[2].1 = (-1).into());
    reject_claims("zero ttl", |claims| claims[3].1 = 0.into());
    reject_claims("status list claim", |claims| {
        claims.push((65533.into(), Value::Map(vec![])));
    });
    reject_claims("duplicate claim", |claims| {
        claims.push((4.into(), 300.into()))
    });
    reject_claims("duplicate text claim", |claims| {
        claims.extend([("example".into(), 1.into()), ("example".into(), 2.into())]);
    });
    reject("duplicate ID", make(claims(200, &[ID, ID])));
    reject("expiration boundary", make(claims(150, &[ID])));

    let mut tampered = make(valid_claims());
    tampered.payload = Some(cbor(&Value::Map(claims(200, &[]))));
    reject("tampered payload", tampered);
    let mut wrong_media_type = make(valid_claims());
    wrong_media_type.protected.header.rest[0].1 = "application/statuslist+cwt".into();
    reject("wrong media type", wrong_media_type);
    let mut misplaced_type = make(valid_claims());
    misplaced_type
        .unprotected
        .rest
        .push(misplaced_type.protected.header.rest.remove(0));
    reject("unprotected type", misplaced_type);
    reject(
        "unprotected chain",
        signed_token(&leaf, leaf.der(), valid_claims(), false),
    );
    let mut es384 = make(valid_claims());
    es384.protected.header.alg = Some(coset::Algorithm::Assigned(Algorithm::ES384));
    assert!(ParsedIdentifierListToken::parse(&token_bytes(es384)).is_err());

    let brainpool = TestCertificate::new(
        "Brainpool signer",
        false,
        Some(&root),
        ec_key(Nid::BRAINPOOL_P256R1),
        None,
    );
    reject(
        "ES256 with a curve outside the supported profile",
        signed_token(&brainpool, brainpool.der(), valid_claims(), true),
    );

    let with_critical_labels = |labels, protected| {
        let mut token = make(valid_claims());
        let header = if protected {
            &mut token.protected.header
        } else {
            &mut token.unprotected
        };
        // Encode the raw crit parameter so an empty array stays on the wire.
        header.rest.push((Label::Int(2), Value::Array(labels)));
        token.signature = sign_es256(&leaf.key, &token.tbs_data(&[]));
        token
    };
    let critical_alg = with_critical_labels(vec![1.into()], true);
    assert_eq!(
        verify_token(&token_bytes(critical_alg), &root.cert).unwrap(),
        IdentifierListStatus::Revoked,
    );
    reject("empty crit", with_critical_labels(vec![], true));
    reject("critical typ", with_critical_labels(vec![16.into()], true));
    reject(
        "critical x5chain",
        with_critical_labels(vec![33.into()], true),
    );
    reject(
        "unprotected crit",
        with_critical_labels(vec![1.into()], false),
    );

    let matching_audience = with_claims(|claims| {
        claims.push((
            3.into(),
            Value::Array(vec!["other-client".into(), "client".into()]),
        ));
    });
    assert_eq!(
        verify_token(&token_bytes(matching_audience), &root.cert).unwrap(),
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

#[derive(Default)]
struct Client {
    bytes: Vec<u8>,
    calls: AtomicUsize,
}

impl Client {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            ..Self::default()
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

fn verify(
    response: DeviceResponse,
    now: u64,
    trust: Option<&X509Trust>,
) -> Result<Vec<VerifiedClaims>> {
    Verifier::from_parts(
        "client".to_owned(),
        "response".to_owned(),
        "nonce".to_owned(),
    )
    .verify(response, now, None, trust, |_| Some(&Es256Verifier))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn verifies_cached_token_for_each_authenticated_reference() {
    let now = now();
    let root = TestCertificate::ec("root", true, None);
    let issuer = TestCertificate::ec("issuer", true, Some(&root));
    let other_issuer = TestCertificate::ec("other issuer", true, Some(&root));
    let trust = X509Trust::new(vec![root.cert.clone()]);
    let references =
        [(&issuer, ID), (&issuer, &[0x42]), (&other_issuer, ID)].map(|(issuer, id)| {
            let response = presentation(issuer, Some(reference_fields(id, None)), false, now);
            verify(response, now, Some(&trust))
                .unwrap()
                .pop()
                .unwrap()
                .identifier_list
                .unwrap()
        });
    let [revoked, active, unrelated] = &references;

    let signer = TestCertificate::ec("list signer", false, Some(&issuer));
    let mut claims = claims(now + 60, &[ID]);
    claims[1].1 = (now + 1).into();
    claims.push((5.into(), now.into()));
    let client = Client::new(es256_token(&signer, signer.der(), claims));
    let fetched = tokio_test::block_on(revoked.fetch(&client)).unwrap();
    assert_eq!(
        fetched.verify_with_certificate(revoked, now).unwrap(),
        IdentifierListStatus::Revoked
    );
    assert_eq!(
        fetched.timing(),
        IdentifierListTokenTiming {
            iat: now,
            nbf: Some(now),
            exp: now + 1,
            ttl: Some(10),
        }
    );

    let cached = ParsedIdentifierListToken::parse(&client.bytes).unwrap();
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
    let now = now();
    let root = TestCertificate::ec("document root", true, None);
    let intermediate = TestCertificate::ec("document intermediate", true, Some(&root));
    let unrelated = TestCertificate::ec("unrelated trusted CA", true, None);
    let trust = X509Trust::new(vec![root.cert.clone(), unrelated.cert.clone()]);

    let response = presentation(&intermediate, Some(reference_fields(ID, None)), true, now);
    let leaf = TestCertificate::ec("list signer", false, Some(&intermediate));
    let default_list = Client::new(es256_token(&leaf, leaf.der(), claims(now + 60, &[ID])));
    let result = verify(response, now, Some(&trust)).unwrap();
    let reference = result[0].identifier_list.as_ref().unwrap();
    assert_eq!(result[0].status.as_ref().unwrap().idx(), 11);
    assert_eq!(reference.reference().id(), ID);
    assert_eq!(
        tokio_test::block_on(reference.evaluate(&default_list, now)).unwrap(),
        IdentifierListStatus::Revoked
    );
    assert_eq!(default_list.calls.load(Ordering::Relaxed), 1);

    for ca in [&unrelated, &root] {
        let leaf = TestCertificate::ec("unauthorized list signer", false, Some(ca));
        let list = Client::new(es256_token(&leaf, leaf.der(), claims(now + 60, &[])));
        assert_eq!(
            tokio_test::block_on(reference.evaluate(&list, now))
                .unwrap_err()
                .error,
            MdocError::IdentifierList,
            "unauthorized CA: {:?}",
            ca.cert.subject_name(),
        );
    }

    let delegated = TestCertificate::ec("explicit trust point", true, Some(&unrelated));
    let list_ca = TestCertificate::ec("list intermediate", true, Some(&delegated));
    let leaf = TestCertificate::ec("delegated list signer", false, Some(&list_ca));
    let chain = Value::Array(vec![leaf.der(), list_ca.der()]);
    let delegated_list = Client::new(es256_token(
        &leaf,
        chain,
        claims(now + 60, &[&[0, 0xff, 0x81]]),
    ));
    let explicit = presentation(
        &intermediate,
        Some(reference_fields(ID, Some(&delegated))),
        false,
        now,
    );
    for trust in [Some(&trust), None] {
        let result = verify(explicit.clone(), now, trust).unwrap();
        let reference = result[0].identifier_list.as_ref().unwrap();
        assert!(result[0].status.is_none());
        assert_eq!(
            tokio_test::block_on(reference.evaluate(&delegated_list, now)).unwrap(),
            IdentifierListStatus::NotRevoked
        );
        assert_eq!(
            tokio_test::block_on(reference.evaluate(&default_list, now))
                .unwrap_err()
                .error,
            MdocError::IdentifierList
        );
    }
}

#[test]
fn only_configured_trust_binds_the_list_to_the_document_issuer() {
    let now = now();
    let root = TestCertificate::ec("root", true, None);
    let issuer = TestCertificate::ec("issuer", true, Some(&root));
    let response = presentation(&issuer, Some(reference_fields(ID, None)), false, now);
    let result = verify(response.clone(), now, None).unwrap();
    let reference = result[0].identifier_list.as_ref().unwrap();
    let signer = TestCertificate::ec("list signer", false, Some(&issuer));
    let client = Client::new(es256_token(&signer, signer.der(), claims(now + 60, &[ID])));
    assert_eq!(
        tokio_test::block_on(reference.evaluate(&client, now)).unwrap(),
        IdentifierListStatus::Revoked
    );

    let other = TestCertificate::ec("other signer", false, Some(&root));
    let cached =
        ParsedIdentifierListToken::parse(&es256_token(&other, other.der(), claims(now + 60, &[])))
            .unwrap();
    assert_eq!(
        cached.verify_with_certificate(reference, now).unwrap(),
        IdentifierListStatus::NotRevoked
    );

    let trust = X509Trust::new(vec![root.cert.clone()]);
    let trusted = verify(response, now, Some(&trust)).unwrap();
    let bound = trusted[0].identifier_list.as_ref().unwrap();
    assert!(cached.verify_with_certificate(bound, now).is_err());
}

#[test]
fn trust_all_checks_the_token_even_when_the_document_only_supplies_a_leaf() {
    let now = now();
    // X5Chain omits the self-signed root when serializing the document.
    let root = TestCertificate::ec("root", true, None);
    let response = presentation(&root, Some(reference_fields(ID, None)), false, now);
    let result = verify(response.clone(), now, None).unwrap();
    let reference = result[0].identifier_list.as_ref().unwrap();
    let other_ca = TestCertificate::ec("other CA", true, None);
    let signer = TestCertificate::ec("list signer", false, Some(&other_ca));
    let client = Client::new(es256_token(&signer, signer.der(), claims(now + 60, &[ID])));
    assert_eq!(
        tokio_test::block_on(reference.evaluate(&client, now)).unwrap(),
        IdentifierListStatus::Revoked
    );

    let cached = ParsedIdentifierListToken::parse(&client.bytes).unwrap();
    // With configured trust, the same leaf resolves to the trusted root.
    let trust = X509Trust::new(vec![root.cert.clone()]);
    let trusted = verify(response.clone(), now, Some(&trust)).unwrap();
    let bound = trusted[0].identifier_list.as_ref().unwrap();
    assert!(cached.verify_with_certificate(bound, now).is_err());

    // Adding the root to the unprotected x5chain must not change trust_all behavior.
    let mut documents = response.into_documents().unwrap();
    let auth = &mut documents[0].issuer_signed.issuer_auth.0;
    let (_, chain) = auth
        .unprotected
        .rest
        .iter_mut()
        .find(|(k, _)| *k == Label::Int(33))
        .unwrap();
    *chain = Value::Array(vec![chain.clone(), root.der()]);
    let result = verify(DeviceResponse::new(documents), now, None).unwrap();
    let reference = result[0].identifier_list.as_ref().unwrap();
    assert_eq!(
        cached.verify_with_certificate(reference, now).unwrap(),
        IdentifierListStatus::Revoked
    );
}

#[test]
fn trust_all_rejects_bad_signatures_chains_and_claims_without_a_trust_point() {
    let now = now();
    let root = TestCertificate::ec("root", true, None);
    let response = presentation(&root, Some(reference_fields(ID, None)), false, now);
    let result = verify(response, now, None).unwrap();
    let reference = result[0].identifier_list.as_ref().unwrap();
    let signer = TestCertificate::ec("list signer", false, Some(&root));
    let other = TestCertificate::ec("other", true, None);
    let valid = claims(now + 60, &[]);
    let mut tampered = signed_token(&signer, signer.der(), valid.clone(), true);
    tampered.signature[0] ^= 1;
    let mut wrong_uri = valid.clone();
    wrong_uri[0].1 = "https://example.com/other".into();
    let mut wrong_audience = valid.clone();
    wrong_audience.push((3.into(), "other".into()));

    for bytes in [
        token_bytes(tampered),
        es256_token(
            &signer,
            Value::Array(vec![signer.der(), other.der()]),
            valid.clone(),
        ),
        es256_token(&signer, signer.der(), wrong_uri),
        es256_token(&signer, signer.der(), wrong_audience),
        es256_token(&signer, signer.der(), claims(now, &[])),
    ] {
        let client = Client::new(bytes);
        assert!(tokio_test::block_on(reference.evaluate(&client, now)).is_err());
    }
    let cached =
        ParsedIdentifierListToken::parse(&es256_token(&signer, signer.der(), valid)).unwrap();
    assert_eq!(
        cached.verify_with_certificate(reference, now).unwrap(),
        IdentifierListStatus::NotRevoked
    );
}

#[test]
fn authenticated_document_without_a_trust_point_never_uses_signature_only() {
    // A directly trusted self-signed document signer has no separate issuer.
    let fields = reference_fields(ID, None).deserialized().unwrap();
    let reference = IdentifierList::new(fields, None, true, "client").unwrap();
    let signer = TestCertificate::ec("list signer", false, None);
    let client = Client::new(es256_token(&signer, signer.der(), claims(200, &[ID])));
    let err = tokio_test::block_on(reference.evaluate(&client, 150)).unwrap_err();
    assert_eq!(err.error, MdocError::IdentifierList);
    assert_eq!(client.calls.load(Ordering::Relaxed), 0);
    let cached = ParsedIdentifierListToken::parse(&client.bytes).unwrap();
    assert!(cached.verify_with_certificate(&reference, 150).is_err());
}

#[test]
fn rejects_invalid_explicit_trust_point_instead_of_using_the_issuer() {
    let now = now();
    let root = TestCertificate::ec("root", true, None);
    let intermediate = TestCertificate::ec("document intermediate", true, Some(&root));
    let trust = X509Trust::new(vec![root.cert.clone()]);
    let mut fields = reference_fields(ID, None);
    fields
        .as_map_mut()
        .unwrap()
        .push(("certificate".into(), Value::Bytes(vec![])));
    let response = presentation(&intermediate, Some(fields), false, now);

    for trust in [Some(&trust), None] {
        let err = verify(response.clone(), now, trust).unwrap_err();
        assert_eq!(err.error, MdocError::IdentifierList);
    }
}

#[test]
fn rejects_presentations_with_untrusted_or_invalid_documents() {
    let now = now();
    let root = TestCertificate::ec("root", true, None);
    let intermediate = TestCertificate::ec("document intermediate", true, Some(&root));
    let response = presentation(&intermediate, Some(reference_fields(ID, None)), false, now);
    let untrusted = X509Trust::new(vec![]);
    let trusted = X509Trust::new(vec![root.cert.clone()]);
    assert_eq!(
        verify(response.clone(), now, Some(&untrusted))
            .unwrap_err()
            .error,
        MdocError::X5Chain
    );

    let mut documents = response.into_documents().unwrap();
    let mut bad_document = documents[0].clone();
    bad_document.issuer_signed.issuer_auth.0.signature[0] ^= 1;
    documents.push(bad_document);
    assert_eq!(
        verify(DeviceResponse::new(documents), now, Some(&trusted))
            .unwrap_err()
            .error,
        MdocError::InvalidSignature
    );
}

#[test]
fn rejects_malformed_identifier_list_references_during_mso_deserialization() {
    let now = now();
    let root = TestCertificate::ec("root", true, None);
    let intermediate = TestCertificate::ec("document intermediate", true, Some(&root));
    let trust = X509Trust::new(vec![root.cert.clone()]);
    let text_id = Value::Map(vec![
        ("id".into(), "legacy-text-id".into()),
        ("uri".into(), URI.into()),
    ]);

    for malformed in [text_id, Value::Null] {
        let response = presentation(&intermediate, Some(malformed), true, now);
        for trust in [None, Some(&trust)] {
            let err = verify(response.clone(), now, trust).unwrap_err();
            assert_eq!(err.error, MdocError::IssuerAuth);
        }
    }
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
        let bytes = es256_token(&leaf, leaf.der(), claims(200, &[ID]));
        assert_eq!(
            verify_token(&bytes, &root.cert).unwrap_err().error,
            MdocError::IdentifierList,
        );
    }
}
