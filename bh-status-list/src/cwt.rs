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

//! Signed CWT Status List Tokens.
//!
//! The payload contains the status list CBOR map from [Token Status List
//! draft -21 §4.3][1], with a ZLIB-compressed `lst` byte string.
//!
//! [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-4.3

use std::collections::BTreeMap;

use bh_jws_utils::{JwkPublic, SignatureVerifier, SigningAlgorithm};
use bherror::traits::{ForeignBoxed as _, ForeignError as _, PropagateError as _};
use bhx5chain::X5Chain;
use coset::{
    cbor::value::Value,
    iana::{self, CwtClaimName, EnumI64 as _},
    Algorithm, AsCborValue as _, CborSerializable as _, CoseSign1, Header, Label,
    TaggedCborSerializable as _,
};
use iref::Uri;

use crate::{
    utils::claims::{validate_claims, validate_validity_period},
    Error, Result, StatusBits, StatusList, StatusListTokenTiming, UriBuf,
    STATUS_LIST_CWT_MEDIA_TYPE,
};

const TYPE_HEADER: Label = Label::Int(16);
const X5CHAIN_HEADER: Label = Label::Int(iana::HeaderParameter::X5Chain as i64);
// https://www.iana.org/assignments/core-parameters/core-parameters.xhtml#content-formats
const COAP_CONTENT_FORMAT: i128 = 279;
const STATUS_LIST_CLAIM: Label = Label::Int(65533);
const TTL_CLAIM: Label = Label::Int(65534);
const CWT_TAG: u64 = 61;

/// Parsed CWT Status List Token from a fetched response.
pub(crate) struct CwtStatusListToken {
    message: Box<CoseSign1>,
    algorithm: SigningAlgorithm,
    claims: CwtClaims,
}

impl CwtStatusListToken {
    /// Parses a `COSE_Sign1` and its claims, and checks its protected header.
    ///
    /// [Draft -21][1] requires tag 18 for signed status lists and forbids
    /// outer tag 61. For compatibility, this parser also accepts the
    /// untagged `COSE_Sign1` shown in [draft -14][2] and the [RFC 8392][3]
    /// form with tag 61 wrapping tag 18. All three forms use the same
    /// signature and claim checks.
    ///
    /// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.2
    /// [2]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-14#section-5.2
    /// [3]: https://www.rfc-editor.org/rfc/rfc8392.html#section-6
    pub(crate) fn parse(token: &[u8]) -> Result<Self> {
        let message = parse_cose_sign1(token)?;
        let payload = message.payload.as_deref().ok_or_else(|| {
            bherror::Error::root(Error::TokenParsingFailed).ctx("missing CWT payload")
        })?;
        validate_headers(&message.protected.header, &message.unprotected)?;
        let algorithm = signing_algorithm(&message.protected.header)?;
        let claims = parse_claims(payload)?;
        Ok(Self {
            message: Box::new(message),
            algorithm,
            claims,
        })
    }

    /// The signature algorithm advertised in the protected header.
    pub(crate) fn algorithm(&self) -> SigningAlgorithm {
        self.algorithm
    }

    pub(crate) fn timing(&self) -> StatusListTokenTiming {
        self.claims.timing
    }

    /// Returns the untrusted certificate chain from protected COSE `x5chain`.
    ///
    /// [RFC 9360 §2][1] encodes a single certificate as a byte string and a
    /// chain as an array of byte strings with the leaf first. This method
    /// reads the protected header, which subsequent signature verification
    /// authenticates. The caller authorizes the chain separately.
    ///
    /// [1]: https://www.rfc-editor.org/rfc/rfc9360.html#section-2
    pub(crate) fn certificate_chain(&self) -> Result<X5Chain> {
        let value =
            header_value(&self.message.protected.header, &X5CHAIN_HEADER).ok_or_else(|| {
                bherror::Error::root(Error::InvalidSignerCertificate)
                    .ctx("missing protected COSE x5chain")
            })?;
        match value {
            Value::Bytes(cert) => X5Chain::from_raw_bytes(std::slice::from_ref(cert)),
            Value::Array(certs) if certs.len() > 1 => {
                let certificates = certs
                    .iter()
                    .map(|cert| {
                        cert.as_bytes().cloned().ok_or_else(|| {
                            bherror::Error::root(Error::InvalidSignerCertificate)
                                .ctx("x5chain must contain byte strings")
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                X5Chain::from_raw_bytes(&certificates)
            }
            _ => {
                return Err(bherror::Error::root(Error::InvalidSignerCertificate)
                    .ctx("invalid COSE x5chain"));
            }
        }
        .with_err(|| Error::InvalidSignerCertificate)
    }

    /// Verifies the signature and claims against the expected Status List URI.
    ///
    /// `coset` builds the `Signature1` input from the original protected
    /// header bytes and payload as defined in [RFC 9052 §4.4][1]. The token is
    /// standalone, so the external authenticated data is empty.
    ///
    /// [1]: https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4
    pub(crate) fn verify(
        &self,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
        current_time: u64,
        sub: &Uri,
    ) -> Result<StatusList> {
        self.verify_signature(verifier, public_key)?;
        let claims = &self.claims;
        validate_claims(
            &claims.sub,
            sub,
            claims.iss.as_deref(),
            claims.timing.ttl,
            claims.audience_present,
        )?;
        validate_validity_period(current_time, claims.timing.exp, claims.timing.nbf)?;
        StatusList::from_compressed(claims.bits, &claims.lst, claims.aggregation_uri.clone())
    }

    fn verify_signature(
        &self,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
    ) -> Result<()> {
        if verifier.algorithm() != self.algorithm {
            return Err(
                bherror::Error::root(Error::TokenSignatureVerificationFailed)
                    .ctx("COSE signature algorithm does not match the verifier"),
            );
        }
        self.message.verify_signature(&[], |signature, message| {
            if verifier
                .verify(message, signature, public_key)
                .foreign_boxed_err(|| Error::TokenSignatureVerificationFailed)?
            {
                Ok(())
            } else {
                Err(bherror::Error::root(
                    Error::TokenSignatureVerificationFailed,
                ))
            }
        })
    }
}

fn parse_cose_sign1(token: &[u8]) -> Result<CoseSign1> {
    let envelope = Value::from_slice(token).foreign_err(|| Error::TokenParsingFailed)?;
    let message = match envelope {
        Value::Tag(CoseSign1::TAG, message) => *message,
        Value::Tag(CWT_TAG, wrapped) => {
            let Value::Tag(CoseSign1::TAG, message) = *wrapped else {
                return Err(bherror::Error::root(Error::TokenParsingFailed)
                    .ctx("CWT tag must wrap a tagged COSE_Sign1"));
            };
            *message
        }
        message => message,
    };
    CoseSign1::from_cbor_value(message).foreign_err(|| Error::TokenParsingFailed)
}

fn validate_headers(protected: &Header, unprotected: &Header) -> Result<()> {
    // RFC 9596 §2 defines typ (label 16). Token Status List §5.2 requires it in
    // the protected header as either the media type string or its CoAP ID.
    // https://www.rfc-editor.org/rfc/rfc9596.html#section-2
    let valid_type = match header_value(protected, &TYPE_HEADER) {
        Some(Value::Text(typ)) => typ == STATUS_LIST_CWT_MEDIA_TYPE,
        Some(Value::Integer(typ)) => i128::from(*typ) == COAP_CONTENT_FORMAT,
        _ => false,
    };
    if !valid_type || header_value(unprotected, &TYPE_HEADER).is_some() {
        return Err(invalid_header("expected a protected COSE Status List type"));
    }

    // RFC 9052 §3.1 requires the verifier to understand and process each
    // protected critical header. This verifier recognizes alg in that list.
    // https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1
    if !unprotected.crit.is_empty()
        || protected
            .crit
            .iter()
            .any(|label| *label != coset::RegisteredLabel::Assigned(iana::HeaderParameter::Alg))
    {
        return Err(invalid_header("unsupported COSE critical header"));
    }

    // RFC 9052 §3 calls for checking duplicate labels across header buckets.
    // Include both the fields coset recognizes and the labels in Header::rest.
    // https://www.rfc-editor.org/rfc/rfc9052.html#section-3
    let protected = header_map(protected)?;
    let unprotected = header_map(unprotected)?;
    if protected
        .keys()
        .any(|label| unprotected.contains_key(label))
    {
        return Err(invalid_header("COSE header occurs in both header buckets"));
    }
    Ok(())
}

fn signing_algorithm(protected: &Header) -> Result<SigningAlgorithm> {
    match protected.alg {
        Some(Algorithm::Assigned(iana::Algorithm::ES256)) => Ok(SigningAlgorithm::Es256),
        Some(Algorithm::Assigned(iana::Algorithm::ES384)) => Ok(SigningAlgorithm::Es384),
        Some(Algorithm::Assigned(iana::Algorithm::ES512)) => Ok(SigningAlgorithm::Es512),
        Some(Algorithm::Assigned(iana::Algorithm::PS256)) => Ok(SigningAlgorithm::Ps256),
        Some(Algorithm::Assigned(iana::Algorithm::PS384)) => Ok(SigningAlgorithm::Ps384),
        Some(Algorithm::Assigned(iana::Algorithm::PS512)) => Ok(SigningAlgorithm::Ps512),
        _ => Err(invalid_header("missing or unsupported protected algorithm")),
    }
}

fn invalid_header(context: &'static str) -> bherror::Error<Error> {
    bherror::Error::root(Error::InvalidTokenHeader).ctx(context)
}

fn header_value<'a>(header: &'a Header, label: &Label) -> Option<&'a Value> {
    header
        .rest
        .iter()
        .find_map(|(key, value)| (key == label).then_some(value))
}

fn header_map(header: &Header) -> Result<BTreeMap<Label, Value>> {
    let value = header
        .clone()
        .to_cbor_value()
        .foreign_err(|| Error::InvalidTokenHeader)?;
    cbor_map(value)
}

struct CwtClaims {
    iss: Option<String>,
    sub: UriBuf,
    timing: StatusListTokenTiming,
    audience_present: bool,
    bits: StatusBits,
    lst: Vec<u8>,
    aggregation_uri: Option<UriBuf>,
}

/// Parses the claims according to [draft -21 §5.2][1] and [RFC 8392 §3.1][2].
///
/// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.2
/// [2]: https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1
fn parse_claims(payload: &[u8]) -> Result<CwtClaims> {
    let mut claims =
        cbor_map(Value::from_slice(payload).foreign_err(|| Error::InvalidTokenClaims)?)?;
    let iss = claims
        .remove(&claim_label(CwtClaimName::Iss))
        .map(text)
        .transpose()?;
    let sub = required(claims.remove(&claim_label(CwtClaimName::Sub)), "sub").and_then(uri)?;
    let exp = claims
        .remove(&claim_label(CwtClaimName::Exp))
        .map(unsigned)
        .transpose()?;
    let nbf = claims
        .remove(&claim_label(CwtClaimName::Nbf))
        .map(unsigned)
        .transpose()?;
    let iat = required(claims.remove(&claim_label(CwtClaimName::Iat)), "iat").and_then(unsigned)?;
    if claims
        .remove(&claim_label(CwtClaimName::Cti))
        .is_some_and(|id| !id.is_bytes())
    {
        return Err(invalid_claim("cti must be a byte string"));
    }
    let ttl = claims.remove(&TTL_CLAIM).map(unsigned).transpose()?;
    let audience_present = claims.contains_key(&claim_label(CwtClaimName::Aud));

    // Draft -21 §4.3 defines the CBOR map and carries the ZLIB-compressed lst
    // directly as bytes.
    // https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-4.3
    let mut list = cbor_map(required(claims.remove(&STATUS_LIST_CLAIM), "status_list")?)?;
    let bits = required(list.remove(&Label::Text("bits".into())), "bits").and_then(unsigned)?;
    let bits = u8::try_from(bits)
        .ok()
        .and_then(StatusBits::from_u8)
        .ok_or_else(|| invalid_claim("invalid bits"))?;
    let lst = required(list.remove(&Label::Text("lst".into())), "lst")?
        .into_bytes()
        .map_err(|_| invalid_claim("lst must be a byte string"))?;
    let aggregation_uri = list
        .remove(&Label::Text("aggregation_uri".into()))
        .map(uri)
        .transpose()?;
    Ok(CwtClaims {
        iss,
        sub,
        timing: StatusListTokenTiming { iat, nbf, exp, ttl },
        audience_present,
        bits,
        lst,
        aggregation_uri,
    })
}

fn claim_label(name: CwtClaimName) -> Label {
    Label::Int(name.to_i64())
}

fn cbor_map(value: Value) -> Result<BTreeMap<Label, Value>> {
    let entries = value
        .into_map()
        .map_err(|_| invalid_claim("expected a CBOR map"))?;
    let mut map = BTreeMap::new();
    // Value preserves duplicate entries. Reject them before lookup because
    // RFC 8949 §3.1 treats duplicate keys as a CBOR validity error.
    // https://www.rfc-editor.org/rfc/rfc8949.html#section-3.1
    for (label, value) in entries {
        let label = Label::from_cbor_value(label).foreign_err(|| Error::InvalidTokenClaims)?;
        if map.insert(label, value).is_some() {
            return Err(invalid_claim("duplicate CBOR map key"));
        }
    }
    Ok(map)
}

fn invalid_claim(context: &'static str) -> bherror::Error<Error> {
    bherror::Error::root(Error::InvalidTokenClaims).ctx(context)
}

fn required(value: Option<Value>, name: &'static str) -> Result<Value> {
    value.ok_or_else(|| {
        bherror::Error::root(Error::InvalidTokenClaims).ctx(format!("missing {name}"))
    })
}

fn text(value: Value) -> Result<String> {
    value
        .into_text()
        .map_err(|_| invalid_claim("expected a CBOR text string"))
}

fn uri(value: Value) -> Result<UriBuf> {
    text(value)?
        .parse()
        .foreign_err(|| Error::InvalidTokenClaims)
}

fn unsigned(value: Value) -> Result<u64> {
    value
        .as_integer()
        .and_then(|value| u64::try_from(value).ok())
        .ok_or_else(|| invalid_claim("expected a CBOR unsigned integer"))
}

#[cfg(test)]
mod tests {
    use bh_jws_utils::{Es256Signer, Es256Verifier, Signer as _};
    use bhx5chain::Builder;
    use coset::{CoseSign1Builder, HeaderBuilder};

    use super::*;
    use crate::{StatusClaim, StatusListClient, StatusListResponse};

    const URI: &str = "https://example.com/statuslists/1";

    fn claims() -> Vec<(Value, Value)> {
        vec![
            (2.into(), Value::Text(URI.into())),
            (4.into(), 200.into()),
            (6.into(), 100.into()),
            (65534.into(), 300.into()),
            (
                65533.into(),
                Value::Map(vec![
                    (Value::Text("bits".into()), 1.into()),
                    (
                        Value::Text("lst".into()),
                        Value::Bytes(vec![0x78, 0xda, 0xdb, 0xb9, 0x18, 0, 2, 0x17, 1, 0x5d]),
                    ),
                ]),
            ),
        ]
    }

    fn token(
        signer: &Es256Signer,
        claims: Vec<(Value, Value)>,
        protected_type: Option<Value>,
        unprotected_type: Option<Value>,
    ) -> CoseSign1 {
        let mut protected = HeaderBuilder::new().algorithm(iana::Algorithm::ES256);
        let mut unprotected = HeaderBuilder::new().key_id(b"12".to_vec());
        if let Some(typ) = protected_type {
            protected = protected.value(16, typ);
        }
        if let Some(typ) = unprotected_type {
            unprotected = unprotected.value(16, typ);
        }
        CoseSign1Builder::new()
            .protected(protected.build())
            .unprotected(unprotected.build())
            .payload(Value::Map(claims).to_vec().unwrap())
            .create_signature(&[], |message| signer.sign(message).unwrap())
            .build()
    }

    #[test]
    fn fetches_signed_cwt_with_timing_claims() {
        struct Client(Vec<u8>);

        impl StatusListClient for Client {
            type Err = bherror::Error<Error>;

            async fn get_status(&self, uri: &UriBuf) -> Result<StatusListResponse> {
                assert_eq!(uri.as_str(), URI);
                Ok(StatusListResponse::Cwt(self.0.clone()))
            }
        }

        let signer = Es256Signer::generate("12".into()).unwrap();
        let key = signer.public_jwk().unwrap();
        let reference = StatusClaim::new(URI.parse().unwrap(), 0);
        let typ = Value::Text(STATUS_LIST_CWT_MEDIA_TYPE.into());
        let mut claims = claims();
        claims.push((5.into(), 101.into()));
        let encoded = token(&signer, claims, Some(typ), None)
            .to_tagged_vec()
            .unwrap();
        let parsed = tokio_test::block_on(reference.fetch(&Client(encoded))).unwrap();

        assert_eq!(
            parsed
                .verify(&reference, 101, &Es256Verifier, &key)
                .unwrap(),
            1
        );
        assert_eq!(
            parsed.timing(),
            StatusListTokenTiming {
                iat: 100,
                nbf: Some(101),
                exp: Some(200),
                ttl: Some(300),
            }
        );
        let error = tokio_test::block_on(reference.fetch(&Client(vec![])))
            .err()
            .unwrap();
        assert!(matches!(error.error, Error::TokenParsingFailed));
    }

    #[test]
    fn verifies_signed_cwt_for_both_protected_types() {
        let signer = Es256Signer::generate("12".into()).unwrap();
        let key = signer.public_jwk().unwrap();
        let uri = URI.parse::<UriBuf>().unwrap();
        for typ in [
            Value::Text(STATUS_LIST_CWT_MEDIA_TYPE.into()),
            Value::from(COAP_CONTENT_FORMAT as u16),
        ] {
            let encoded = token(&signer, claims(), Some(typ), None)
                .to_tagged_vec()
                .unwrap();
            let token = StatusListResponse::Cwt(encoded).parse().unwrap();
            let verify = |index| {
                token.verify(
                    &StatusClaim::new(uri.clone(), index),
                    100,
                    &Es256Verifier,
                    &key,
                )
            };
            assert_eq!(verify(0).unwrap(), 1);
            assert_eq!(verify(1).unwrap(), 0);
            let error = verify(16).unwrap_err();
            assert!(matches!(error.error, Error::IndexOutOfBounds(16, 16)));
        }
    }

    #[test]
    fn verifies_draft_14_cwt_envelopes() {
        let signer = Es256Signer::generate("12".into()).unwrap();
        let key = signer.public_jwk().unwrap();
        let reference = StatusClaim::new(URI.parse().unwrap(), 0);
        let typ = Value::Text(STATUS_LIST_CWT_MEDIA_TYPE.into());
        let signed = token(&signer, claims(), Some(typ), None);
        let untagged = signed.clone().to_vec().unwrap();
        let wrapped = Value::Tag(
            CWT_TAG,
            Box::new(Value::Tag(
                CoseSign1::TAG,
                Box::new(signed.to_cbor_value().unwrap()),
            )),
        )
        .to_vec()
        .unwrap();

        for encoded in [untagged, wrapped] {
            let status = StatusListResponse::Cwt(encoded)
                .parse()
                .unwrap()
                .verify(&reference, 100, &Es256Verifier, &key)
                .unwrap();
            assert_eq!(status, 1);
        }
    }

    #[test]
    fn authorizes_the_protected_cwt_signing_chain() {
        let signer = Es256Signer::generate("12".into()).unwrap();
        let chain = Builder::dummy()
            .generate_x5chain(&signer.public_key_pem().unwrap(), None)
            .unwrap();
        let certificates = chain.as_bytes().unwrap();
        let reference = StatusClaim::new(URI.parse().unwrap(), 0);
        let typ = Value::Text(STATUS_LIST_CWT_MEDIA_TYPE.into());
        let mut message = token(&signer, claims(), Some(typ), None);
        message.protected.header.rest.push((
            X5CHAIN_HEADER,
            Value::Array(certificates.into_iter().map(Value::Bytes).collect()),
        ));
        message.signature = signer.sign(&message.tbs_data(&[])).unwrap();
        let token = StatusListResponse::Cwt(message.clone().to_tagged_vec().unwrap())
            .parse()
            .unwrap();
        let status = token
            .verify_with_certificate(
                &reference,
                100,
                &Es256Verifier,
                |presented_chain| -> Result<()> {
                    assert_eq!(presented_chain, &chain);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(status, 1);

        message
            .unprotected
            .rest
            .push(message.protected.header.rest.pop().unwrap());
        message.signature = signer.sign(&message.tbs_data(&[])).unwrap();
        let error = StatusListResponse::Cwt(message.to_tagged_vec().unwrap())
            .parse()
            .unwrap()
            .verify_with_certificate(&reference, 100, &Es256Verifier, |_| -> Result<()> {
                panic!("an unprotected certificate must not reach the policy")
            })
            .unwrap_err();
        assert!(matches!(error.error, Error::InvalidSignerCertificate));
    }

    #[test]
    fn rejects_invalid_cwt_envelopes_and_signatures() {
        let signer = Es256Signer::generate("12".into()).unwrap();
        let key = signer.public_jwk().unwrap();
        let reference = StatusClaim::new(URI.parse().unwrap(), 0);
        let typ = Value::Text(STATUS_LIST_CWT_MEDIA_TYPE.into());
        let signed = token(&signer, claims(), Some(typ.clone()), None);
        let wrong_tag = Value::Tag(17, Box::new(signed.clone().to_cbor_value().unwrap()))
            .to_vec()
            .unwrap();
        let cwt_tag_without_sign1_tag =
            Value::Tag(CWT_TAG, Box::new(signed.clone().to_cbor_value().unwrap()))
                .to_vec()
                .unwrap();
        let unprotected_type = token(&signer, claims(), None, Some(typ.clone()))
            .to_tagged_vec()
            .unwrap();
        let duplicate_type = token(&signer, claims(), Some(typ.clone()), Some(typ))
            .to_tagged_vec()
            .unwrap();
        for invalid in [
            wrong_tag,
            cwt_tag_without_sign1_tag,
            unprotected_type,
            duplicate_type,
        ] {
            assert!(CwtStatusListToken::parse(&invalid).is_err());
        }

        let mut tampered = signed.to_tagged_vec().unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        let error = StatusListResponse::Cwt(tampered)
            .parse()
            .unwrap()
            .verify(&reference, 100, &Es256Verifier, &key)
            .unwrap_err();
        assert!(matches!(
            error.error,
            Error::TokenSignatureVerificationFailed
        ));
    }

    #[test]
    fn rejects_invalid_signed_cwt_claims() {
        let signer = Es256Signer::generate("12".into()).unwrap();
        let key = signer.public_jwk().unwrap();
        let uri = URI.parse::<UriBuf>().unwrap();
        let verify = |claims, now, uri: &Uri| {
            let token = token(
                &signer,
                claims,
                Some(Value::Text(STATUS_LIST_CWT_MEDIA_TYPE.into())),
                None,
            );
            StatusListResponse::Cwt(token.to_tagged_vec().unwrap())
                .parse()?
                .verify(
                    &StatusClaim::new(uri.to_owned(), 0),
                    now,
                    &Es256Verifier,
                    &key,
                )
        };

        let error = verify(claims(), 200, &uri).unwrap_err();
        assert!(matches!(error.error, Error::TokenExpired(200, 200)));
        let other_uri = "https://example.com/statuslists/2"
            .parse::<UriBuf>()
            .unwrap();
        let error = verify(claims(), 100, &other_uri).unwrap_err();
        assert!(matches!(error.error, Error::InvalidTokenSub(_, _)));

        let mut not_yet_valid = claims();
        not_yet_valid.push((5.into(), 110.into()));
        let error = verify(not_yet_valid, 100, &uri).unwrap_err();
        assert!(matches!(error.error, Error::TokenNotYetValid));

        for name in [2, 6, 65533] {
            let mut missing = claims();
            missing.retain(|(key, _)| key != &Value::from(name));
            assert!(verify(missing, 100, &uri).is_err(), "missing claim {name}");
        }
        for name in [4, 5, 6] {
            for value in [Value::from(-1), Value::Float(100.25), Value::Float(100.0)] {
                let mut invalid = claims();
                let key = Value::from(name);
                invalid.retain(|(claim, _)| claim != &key);
                invalid.push((key, value));
                let error = verify(invalid, 100, &uri).unwrap_err();
                assert!(matches!(error.error, Error::InvalidTokenClaims));
            }
        }
        let mut duplicate = claims();
        duplicate.push((6.into(), 101.into()));
        assert!(verify(duplicate, 100, &uri).is_err());
        let mut zero_ttl = claims();
        zero_ttl
            .iter_mut()
            .find(|(key, _)| key == &Value::from(65534))
            .unwrap()
            .1 = 0.into();
        assert!(verify(zero_ttl, 100, &uri).is_err());
    }
}
