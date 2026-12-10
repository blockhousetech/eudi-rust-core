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

use std::collections::{BTreeMap, BTreeSet};

use bh_status_list::UriBuf;
use bherror::traits::{ForeignError as _, PropagateError as _};
use ciborium::Value;
use coset::{
    iana::{Algorithm, HeaderParameter},
    AsCborValue as _, CoseSign1, Header, Label, ProtectedHeader,
};
use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef},
    Decode as _, Reader as _, Tag, TagNumber, Tagged as _,
};
use openssl::{
    bn::BigNum,
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKeyRef, Public},
    sign::Verifier,
    x509::{X509VerifyResult, X509},
};

use super::{IdentifierListStatus, VerifiedIdentifierListReference, IDENTIFIER_LIST_MEDIA_TYPE};
use crate::{MdocError, Result};

// The protected COSE `typ` header identifies the type of the entire token.
// RFC 9596 §§2 and 4. https://www.rfc-editor.org/rfc/rfc9596.html#section-2
const CWT_TYPE: Label = Label::Int(16);
const X5CHAIN: Label = Label::Int(HeaderParameter::X5Chain as i64);
const ISSUER: Label = Label::Int(1);
const SUBJECT: Label = Label::Int(2);
const AUDIENCE: Label = Label::Int(3);
const EXPIRATION: Label = Label::Int(4);
const NOT_BEFORE: Label = Label::Int(5);
const ISSUED_AT: Label = Label::Int(6);
const TOKEN_ID: Label = Label::Int(7);
// ISO/IEC DIS 18013-5:2026 §12.3.6.4 assigns this label to the IdentifierList claim.
const IDENTIFIER_LIST: Label = Label::Int(65530);
const STATUS_LIST: Label = Label::Int(65533);
const TTL: Label = Label::Int(65534);

/// An identifier-list token parsed from a binary CWT.
///
/// ISO/IEC DIS 18013-5:2026 §12.3.6.3 defines the signed CWT requirements.
/// Section 12.3.6.4 defines the `IdentifierList` claim.
///
/// Verify it against an authenticated mdoc reference before relying on its contents.
pub struct ParsedIdentifierListToken {
    token: CoseSign1,
    algorithm: Algorithm,
    chain: Value,
    claims: Claims,
}

/// Timing claims from an identifier-list CWT.
///
/// Timestamps are represented in whole seconds since the Unix epoch.
/// CWT defines `iat`, `nbf`, and `exp`. The Token Status List draft requires
/// `iat` and defines the optional cache lifetime `ttl`. ISO/IEC DIS
/// 18013-5:2026 §12.3.6.3 makes `exp` mandatory for MSO revocation lists.
/// [CWT claims][cwt-claims] · [Token Status List draft §5.2][tsl-claims]
///
/// [cwt-claims]: https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1
/// [tsl-claims]: https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-5.2
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentifierListTokenTiming {
    /// The time the token was issued.
    pub iat: u64,
    /// The earliest time the token may be accepted, if supplied.
    pub nbf: Option<u64>,
    /// The time at which the token expires.
    pub exp: u64,
    /// The maximum time the token may be cached after fetching it, in seconds, if supplied.
    pub ttl: Option<u64>,
}

impl ParsedIdentifierListToken {
    /// Parses the header and claims of a binary `COSE_Sign1` identifier-list token.
    ///
    /// ISO/IEC DIS 18013-5:2026 §§12.3.6.3 and 12.3.6.4 define the envelope
    /// requirements and the list claim.
    ///
    /// The parser requires timestamps encoded as unsigned CBOR integers in
    /// seconds since the Unix epoch, matching the policy in `bh-status-list`.
    /// [Token Status List draft §5.2][tsl-claims] allows additional validation rules.
    ///
    /// RFC 9052 defines tag 18 for `COSE_Sign1` and allows an untagged form
    /// when the application already knows the message type. The ISO profile
    /// supplies that context by requiring `COSE_Sign1`. The parser also accepts
    /// the tag-18 form wrapped in the optional CWT tag 61.
    /// [RFC 9052 §4.2][sign1] · [RFC 8392 §6][cwt-tag] · [RFC 8392 §7.2][cwt-validation]
    ///
    /// [sign1]: https://www.rfc-editor.org/rfc/rfc9052.html#section-4.2
    /// [cwt-tag]: https://www.rfc-editor.org/rfc/rfc8392.html#section-6
    /// [cwt-validation]: https://www.rfc-editor.org/rfc/rfc8392.html#section-7.2
    /// [tsl-claims]: https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-5.2
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (token, algorithm, chain) = parse_token(bytes)?;
        let payload = token
            .payload
            .as_deref()
            .expect("parse_token requires a payload");
        let claims = Claims::parse(payload)?;
        Ok(Self {
            token,
            algorithm,
            chain,
            claims,
        })
    }

    /// Returns the parsed timestamp and cache lifetime claims.
    ///
    /// Use these values only after successful verification.
    pub fn timing(&self) -> IdentifierListTokenTiming {
        self.claims.timing
    }

    /// Verifies the token for a previously authenticated mdoc and checks its revocation status.
    ///
    /// ISO/IEC DIS 18013-5:2026 §12.3.6.2 defines the trust point for the protected
    /// certificate chain. Sections 12.3.6.3 and 12.3.6.4 define the signed token
    /// and the revocation lookup. The certificate chain is encoded as `x5chain`.
    /// [RFC 9360 §2][x5chain]
    ///
    /// Verification checks the signature, compares the CWT subject exactly
    /// against the URI in the MSO, and checks any audience claim and the
    /// validity period at the supplied Unix time in seconds.
    /// Use [`Self::timing`] to apply additional freshness and cache policies.
    /// [RFC 8392 §3.1][cwt-claims] · [Token Status List draft §8.3][tsl-validation]
    ///
    /// [x5chain]: https://www.rfc-editor.org/rfc/rfc9360.html#section-2
    /// [cwt-claims]: https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1
    /// [tsl-validation]: https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-8.3
    pub fn verify_with_certificate(
        &self,
        reference: &VerifiedIdentifierListReference,
        current_time: u64,
    ) -> Result<IdentifierListStatus> {
        let chain = parse_chain(&self.chain, &reference.trust_point)?;
        check_signing_usage(chain.leaf_certificate())?;
        let key = chain
            .leaf_certificate_key()
            .with_err(|| MdocError::IdentifierList)?;
        self.token.verify_signature(&[], |signature, data| {
            if verify_signature(self.algorithm, &key, signature, data)? {
                Ok(())
            } else {
                Err(invalid("Invalid COSE signature"))
            }
        })?;

        self.claims.verify(reference, current_time)?;
        let revoked = self.claims.identifiers.contains(reference.reference().id());
        Ok(if revoked {
            IdentifierListStatus::Revoked
        } else {
            IdentifierListStatus::NotRevoked
        })
    }
}

struct Claims {
    subject: String,
    audiences: Option<Vec<String>>,
    timing: IdentifierListTokenTiming,
    identifiers: BTreeSet<Vec<u8>>,
}

fn parse_token(bytes: &[u8]) -> Result<(CoseSign1, Algorithm, Value)> {
    let value = match decode(bytes)? {
        Value::Tag(61, cwt) => match *cwt {
            Value::Tag(18, sign1) => *sign1,
            _ => return Err(invalid("A tagged CWT must wrap a tagged COSE_Sign1")),
        },
        Value::Tag(18, sign1) => *sign1,
        value => value,
    };
    let envelope: [Value; 4] = value
        .into_array()
        .ok()
        .and_then(|array| array.try_into().ok())
        .ok_or_else(|| invalid("Expected a COSE_Sign1 envelope"))?;
    let [Value::Bytes(protected), unprotected, Value::Bytes(payload), Value::Bytes(signature)] =
        envelope
    else {
        return Err(invalid("Invalid COSE_Sign1 envelope or missing payload"));
    };

    // RFC 9052 §3 covers unique header labels across the header buckets.
    // https://www.rfc-editor.org/rfc/rfc9052.html#section-3
    let mut headers = label_map(decode(&protected)?)?;
    let unprotected = label_map(unprotected)?;
    if unprotected.keys().any(|key| headers.contains_key(key)) {
        return Err(invalid("Duplicate header labels across header buckets"));
    }

    let Some(Value::Text(media_type)) = headers.remove(&CWT_TYPE) else {
        return Err(invalid("Missing text type in protected header label 16"));
    };
    if media_type != IDENTIFIER_LIST_MEDIA_TYPE {
        return Err(invalid("Unexpected protected identifier-list type"));
    }
    let chain = headers
        .remove(&X5CHAIN)
        .ok_or_else(|| invalid("Missing x5chain in the protected header"))?;

    let header = cose_header(headers)?;
    let unprotected = cose_header(unprotected)?;
    // RFC 9052 §3.1 requires critical labels to be protected and understood.
    // Match bh-status-list by supporting only `alg` as a critical header.
    // https://www.rfc-editor.org/rfc/rfc9052.html#section-3.1
    if !unprotected.crit.is_empty()
        || header
            .crit
            .iter()
            .any(|label| *label != coset::RegisteredLabel::Assigned(HeaderParameter::Alg))
    {
        return Err(invalid("Unsupported COSE critical header"));
    }

    let Some(coset::Algorithm::Assigned(
        algorithm @ (Algorithm::ES256 | Algorithm::ES384 | Algorithm::ES512 | Algorithm::EdDSA),
    )) = header.alg
    else {
        return Err(invalid(
            "Missing or unsupported protected signature algorithm",
        ));
    };

    let token = CoseSign1 {
        protected: ProtectedHeader {
            // Signature1 covers the received protected bytes. RFC 9052 §4.4.
            // https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4
            original_data: Some(protected),
            header,
        },
        unprotected,
        payload: Some(payload),
        signature,
    };
    Ok((token, algorithm, chain))
}

fn cose_header(headers: BTreeMap<Label, Value>) -> Result<Header> {
    let entries = headers
        .into_iter()
        .map(|(label, value)| {
            label
                .to_cbor_value()
                .map(|key| (key, value))
                .foreign_err(|| MdocError::IdentifierList)
        })
        .collect::<Result<_>>()?;
    Header::from_cbor_value(Value::Map(entries)).foreign_err(|| MdocError::IdentifierList)
}

pub(super) fn parse_certificate(bytes: &[u8]) -> Result<X509> {
    let certificate = X509::from_der(bytes).foreign_err(|| MdocError::IdentifierList)?;
    if certificate
        .to_der()
        .foreign_err(|| MdocError::IdentifierList)?
        != bytes
    {
        return Err(invalid("Expected a single DER-encoded certificate"));
    }
    Ok(certificate)
}

fn parse_chain(value: &Value, trust_point: &X509) -> Result<bhx5chain::X5Chain> {
    // x5chain carries one DER certificate or a leaf-first array. RFC 9360 §2.
    // https://www.rfc-editor.org/rfc/rfc9360.html#section-2
    let certificates = match value {
        Value::Bytes(bytes) => vec![parse_certificate(bytes)?],
        Value::Array(values) if values.len() >= 2 => values
            .iter()
            .map(|value| {
                value
                    .as_bytes()
                    .ok_or_else(|| invalid("x5chain entries must be DER byte strings"))
                    .and_then(|bytes| parse_certificate(bytes))
            })
            .collect::<Result<Vec<_>>>()?,
        _ => return Err(invalid("Invalid x5chain encoding")),
    };

    // ISO/IEC DIS 18013-5:2026 §12.3.6.2 requires the trust point to sign the last
    // certificate as supplied. X5Chain::new can omit a trailing self-signed root.
    let top = certificates.last().expect("nonempty certificate list");
    let anchor_key = trust_point
        .public_key()
        .foreign_err(|| MdocError::IdentifierList)?;
    if trust_point.issued(top) != X509VerifyResult::OK
        || !top
            .verify(&anchor_key)
            .foreign_err(|| MdocError::IdentifierList)?
    {
        return Err(invalid(
            "The trust point did not sign the last certificate in x5chain",
        ));
    }

    let chain = bhx5chain::X5Chain::new(certificates).with_err(|| MdocError::IdentifierList)?;
    chain
        .verify_against_trust_point(trust_point)
        .with_err(|| MdocError::IdentifierList)?;
    Ok(chain)
}

fn check_signing_usage(certificate: &X509) -> Result<()> {
    // Key Usage and Extended Key Usage are defined in RFC 5280 §§4.2.1.3 and 4.2.1.12.
    // https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.3
    const KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
    const EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
    const ANY_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
    // ISO/IEC DIS 18013-5:2026 §12.3.6.3 allows the OAuth status-signing EKU.
    // IANA assigns id-kp-oauthStatusSigning value 45 under id-kp.
    // https://www.iana.org/assignments/smi-numbers/smi-numbers.xhtml#smi-numbers-1.3.6.1.5.5.7.3
    const STATUS_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.45");
    const EXTENSIONS: Tag = Tag::ContextSpecific {
        constructed: true,
        number: TagNumber::N3,
    };

    let der = certificate
        .to_der()
        .foreign_err(|| MdocError::IdentifierList)?;
    let allowed = (|| {
        let certificate = AnyRef::from_der(&der)?;
        let mut certificate = der::SliceReader::new(certificate.value())?;
        let tbs = certificate.decode::<AnyRef<'_>>()?;
        let mut tbs = der::SliceReader::new(tbs.value())?;
        while !tbs.is_finished() {
            let field = tbs.decode::<AnyRef<'_>>()?;
            if field.tag() != EXTENSIONS {
                continue;
            }
            return AnyRef::from_der(field.value())?.sequence(|extensions| {
                while !extensions.is_finished() {
                    let (oid, bytes) =
                        extensions.decode::<AnyRef<'_>>()?.sequence(|extension| {
                            let oid: ObjectIdentifier = extension.decode()?;
                            let _critical: Option<bool> = extension.decode()?;
                            let bytes: OctetStringRef<'_> = extension.decode()?;
                            Ok((oid, bytes.as_bytes()))
                        })?;
                    match oid {
                        KEY_USAGE
                            if !BitStringRef::from_der(bytes)?
                                .bits()
                                .next()
                                .unwrap_or(false) =>
                        {
                            return Ok(false);
                        }
                        EXTENDED_KEY_USAGE => {
                            let purposes = Vec::<ObjectIdentifier>::from_der(bytes)?;
                            if !purposes.contains(&STATUS_SIGNING)
                                && !purposes.contains(&ANY_EXTENDED_KEY_USAGE)
                            {
                                return Ok(false);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(true)
            });
        }
        Ok(true)
    })()
    .foreign_err(|| MdocError::IdentifierList)?;
    if !allowed {
        return Err(invalid(
            "List signer certificate is restricted to other key usages",
        ));
    }
    Ok(())
}

fn verify_signature(
    algorithm: Algorithm,
    key: &PKeyRef<Public>,
    signature: &[u8],
    data: &[u8],
) -> Result<bool> {
    // ISO/IEC DIS 18013-5:2026 §12.3.6.3 specifies the permitted algorithm and curve pairs.
    if algorithm == Algorithm::EdDSA {
        if !matches!(key.id(), Id::ED25519 | Id::ED448) {
            return Err(invalid("Unsupported curve for EdDSA"));
        }
        return Verifier::new_without_digest(key)
            .and_then(|mut verifier| verifier.verify_oneshot(signature, data))
            .foreign_err(|| MdocError::IdentifierList);
    }

    let ec_key = key.ec_key().foreign_err(|| MdocError::IdentifierList)?;
    let (digest, width) = match (algorithm, ec_key.group().curve_name()) {
        (Algorithm::ES256, Some(Nid::X9_62_PRIME256V1 | Nid::BRAINPOOL_P256R1)) => {
            (MessageDigest::sha256(), 32)
        }
        (Algorithm::ES384, Some(Nid::BRAINPOOL_P320R1)) => (MessageDigest::sha384(), 40),
        (Algorithm::ES384, Some(Nid::SECP384R1 | Nid::BRAINPOOL_P384R1)) => {
            (MessageDigest::sha384(), 48)
        }
        (Algorithm::ES512, Some(Nid::BRAINPOOL_P512R1)) => (MessageDigest::sha512(), 64),
        (Algorithm::ES512, Some(Nid::SECP521R1)) => (MessageDigest::sha512(), 66),
        _ => return Err(invalid("Signature algorithm and EC curve do not match")),
    };

    // COSE concatenates fixed-width ECDSA components. RFC 9053 §2.1.
    // https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1
    if signature.len() != 2 * width {
        return Err(invalid("Invalid COSE ECDSA signature length"));
    }
    let (r, s) = signature.split_at(width);
    let r = BigNum::from_slice(r).foreign_err(|| MdocError::IdentifierList)?;
    let s = BigNum::from_slice(s).foreign_err(|| MdocError::IdentifierList)?;
    let der = EcdsaSig::from_private_components(r, s)
        .and_then(|signature| signature.to_der())
        .foreign_err(|| MdocError::IdentifierList)?;
    Verifier::new(digest, key)
        .and_then(|mut verifier| verifier.verify_oneshot(&der, data))
        .foreign_err(|| MdocError::IdentifierList)
}

impl Claims {
    fn parse(payload: &[u8]) -> Result<Self> {
        let mut claims = label_map(decode(payload)?)?;
        let subject = claims
            .remove(&SUBJECT)
            .and_then(|value| value.into_text().ok())
            .ok_or_else(|| invalid("Missing or invalid CWT subject"))?;
        if claims
            .get(&ISSUER)
            .is_some_and(|issuer| string_or_uri(issuer).is_none())
        {
            return Err(invalid("Invalid CWT issuer"));
        }
        let audiences = claims.get(&AUDIENCE).map(parse_audiences).transpose()?;
        if claims
            .get(&TOKEN_ID)
            .is_some_and(|id| id.as_bytes().is_none())
        {
            return Err(invalid("Invalid CWT token identifier"));
        }
        let timing = IdentifierListTokenTiming {
            iat: parse_timestamp(claims.get(&ISSUED_AT))?,
            exp: parse_timestamp(claims.get(&EXPIRATION))?,
            nbf: claims
                .get(&NOT_BEFORE)
                .map(|value| parse_timestamp(Some(value)))
                .transpose()?,
            ttl: claims.get(&TTL).map(parse_ttl).transpose()?,
        };
        if claims.contains_key(&STATUS_LIST) {
            return Err(invalid("The bit-index status-list claim is forbidden"));
        }
        let list = claims
            .remove(&IDENTIFIER_LIST)
            .ok_or_else(|| invalid("Missing identifier-list claim"))?;
        Ok(Self {
            subject,
            audiences,
            timing,
            identifiers: parse_identifiers(list)?,
        })
    }

    fn verify(&self, reference: &VerifiedIdentifierListReference, now: u64) -> Result<()> {
        if self.subject != reference.reference().uri().as_str() {
            return Err(invalid("CWT subject must equal the URI in the MSO"));
        }
        if self
            .audiences
            .as_ref()
            .is_some_and(|values| !values.contains(&reference.audience))
        {
            return Err(invalid(
                "CWT audience must include the verifier's client ID",
            ));
        }
        if self.timing.exp <= now {
            return Err(invalid("Identifier list has expired"));
        }
        if self.timing.nbf.is_some_and(|nbf| nbf > now) {
            return Err(invalid("Identifier list is not yet valid"));
        }
        Ok(())
    }
}

fn parse_audiences(value: &Value) -> Result<Vec<String>> {
    let values = match value {
        Value::Array(values) => values.as_slice(),
        value => std::slice::from_ref(value),
    };
    values
        .iter()
        .map(|value| {
            string_or_uri(value)
                .map(str::to_owned)
                .ok_or_else(|| invalid("Invalid CWT audience"))
        })
        .collect()
}

fn parse_ttl(value: &Value) -> Result<u64> {
    unsigned(value)
        .filter(|&ttl| ttl > 0)
        .ok_or_else(|| invalid("CWT ttl must be a positive unsigned integer"))
}

fn parse_timestamp(value: Option<&Value>) -> Result<u64> {
    value
        .and_then(unsigned)
        .ok_or_else(|| invalid("CWT timestamp must be an unsigned integer"))
}

fn unsigned(value: &Value) -> Option<u64> {
    u64::try_from(value.as_integer()?).ok()
}

fn parse_identifiers(list: Value) -> Result<BTreeSet<Vec<u8>>> {
    let mut list = unique_map(list, |key| {
        key.into_text()
            .map_err(|_| invalid("Identifier-list field names must be text"))
    })?;
    // ISO/IEC DIS 18013-5:2026 §12.3.6.4 uses the Token Status List aggregation URI.
    // https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-9.2
    if let Some(aggregation_uri) = list.remove("aggregation_uri") {
        aggregation_uri
            .as_text()
            .and_then(|uri| uri.parse::<UriBuf>().ok())
            .ok_or_else(|| invalid("Invalid aggregation_uri"))?;
    }
    let entries = list
        .remove("identifiers")
        .and_then(|value| value.into_map().ok())
        .ok_or_else(|| invalid("Missing or invalid identifiers map"))?;

    let mut identifiers = BTreeSet::new();
    for (id, info) in entries {
        let id = id
            .into_bytes()
            .map_err(|_| invalid("Identifiers must be byte strings"))?;
        if !identifiers.insert(id) {
            return Err(invalid("Duplicate identifier"));
        }
        let entries = info
            .into_map()
            .map_err(|_| invalid("IdentifierInfo must be a map"))?;
        let mut keys = BTreeSet::new();
        for (key, _) in entries {
            let key = Label::from_cbor_value(key).foreign_err(|| MdocError::IdentifierList)?;
            if !keys.insert(key) {
                return Err(invalid("Duplicate IdentifierInfo key"));
            }
        }
    }
    Ok(identifiers)
}

fn string_or_uri(value: &Value) -> Option<&str> {
    let value = value.as_text()?;
    (!value.contains(':') || value.parse::<UriBuf>().is_ok()).then_some(value)
}

fn decode(mut bytes: &[u8]) -> Result<Value> {
    let value = ciborium::from_reader(&mut bytes).foreign_err(|| MdocError::IdentifierList)?;
    if !bytes.is_empty() {
        return Err(invalid("Unexpected data following the CBOR object"));
    }
    Ok(value)
}

fn label_map(value: Value) -> Result<BTreeMap<Label, Value>> {
    unique_map(value, |key| {
        Label::from_cbor_value(key).foreign_err(|| MdocError::IdentifierList)
    })
}

fn unique_map<K: Ord>(
    value: Value,
    parse_key: impl Fn(Value) -> Result<K>,
) -> Result<BTreeMap<K, Value>> {
    let entries = value
        .into_map()
        .map_err(|_| invalid("Expected a CBOR map"))?;
    // Reject duplicate keys before converting the CBOR map. RFC 8949 §5.6.
    // https://www.rfc-editor.org/rfc/rfc8949.html#section-5.6
    let mut map = BTreeMap::new();
    for (key, value) in entries {
        if map.insert(parse_key(key)?, value).is_some() {
            return Err(invalid("Duplicate CBOR map key"));
        }
    }
    Ok(map)
}

fn invalid(message: &'static str) -> bherror::Error<MdocError> {
    bherror::Error::root(MdocError::IdentifierList).ctx(message)
}
