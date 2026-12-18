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
    collections::{HashMap, HashSet},
    hash::Hash,
};

use bh_jws_utils::{openssl_ec_pub_key_to_jwk, Es256Verifier, SignatureVerifier as _};
use bh_status_list::UriBuf;
use bherror::traits::{ForeignBoxed as _, ForeignError as _, PropagateError as _};
use ciborium::Value;
use coset::{
    iana::{Algorithm, HeaderParameter},
    AsCborValue as _, CoseSign1, Header, ProtectedHeader, TaggedCborSerializable as _,
};
use der::{
    asn1::{AnyRef, BitStringRef, ObjectIdentifier, OctetStringRef},
    Decode as _, Reader as _, Tag, TagNumber, Tagged as _,
};
use openssl::{
    nid::Nid,
    x509::{X509VerifyResult, X509},
};

use super::{IdentifierList, IdentifierListStatus, IDENTIFIER_LIST_MEDIA_TYPE};
use crate::{MdocError, Result};

// RFC 8392 §6 assigns the outer CWT tag.
const CWT_TAG: u64 = 61;
// The protected COSE `typ` header identifies the type of the entire token.
// RFC 9596 §§2 and 4. https://www.rfc-editor.org/rfc/rfc9596.html#section-2
const CWT_TYPE: CborLabel = CborLabel::Int(16);
const X5CHAIN: CborLabel = CborLabel::Int(HeaderParameter::X5Chain as i64);
const ISSUER: CborLabel = CborLabel::Int(1);
const SUBJECT: CborLabel = CborLabel::Int(2);
const AUDIENCE: CborLabel = CborLabel::Int(3);
const EXPIRATION: CborLabel = CborLabel::Int(4);
const NOT_BEFORE: CborLabel = CborLabel::Int(5);
const ISSUED_AT: CborLabel = CborLabel::Int(6);
const TOKEN_ID: CborLabel = CborLabel::Int(7);
// ISO/IEC DIS 18013-5:2026 §12.3.6.4 assigns this label to the IdentifierList claim.
const IDENTIFIER_LIST: CborLabel = CborLabel::Int(65530);
const STATUS_LIST: CborLabel = CborLabel::Int(65533);
const TTL: CborLabel = CborLabel::Int(65534);

/// An identifier-list token parsed from a binary CWT.
///
/// ISO/IEC DIS 18013-5:2026 §12.3.6.3 defines the signed CWT requirements.
/// Section 12.3.6.4 defines the `IdentifierList` claim.
///
/// Verify it against the mdoc reference before relying on its contents.
pub struct ParsedIdentifierListToken {
    token: CoseSign1,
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
    /// requirements and the list claim. This verifier supports ES256 with P-256,
    /// as used by the OpenID4VP HAIP identifier-list conformance test.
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
        let (token, chain) = parse_token(bytes)?;
        let payload = token
            .payload
            .as_deref()
            .expect("parse_token requires a payload");
        let claims = Claims::parse(payload)?;
        Ok(Self {
            token,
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

    /// Verifies the token signature and claims and checks revocation.
    /// The signer is checked against the certificate selected by [`IdentifierList`]
    /// when available. Without issuer trust and without such a certificate,
    /// the signing key comes solely from the token's protected `x5chain`.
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
        reference: &IdentifierList,
        current_time: u64,
    ) -> Result<IdentifierListStatus> {
        let chain = parse_chain(&self.chain, reference.trust_point()?)?;
        check_signing_usage(chain.leaf_certificate())?;
        let key = chain
            .leaf_certificate_key()
            .with_err(|| MdocError::IdentifierList)?;
        let ec_key = key.ec_key().foreign_err(|| MdocError::IdentifierList)?;
        if ec_key.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
            return Err(invalid("Identifier list signer must use P-256"));
        }
        let jwk =
            openssl_ec_pub_key_to_jwk(&ec_key, None).with_err(|| MdocError::IdentifierList)?;

        // COSE ES256 uses the same fixed-width R and S encoding as JWS. RFC 9053 §2.1.
        // https://www.rfc-editor.org/rfc/rfc9053.html#section-2.1
        self.token.verify_signature(&[], |signature, data| {
            if Es256Verifier
                .verify(data, signature, &jwk)
                .foreign_boxed_err(|| MdocError::IdentifierList)?
            {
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
    identifiers: HashSet<Vec<u8>>,
}

fn parse_token(bytes: &[u8]) -> Result<(CoseSign1, Value)> {
    let value = match decode(bytes)? {
        Value::Tag(CWT_TAG, cwt) => match *cwt {
            Value::Tag(CoseSign1::TAG, sign1) => *sign1,
            _ => return Err(invalid("A tagged CWT must wrap a tagged COSE_Sign1")),
        },
        Value::Tag(CoseSign1::TAG, sign1) => *sign1,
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

    if header.alg != Some(coset::Algorithm::Assigned(Algorithm::ES256)) {
        return Err(invalid("Expected ES256 in the protected header"));
    }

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
    Ok((token, chain))
}

fn cose_header(headers: HashMap<CborLabel, Value>) -> Result<Header> {
    let entries = headers
        .into_iter()
        .map(|(label, value)| (label.into_value(), value))
        .collect();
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

fn parse_chain(value: &Value, trust_point: Option<&X509>) -> Result<bhx5chain::X5Chain> {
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

    // Only possible with issuer trust disabled. X5Chain still checks the
    // signatures between supplied certificates. A failed check against an
    // available trust point must never fall back to this path.
    let Some(trust_point) = trust_point else {
        return bhx5chain::X5Chain::new(certificates).with_err(|| MdocError::IdentifierList);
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

    fn verify(&self, reference: &IdentifierList, now: u64) -> Result<()> {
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

fn parse_identifiers(list: Value) -> Result<HashSet<Vec<u8>>> {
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

    let mut identifiers = HashSet::new();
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
        let mut keys = HashSet::new();
        for (key, _) in entries {
            if !keys.insert(CborLabel::parse(key)?) {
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

// coset::Label supports integer and text keys but does not implement Hash.
#[derive(PartialEq, Eq, Hash)]
enum CborLabel {
    Int(i64),
    Text(String),
}

impl CborLabel {
    fn parse(value: Value) -> Result<Self> {
        let label =
            coset::Label::from_cbor_value(value).foreign_err(|| MdocError::IdentifierList)?;
        Ok(match label {
            coset::Label::Int(number) => Self::Int(number),
            coset::Label::Text(text) => Self::Text(text),
        })
    }

    fn into_value(self) -> Value {
        match self {
            Self::Int(number) => number.into(),
            Self::Text(text) => text.into(),
        }
    }
}

fn label_map(value: Value) -> Result<HashMap<CborLabel, Value>> {
    unique_map(value, CborLabel::parse)
}

fn unique_map<K: Eq + Hash>(
    value: Value,
    parse_key: impl Fn(Value) -> Result<K>,
) -> Result<HashMap<K, Value>> {
    let entries = value
        .into_map()
        .map_err(|_| invalid("Expected a CBOR map"))?;
    // Reject duplicate keys before converting the CBOR map. RFC 8949 §5.6.
    // https://www.rfc-editor.org/rfc/rfc8949.html#section-5.6
    let mut map = HashMap::new();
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
