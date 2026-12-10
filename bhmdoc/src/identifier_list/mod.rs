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

//! Retrieval and verification of mdoc identifier lists.
//!
//! ISO/IEC DIS 18013-5:2026 is the second-edition draft circulated for the
//! January 2026 ballot. Section 12.3.6 covers Mobile Security Object (MSO)
//! revocation. Sections 12.3.6.2 through 12.3.6.4 define the MSO reference,
//! the signed list token, and the identifier lookup. Annex D.6 provides
//! examples. [ISO catalogue]
//!
//! The ISO draft builds on the CWT format and validation rules of
//! [Token Status List draft -12].
//!
//! Use [`Verifier::verify_identifier_list_references`][crate::Verifier::verify_identifier_list_references]
//! to authenticate a presentation and obtain its list references. Fetch a token with
//! [`VerifiedIdentifierListReference::fetch`] or parse one from your cache with
//! [`ParsedIdentifierListToken::parse`], then verify it for the authenticated reference.
//! [`Verifier::verify_with_identifier_lists`][crate::Verifier::verify_with_identifier_lists]
//! performs the complete check in one call.
//!
//! [ISO catalogue]: https://www.iso.org/standard/91081.html
//! [Token Status List draft -12]: https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html

mod client;
mod token;

use bh_status_list::UriBuf;
use ciborium::Value;
use openssl::x509::X509;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{MdocError, Result};

pub use client::IdentifierListClient;
pub use token::{IdentifierListTokenTiming, ParsedIdentifierListToken};

/// HTTP media type and protected COSE type for identifier-list tokens.
///
/// ISO/IEC DIS 18013-5:2026 §12.3.6.4 defines both values.
pub const IDENTIFIER_LIST_MEDIA_TYPE: &str = "application/identifierlist+cwt";

/// The `IdentifierListInfo` structure defined in ISO/IEC DIS 18013-5:2026 §12.3.6.4.
///
/// It appears under `status.identifier_list` in the Mobile Security Object (MSO)
/// as described in §12.3.6.2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentifierListReference {
    id: ByteString,
    uri: UriBuf,
    #[serde(default, deserialize_with = "optional_claim")]
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate: Option<ByteString>,
}

impl IdentifierListReference {
    /// Returns the byte-string identifier used to look up this MSO in the list.
    ///
    /// ISO/IEC DIS 18013-5:2026 §12.3.6.4 requires a unique identifier per MSO.
    pub fn id(&self) -> &[u8] {
        &self.id.0
    }

    /// Returns the URI signed by the mdoc issuer.
    pub fn uri(&self) -> &UriBuf {
        &self.uri
    }

    /// Returns the DER-encoded list trust point supplied in the MSO, if present.
    ///
    /// ISO/IEC DIS 18013-5:2026 §12.3.6.2 defines how the verifier uses this certificate.
    pub fn certificate(&self) -> Option<&[u8]> {
        self.certificate.as_ref().map(|cert| cert.0.as_slice())
    }
}

/// An identifier-list reference from a verified mdoc presentation.
///
/// Under ISO/IEC DIS 18013-5:2026 §12.3.6.2, the trust point is the certificate
/// carried in the MSO reference or, when absent, the CA that signed the mdoc
/// issuer's certificate. The reference also carries the verifier's client ID.
#[derive(Clone, Debug)]
pub struct VerifiedIdentifierListReference {
    reference: IdentifierListReference,
    trust_point: X509,
    audience: String,
}

impl VerifiedIdentifierListReference {
    pub(crate) fn new(
        reference: IdentifierListReference,
        issuer: Option<X509>,
        audience: &str,
    ) -> Result<Self> {
        let trust_point = match reference.certificate() {
            Some(der) => token::parse_certificate(der)?,
            None => issuer.ok_or_else(|| {
                bherror::Error::root(MdocError::IdentifierList)
                    .ctx("No issuing CA on the validated document signer path")
            })?,
        };
        Ok(Self {
            reference,
            trust_point,
            audience: audience.to_owned(),
        })
    }

    /// Returns the reference from the authenticated MSO.
    pub fn reference(&self) -> &IdentifierListReference {
        &self.reference
    }

    /// Fetches and parses a list token from the URI in the authenticated MSO.
    ///
    /// The URI and list format are defined in ISO/IEC DIS 18013-5:2026 §12.3.6.4.
    /// Call [`ParsedIdentifierListToken::verify_with_certificate`] to check revocation.
    pub async fn fetch(
        &self,
        client: &impl IdentifierListClient,
    ) -> Result<ParsedIdentifierListToken> {
        let bytes = client.get(self.reference.uri()).await?;
        ParsedIdentifierListToken::parse(&bytes)
    }

    /// Fetches and verifies the list, then returns the credential's revocation status.
    ///
    /// ISO/IEC DIS 18013-5:2026 §12.3.6.4 defines revocation by identifier membership.
    /// Supply the current Unix time in seconds.
    pub async fn evaluate(
        &self,
        client: &impl IdentifierListClient,
        current_time: u64,
    ) -> Result<IdentifierListStatus> {
        self.fetch(client)
            .await?
            .verify_with_certificate(self, current_time)
    }
}

/// Revocation status from an identifier-list check.
///
/// ISO/IEC DIS 18013-5:2026 §12.3.6.4 defines the result of looking up an identifier
/// in a verified list. [`Self::NoIdentifierList`] represents an absent reference
/// under §12.3.6.1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentifierListStatus {
    /// A verified list contains the identifier.
    Revoked,
    /// The identifier is absent from the verified list.
    NotRevoked,
    /// The MSO has no identifier-list reference.
    NoIdentifierList,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Value", into = "Value")]
struct ByteString(Vec<u8>);

impl TryFrom<Value> for ByteString {
    type Error = &'static str;

    fn try_from(value: Value) -> std::result::Result<Self, Self::Error> {
        value
            .into_bytes()
            .map(Self)
            .map_err(|_| "expected a CBOR byte string")
    }
}

impl From<ByteString> for Value {
    fn from(bytes: ByteString) -> Self {
        Self::Bytes(bytes.0)
    }
}

/// Deserializes a present map entry as `T` and wraps it in `Some`.
///
/// Pair this with `#[serde(default)]` so an omitted entry becomes `None`.
/// This implements the CDDL `?` occurrence rule for a typed map entry. [RFC 8610 §3.2]
///
/// [RFC 8610 §3.2]: https://www.rfc-editor.org/rfc/rfc8610.html#section-3.2
pub(crate) fn optional_claim<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests;
