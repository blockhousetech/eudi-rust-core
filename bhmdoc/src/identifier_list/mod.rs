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
//! [`Verifier::verify`][crate::Verifier::verify] returns the optional reference in
//! [`VerifiedClaims::identifier_list`][crate::verifier::VerifiedClaims::identifier_list].
//! Call [`IdentifierList::evaluate`] to fetch and verify the list.
//! To reuse a cached token, call
//! [`ParsedIdentifierListToken::verify_with_certificate`] for each reference.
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

/// An MSO reference with the verifier's client ID and any available list trust point.
///
/// ISO/IEC DIS 18013-5:2026 §12.3.6.2 uses the certificate in the signed MSO
/// or, if absent, the CA that issued the document signer's certificate.
///
/// With issuer trust disabled, the supplied document chain can still establish
/// a signing relationship. If neither certificate is available, only the
/// list's own certificate chain, signature and claims can be checked. An
/// unrelated signer could then produce a list that passes these checks.
#[derive(Clone, Debug, PartialEq)]
pub struct IdentifierList {
    reference: IdentifierListReference,
    trust_point: Option<X509>,
    issuer_authenticated: bool,
    audience: String,
}

impl IdentifierList {
    pub(crate) fn new(
        reference: IdentifierListReference,
        issuer: Option<X509>,
        issuer_authenticated: bool,
        audience: &str,
    ) -> Result<Self> {
        let trust_point = reference
            .certificate()
            .map(token::parse_certificate)
            .transpose()?
            .or(issuer);
        Ok(Self {
            reference,
            trust_point,
            issuer_authenticated,
            audience: audience.to_owned(),
        })
    }

    fn trust_point(&self) -> Result<Option<&X509>> {
        // A directly trusted self-signed leaf also lacks an issuer. Never
        // downgrade that case to signature-only verification.
        if self.issuer_authenticated && self.trust_point.is_none() {
            return Err(bherror::Error::root(MdocError::IdentifierList)
                .ctx("Neither an MSO certificate nor a verified issuing CA is available"));
        }
        Ok(self.trust_point.as_ref())
    }

    /// Returns the reference from the signed MSO.
    pub fn reference(&self) -> &IdentifierListReference {
        &self.reference
    }

    /// Fetches and parses a list token from the URI in the signed MSO.
    ///
    /// The client must enforce its URI policy before fetching, particularly
    /// when the issuer has not been authenticated.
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
    /// Supply the current Unix time in seconds. With issuer trust enabled,
    /// a missing trust point fails before any network request. With trust
    /// disabled, the result can come from an unauthenticated list signer.
    pub async fn evaluate(
        &self,
        client: &impl IdentifierListClient,
        current_time: u64,
    ) -> Result<IdentifierListStatus> {
        self.trust_point()?;
        self.fetch(client)
            .await?
            .verify_with_certificate(self, current_time)
    }
}

/// Revocation status from an identifier-list check.
///
/// ISO/IEC DIS 18013-5:2026 §12.3.6.4 defines the result of looking up an identifier
/// in a list. With issuer trust disabled, this result can come from an
/// unauthenticated signer. See [`IdentifierList`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentifierListStatus {
    /// The checked list contains the identifier.
    Revoked,
    /// The identifier is absent from the checked list.
    NotRevoked,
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
