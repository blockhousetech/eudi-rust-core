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

//! Module defining the interface for a Status List client.

use std::future::Future;

use bh_jws_utils::{public_jwk_from_x5chain_leaf, JwkPublic, SignatureVerifier, SigningAlgorithm};
use bherror::{traits::PropagateError as _, BhError};
use bhx5chain::X5Chain;

use crate::{cwt::CwtStatusListToken, jwt::JwtStatusListToken, Error, StatusClaim, UriBuf};

/// The media type for a JWT Status List Token.
pub const STATUS_LIST_JWT_MEDIA_TYPE: &str = "application/statuslist+jwt";

/// The media type for a CWT Status List Token.
pub const STATUS_LIST_CWT_MEDIA_TYPE: &str = "application/statuslist+cwt";

/// A fetched Status List Token, before signature verification.
///
/// An HTTP client selects the variant based on the response's `Content-Type`
/// as specified in [Token Status List draft -21 §8.2][1].
///
/// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.2
pub enum StatusListResponse {
    /// JWT Status List Token in JWS compact serialization.
    Jwt(String),
    /// Signed CWT Status List Token as binary `COSE_Sign1`.
    ///
    /// Accepts tag 18, untagged `COSE_Sign1`, and tag 61 wrapping tag 18.
    /// For signed tokens, [draft -21] specifies tag 18 without an outer tag.
    ///
    /// [draft -21]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.2
    Cwt(Vec<u8>),
}

/// Certificate information passed to the signer authorization callback.
///
/// The certificates are untrusted when the callback receives them.
pub struct SignerCertificate<'a> {
    /// The parsed certificate chain, which may omit a trailing self-signed root.
    pub chain: &'a X5Chain,
    /// The public key extracted from the leaf certificate.
    pub leaf_key: &'a JwkPublic,
    /// The DER certificates in the order they were presented in the token.
    pub der_certificates: &'a [Vec<u8>],
}

impl StatusListResponse {
    /// Verifies either token format with an authorized key and returns the
    /// credential's raw status code.
    ///
    /// Supply the status reference from the verified credential and Unix time
    /// in seconds. The token's subject must match the credential's list URI
    /// exactly, including when fetching followed a redirect.
    ///
    /// The signature and applicable claims are checked before the list is
    /// decompressed. The issuer claim is optional. Tokens carrying an audience
    /// claim are rejected because this API has no expected audience.
    /// The verifier checks `exp` and `nbf` when present. It requires a numeric
    /// `iat` and a positive integer for any `ttl` claim. The application handles
    /// freshness and caching.
    pub fn verify(
        &self,
        reference: &StatusClaim,
        current_time: u64,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
    ) -> crate::Result<u8> {
        ParsedStatusListToken::parse(self)?.verify(reference, current_time, verifier, public_key)
    }

    /// Verifies either token format using its embedded signing certificate
    /// and returns the credential's raw status code.
    ///
    /// The crate decodes JWT `x5c` or protected COSE `x5chain` and extracts
    /// the leaf's public key. Certificate key extraction currently supports ES256.
    /// Before token signature verification, the callback receives a
    /// [`SignerCertificate`]. It must establish trust and authorize the leaf
    /// key for the credential's list.
    ///
    /// After authorization, the same verification rules as [`Self::verify`]
    /// apply. A status code of zero denotes valid status.
    pub fn verify_with_certificate<E: BhError>(
        &self,
        reference: &StatusClaim,
        current_time: u64,
        verifier: &(impl SignatureVerifier + ?Sized),
        authorize_signer: impl FnOnce(SignerCertificate<'_>) -> bherror::Result<(), E>,
    ) -> crate::Result<u8> {
        let token = ParsedStatusListToken::parse(self)?;
        let algorithm = token.algorithm();
        if algorithm != verifier.algorithm() {
            return Err(
                bherror::Error::root(Error::TokenSignatureVerificationFailed)
                    .ctx("Status List Token algorithm does not match the verifier"),
            );
        }

        let certificates = token.certificates()?;
        let chain =
            X5Chain::from_raw_bytes(&certificates).with_err(|| Error::InvalidSignerCertificate)?;
        let key = public_jwk_from_x5chain_leaf(&chain, &algorithm, None)
            .with_err(|| Error::InvalidSignerCertificate)?;
        authorize_signer(SignerCertificate {
            chain: &chain,
            leaf_key: &key,
            der_certificates: &certificates,
        })
        .with_err(|| Error::UnauthorizedSigner)?;
        token.verify(reference, current_time, verifier, &key)
    }
}

/// Trait that defines the interface for a Status List client.
pub trait StatusListClient {
    /// The error type returned by the client.
    type Err;

    /// Fetches a Status List from the given URI.
    ///
    /// For HTTP, advertise the accepted formats with
    /// [`STATUS_LIST_JWT_MEDIA_TYPE`] and [`STATUS_LIST_CWT_MEDIA_TYPE`].
    /// Check the response status and content type before returning the
    /// corresponding variant, and apply the verifier's URI and redirect policy.
    fn get_status(
        &self,
        uri: &UriBuf,
    ) -> impl Future<Output = Result<StatusListResponse, Self::Err>>;
}

enum ParsedStatusListToken<'a> {
    Jwt(JwtStatusListToken<'a>),
    Cwt(CwtStatusListToken),
}

impl<'a> ParsedStatusListToken<'a> {
    fn parse(response: &'a StatusListResponse) -> crate::Result<Self> {
        match response {
            StatusListResponse::Jwt(token) => JwtStatusListToken::parse(token).map(Self::Jwt),
            StatusListResponse::Cwt(token) => CwtStatusListToken::parse(token).map(Self::Cwt),
        }
    }

    fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Jwt(token) => token.algorithm(),
            Self::Cwt(token) => token.algorithm(),
        }
    }

    fn certificates(&self) -> crate::Result<Vec<Vec<u8>>> {
        match self {
            Self::Jwt(token) => token.certificates(),
            Self::Cwt(token) => token.certificates(),
        }
    }

    fn verify(
        self,
        reference: &StatusClaim,
        current_time: u64,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
    ) -> crate::Result<u8> {
        let uri = reference.uri();
        let list = match self {
            Self::Jwt(token) => token.verify(verifier, public_key, current_time, uri),
            Self::Cwt(token) => token.verify(verifier, public_key, current_time, uri),
        }?;
        list.status_at(reference.idx())
    }
}
