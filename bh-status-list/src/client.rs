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

/// A Status List Token as returned by the transport.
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

/// A Status List Token parsed from a JWT in compact JWS format or a CWT in
/// `COSE_Sign1` format.
///
/// Verify the token with [`Self::verify`] or [`Self::verify_with_certificate`]
/// before relying on its claims.
pub struct ParsedStatusListToken(ParsedToken);

enum ParsedToken {
    Jwt(JwtStatusListToken),
    Cwt(CwtStatusListToken),
}

/// Timing claims from a Status List Token.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct StatusListTokenTiming {
    /// The required issue time in whole seconds since the Unix epoch.
    pub iat: u64,
    /// The optional earliest acceptance time in whole seconds since the Unix epoch.
    pub nbf: Option<u64>,
    /// The optional expiration time in whole seconds since the Unix epoch.
    pub exp: Option<u64>,
    /// The optional cache lifetime in seconds.
    pub ttl: Option<u64>,
}

impl StatusListResponse {
    /// Parses the token's header and claims before signature verification.
    ///
    /// JWT lists are decompressed during parsing. CWT lists are decompressed
    /// during verification. Both formats have a 16 MiB decompression limit.
    ///
    /// Timestamp claims must be encoded as unsigned integers in seconds since
    /// the Unix epoch. Use the returned [`ParsedStatusListToken`] to verify the token.
    pub fn parse(self) -> crate::Result<ParsedStatusListToken> {
        let token = match self {
            Self::Jwt(token) => ParsedToken::Jwt(JwtStatusListToken::parse(token)?),
            Self::Cwt(token) => ParsedToken::Cwt(CwtStatusListToken::parse(&token)?),
        };
        Ok(ParsedStatusListToken(token))
    }
}

impl ParsedStatusListToken {
    /// Returns the parsed validity, freshness, and cache timing claims.
    /// Use these values only after successful verification.
    pub fn timing(&self) -> StatusListTokenTiming {
        match &self.0 {
            ParsedToken::Jwt(token) => token.timing(),
            ParsedToken::Cwt(token) => token.timing(),
        }
    }

    /// Verifies either token format with an authorized key and returns the
    /// credential's raw status code.
    ///
    /// Supply the status reference from the verified credential and Unix time
    /// in seconds. Verification checks the signature and claims before
    /// reading the status at the referenced index.
    ///
    /// - The token's subject `sub` “MUST be equal to the `uri` claim”. The
    ///   verifier compares it exactly against the URI in the credential,
    ///   including when fetching followed a redirect. [Draft -21 §8.3, subject][sub]
    /// - When `exp` is present, it “MUST be checked if the Status List Token
    ///   is expired”. The verifier rejects the token at or after `exp`.
    ///   [Draft -21 §8.3, expiration][exp]
    /// - When `nbf` is present, the token “MUST NOT be accepted for processing”
    ///   before that time. [RFC 7519 §4.1.5][jwt-nbf], [RFC 8392 §3.1.5][cwt-nbf]
    /// - The verifier requires `iat` and a positive integer
    ///   for any `ttl` claim. [Draft -21 §5.1, JWT claims][jwt-claims],
    ///   [§5.2, CWT claims][cwt-claims]
    /// - A relying party with a local freshness policy
    ///   “SHOULD check the issued at claim”. The caller applies that policy
    ///   and determines when to refresh its cache using [`Self::timing`].
    ///   [Draft -21 §8.3, freshness][iat], [§8.3, cache refresh][ttl],
    ///   [§13.7, caching guidance][caching]
    /// - The issuer claim is optional. Tokens carrying an audience claim are
    ///   rejected because this API has no expected audience.
    ///
    /// [sub]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.3-3.4.2.1.1
    /// [iat]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.3-3.4.2.2.1
    /// [exp]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.3-3.4.2.3.1
    /// [ttl]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.3-3.4.2.4.1
    /// [caching]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.7
    /// [jwt-claims]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.1
    /// [cwt-claims]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.2
    /// [jwt-nbf]: https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.5
    /// [cwt-nbf]: https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1.5
    pub fn verify(
        &self,
        reference: &StatusClaim,
        current_time: u64,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
    ) -> crate::Result<u8> {
        let uri = reference.uri();
        let index = reference.idx();
        match &self.0 {
            ParsedToken::Jwt(token) => token
                .verify(verifier, public_key, current_time, uri)?
                .status_at(index),
            ParsedToken::Cwt(token) => token
                .verify(verifier, public_key, current_time, uri)?
                .status_at(index),
        }
    }

    /// Verifies either token format using its embedded signing certificate
    /// and returns the credential's raw status code.
    ///
    /// The crate decodes JWT `x5c` or protected COSE `x5chain` and extracts
    /// the leaf's public key. Certificate key extraction currently supports ES256.
    /// Before token signature verification, the callback receives the
    /// untrusted [`X5Chain`]. It must establish trust and authorize the leaf
    /// key for the credential's list. Use
    /// [`X5Chain::verify_against_trusted_roots`] to check the chain against
    /// configured trust anchors.
    ///
    /// After authorization, the same verification rules as [`Self::verify`]
    /// apply. A status code of zero denotes valid status.
    pub fn verify_with_certificate<E: BhError>(
        &self,
        reference: &StatusClaim,
        current_time: u64,
        verifier: &(impl SignatureVerifier + ?Sized),
        authorize_signer: impl FnOnce(&X5Chain) -> bherror::Result<(), E>,
    ) -> crate::Result<u8> {
        let algorithm = self.algorithm();
        if algorithm != verifier.algorithm() {
            return Err(
                bherror::Error::root(Error::TokenSignatureVerificationFailed)
                    .ctx("Status List Token algorithm does not match the verifier"),
            );
        }

        let chain = self.certificate_chain()?;
        let key = public_jwk_from_x5chain_leaf(&chain, &algorithm, None)
            .with_err(|| Error::InvalidSignerCertificate)?;
        authorize_signer(&chain).with_err(|| Error::UnauthorizedSigner)?;
        self.verify(reference, current_time, verifier, &key)
    }

    fn algorithm(&self) -> SigningAlgorithm {
        match &self.0 {
            ParsedToken::Jwt(token) => token.algorithm(),
            ParsedToken::Cwt(token) => token.algorithm(),
        }
    }

    fn certificate_chain(&self) -> crate::Result<X5Chain> {
        match &self.0 {
            ParsedToken::Jwt(token) => token.certificate_chain(),
            ParsedToken::Cwt(token) => token.certificate_chain(),
        }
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
    /// [`StatusClaim::fetch`] parses the returned response.
    fn get_status(
        &self,
        uri: &UriBuf,
    ) -> impl Future<Output = Result<StatusListResponse, Self::Err>>;
}
