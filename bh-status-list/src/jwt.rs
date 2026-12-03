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

//! JWT Status List Token issuance and verification.
//!
//! The wire format is defined in [Token Status List draft -21 §5.1][1].
//!
//! [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.1

use base64::{engine::general_purpose::STANDARD, Engine as _};
use bh_jws_utils::{jwt, JwkPublic, JwtSigner, JwtVerifier, SignatureVerifier, SigningAlgorithm};
use bherror::traits::{ForeignBoxed as _, ForeignError as _};
use bhx5chain::JwtX5Chain;
use iref::Uri;
use serde::{
    de::{DeserializeOwned, IgnoredAny},
    Deserialize, Serialize,
};

use crate::{
    status_list::EncodedStatusList,
    token,
    utils::claims::{validate_claims, validate_numeric_dates},
    Error, Result, StatusList, UriBuf,
};

const STATUS_LIST_TOKEN_TYP: &str = "statuslist+jwt";

/// Parsed JWT Status List Token from a fetched response.
pub(crate) struct JwtStatusListToken<'a>(
    jwt::Token<StatusListTokenHeader, JwtClaims, jwt::token::Unverified<'a>>,
);

impl<'a> JwtStatusListToken<'a> {
    /// Parses the compact JWT and checks its protected header.
    pub(crate) fn parse(token: &'a str) -> Result<Self> {
        let token = parse_jwt_token_unverified(token)?;
        token.header().verify()?;
        Ok(Self(token))
    }

    /// The signature algorithm advertised in the protected header.
    pub(crate) fn algorithm(&self) -> SigningAlgorithm {
        self.0.header().alg
    }

    /// Returns the unverified JWT `x5c` certificate bytes in wire order.
    pub(crate) fn certificates(&self) -> Result<Vec<Vec<u8>>> {
        let chain = self.0.header().x5c.clone().ok_or_else(|| {
            bherror::Error::root(Error::InvalidSignerCertificate).ctx("missing JWT x5c")
        })?;
        chain
            .into_base64_ders()
            .into_iter()
            .map(|certificate| {
                STANDARD
                    .decode(certificate)
                    .foreign_err(|| Error::InvalidSignerCertificate)
            })
            .collect()
    }

    /// Verifies the signature and claims against the expected Status List URI.
    pub(crate) fn verify(
        self,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
        current_time: u64,
        sub: &Uri,
    ) -> Result<StatusList> {
        let verified: jwt::Token<_, _, jwt::token::Verified> = verifier
            .verify_jwt_signature(self.0, public_key)
            .foreign_boxed_err(|| Error::TokenSignatureVerificationFailed)?;
        let (_, claims) = verified.into();
        validate_claims(
            &claims.sub,
            sub,
            claims.iss.as_deref(),
            claims.ttl,
            claims.audience_present,
        )?;
        validate_numeric_dates(current_time, claims.iat, claims.exp, claims.nbf)?;
        claims.status_list.decode()
    }
}

/// The cryptographically signed Status List in the JWT format.
///
/// More can be read [here][1].
///
/// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.1
pub struct StatusListToken<S> {
    signature: S,
}

impl StatusListToken<token::Signed> {
    /// Creates a new **SIGNED** `StatusListToken`.
    ///
    /// The arguments are as follows:
    /// - `claims`: claims of the Status List Token,
    /// - `kid`: an optional ID of the private key used to sign the token,
    /// - `x5c`: an optional X.509 certificate chain corresponding to the key
    ///   used to sign the token,
    /// - `key`: an implementation of the algorithm used to sign the token with
    ///   the specific private key.
    ///
    /// If you supply `x5c`, ensure its leaf certificate matches the signing
    /// key.
    ///
    /// # Errors
    ///
    /// If the signature fails to compute, the [`Error::TokenSigningFailed`]
    /// will be returned.
    pub fn new(
        claims: StatusListTokenClaims,
        kid: Option<String>,
        x5c: Option<JwtX5Chain>,
        key: &impl JwtSigner,
    ) -> Result<Self> {
        let alg = key.algorithm();

        // TODO: verify x5c leaf key is the JWT signing key

        let header = StatusListTokenHeader {
            alg,
            kid,
            x5c,
            typ: STATUS_LIST_TOKEN_TYP.to_owned(),
            crit: None,
            b64: None,
        };

        let token_string = sign_jwt_token(&header, &claims, key)?;
        Ok(Self {
            signature: token::Signed { token_string },
        })
    }

    /// Returns the [`StatusListToken`] token as a `&str`.
    pub fn as_str(&self) -> &str {
        &self.signature.token_string
    }
}

impl std::fmt::Display for StatusListToken<token::Signed> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Header of the Status List Token in the JWT format.
#[derive(Serialize, Deserialize)]
#[non_exhaustive]
pub struct StatusListTokenHeader {
    /// An algorithm used to sign the token.
    pub alg: SigningAlgorithm,

    /// An optional ID of the private key used to sign the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,

    /// An optional X.509 certificate chain corresponding to the key used to
    /// sign the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<JwtX5Chain>,

    /// Type of the JWT, which is always _`statuslist+jwt`_.
    pub typ: String,

    #[serde(default, deserialize_with = "optional_claim", skip_serializing)]
    crit: Option<Vec<String>>,
    #[serde(default, deserialize_with = "optional_claim", skip_serializing)]
    b64: Option<bool>,
}

impl StatusListTokenHeader {
    /// Parses a Status List Token header without verifying the token
    /// signature.
    ///
    /// Use the `kid` and `x5c` values as key-resolution hints. Authorize the
    /// resolved key for the credential's Status List before calling
    /// [`crate::StatusListResponse::verify`].
    ///
    /// The header must declare `typ` as `statuslist+jwt`. Headers carrying
    /// `crit` or `b64` are rejected.
    pub fn unverified_from_token(token: &str) -> Result<StatusListTokenHeader> {
        let token = parse_jwt_token_unverified::<IgnoredAny>(token)?;

        token.header().verify()?;

        let (header, _) = token.into();

        Ok(header)
    }

    fn verify(&self) -> Result<()> {
        if self.typ != STATUS_LIST_TOKEN_TYP {
            return Err(bherror::Error::root(Error::InvalidTokenHeaderTyp(
                self.typ.to_owned(),
            )));
        }

        if self.crit.is_some() || self.b64.is_some() {
            return Err(bherror::Error::root(Error::InvalidTokenHeader)
                .ctx("unsupported JOSE critical header or payload encoding"));
        }
        Ok(())
    }
}

impl jwt::JoseHeader for StatusListTokenHeader {
    fn algorithm_type(&self) -> jwt::AlgorithmType {
        self.alg.into()
    }
}

impl jwt::JoseHeader for &StatusListTokenHeader {
    fn algorithm_type(&self) -> jwt::AlgorithmType {
        jwt::JoseHeader::algorithm_type(*self)
    }
}

/// Claims of the Status List Token in the JWT format.
#[derive(Serialize, Deserialize)]
#[non_exhaustive]
pub struct StatusListTokenClaims {
    /// A unique identifier of the Issuer of the Status List Token.
    pub iss: UriBuf,

    /// The URI of the Status List Token.
    ///
    /// It must exactly match the `uri` inside the credential's
    /// `status.status_list` object.
    pub sub: UriBuf,

    /// The time at which the Status List Token was issued.
    ///
    /// It is expressed in seconds since the *UNIX* epoch.
    pub iat: u64,

    /// The optional time at which the Status List Token expires.
    ///
    /// It is expressed in seconds since the *UNIX* epoch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,

    /// An optional positive duration in seconds from when the token was
    /// fetched. It tells caches when to fetch a fresh copy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u64>,

    /// The Status List contained in the token.
    pub status_list: StatusList,
}

impl StatusListTokenClaims {
    /// Sets claims for the Status List Token.
    ///
    /// The arguments are as follows:
    /// - `iss`: the unique identifier of the Issuer of the Status List Token,
    /// - `sub`: the URI of the Status List Token,
    /// - `iat`: the time at which the Status List Token was issued,
    /// - `exp`: the optional time at which the Status List Token expires,
    /// - `ttl`: an optional positive cache duration in seconds from the time of
    ///   retrieval,
    /// - `status_list`: the Status List contained in the token.
    ///
    /// # Note
    ///
    /// The `sub` value must match the `uri` in each credential's
    /// `status.status_list` object that references this list.
    pub fn new(
        iss: UriBuf,
        sub: UriBuf,
        iat: u64,
        exp: Option<u64>,
        ttl: Option<u64>,
        status_list: StatusList,
    ) -> Self {
        Self {
            iss,
            sub,
            iat,
            exp,
            ttl,
            status_list,
        }
    }
}

#[derive(Deserialize)]
struct JwtClaims {
    #[serde(default, deserialize_with = "optional_claim")]
    iss: Option<String>,
    sub: UriBuf,
    iat: f64,
    #[serde(default, deserialize_with = "optional_claim")]
    exp: Option<f64>,
    #[serde(default, deserialize_with = "optional_claim")]
    nbf: Option<f64>,
    #[serde(default, deserialize_with = "optional_claim")]
    ttl: Option<u64>,
    #[serde(rename = "jti", default, deserialize_with = "optional_claim")]
    _jwt_id: Option<String>,
    #[serde(rename = "aud", default, deserialize_with = "claim_present")]
    audience_present: bool,
    status_list: EncodedStatusList,
}

fn optional_claim<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn claim_present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<bool, D::Error> {
    IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}

/// Signs a Status List JWT Token.
///
/// # Errors
///
/// If the signing of the token fails, the [`Error::TokenSigningFailed`] is
/// returned.
fn sign_jwt_token(
    header: &StatusListTokenHeader,
    claims: &StatusListTokenClaims,
    key: &impl JwtSigner,
) -> Result<String> {
    let signed: jwt::Token<_, _, token::Signed> = key
        .sign_jwt(jwt::Token::new(header, claims))
        .foreign_boxed_err(|| Error::TokenSigningFailed)?;
    Ok(signed.into())
}

/// Parses the given JWT `token` without verifying its signature.
///
/// # Errors
/// The function returns [`Error::TokenParsingFailed`] if it is unable to parse
/// the JWT token.
fn parse_jwt_token_unverified<C: DeserializeOwned>(
    token: &str,
) -> Result<jwt::Token<StatusListTokenHeader, C, jwt::token::Unverified<'_>>> {
    jwt::Token::parse_unverified(token).foreign_err(|| Error::TokenParsingFailed)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use bh_jws_utils::{
        json_object, BoxError,
        SigningAlgorithm::{self, *},
    };
    use bhx5chain::JwtX5Chain;

    use super::*;
    use crate::{JwtError, StatusBits, StatusClaim, StatusListInternal, StatusListResponse};

    fn str_to_uri(s: &str) -> UriBuf {
        UriBuf::from_str(s).unwrap()
    }

    struct DummySigner(SigningAlgorithm, bool);

    impl bh_jws_utils::Signer for DummySigner {
        fn algorithm(&self) -> SigningAlgorithm {
            self.0
        }

        fn sign(&self, _message: &[u8]) -> std::result::Result<Vec<u8>, BoxError> {
            self.1
                .then(|| b"signatureb64".to_vec())
                .ok_or(Box::new(JwtError::InvalidSignature))
        }

        fn public_jwk(&self) -> std::result::Result<JwkPublic, BoxError> {
            unimplemented!("this is currently not needed")
        }
    }

    struct DummyVerifier(SigningAlgorithm, std::result::Result<bool, ()>);

    impl bh_jws_utils::SignatureVerifier for DummyVerifier {
        fn algorithm(&self) -> SigningAlgorithm {
            self.0
        }

        fn verify(&self, _: &[u8], _: &[u8], _: &JwkPublic) -> std::result::Result<bool, BoxError> {
            self.1.map_err(|_| Box::new(JwtError::Format) as _)
        }
    }

    fn dummy_jwk() -> JwkPublic {
        json_object!({})
    }

    fn get_valid_jwt(alg: SigningAlgorithm, sub: UriBuf) -> String {
        let status_list = StatusListInternal::new(StatusBits::Eight, None);

        let claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            sub,
            100,
            None,
            None,
            status_list.into(),
        );

        let token_signed = StatusListToken::new(
            claims,
            Some("kid".to_owned()),
            Some(JwtX5Chain::dummy()),
            &DummySigner(alg, true),
        )
        .unwrap();

        token_signed.to_string()
    }

    #[test]
    fn test_status_list_token_signing_fails() {
        let status_list = StatusListInternal::new(StatusBits::Eight, None);

        let claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            str_to_uri("http://sub"),
            100,
            None,
            None,
            status_list.into(),
        );

        let err = StatusListToken::new(
            claims,
            Some("kid".to_owned()),
            None,
            &DummySigner(Es512, false),
        )
        .err()
        .unwrap();

        assert!(matches!(err.error, Error::TokenSigningFailed));
    }

    #[test]
    fn test_status_list_token_new_success() {
        let status_list = StatusListInternal::new(StatusBits::Two, None);

        let claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            str_to_uri("http://sub"),
            100,
            None,
            None,
            status_list.into(),
        );

        let _token = StatusListToken::new(
            claims,
            Some("kid".to_owned()),
            None,
            &DummySigner(Es256, true),
        )
        .unwrap();
    }

    #[test]
    fn test_status_list_token_new_without_kid_success() {
        let status_list = StatusListInternal::new(StatusBits::Two, None);

        let claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            str_to_uri("http://sub"),
            100,
            None,
            None,
            status_list.into(),
        );

        let _token = StatusListToken::new(claims, None, None, &DummySigner(Es256, true)).unwrap();
    }

    #[test]
    fn test_status_list_token_new_with_x5c_success() {
        let status_list = StatusListInternal::new(StatusBits::Two, None);

        let claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            str_to_uri("http://sub"),
            100,
            None,
            None,
            status_list.into(),
        );

        let _token = StatusListToken::new(
            claims,
            Some("kid".to_owned()),
            Some(JwtX5Chain::dummy()),
            &DummySigner(Es256, true),
        )
        .unwrap();
    }

    #[test]
    fn test_status_list_token_parse_unverified_header_success() {
        let jwt = get_valid_jwt(Es256, str_to_uri("http://sub"));

        let header = StatusListTokenHeader::unverified_from_token(&jwt).unwrap();

        assert_eq!(header.alg, Es256);
        assert_eq!(header.kid, Some("kid".to_owned()));
        assert_eq!(header.x5c, Some(JwtX5Chain::dummy()));
        assert_eq!(header.typ, STATUS_LIST_TOKEN_TYP);
    }

    #[test]
    fn rejects_malformed_jwt() {
        let reference = StatusClaim::new(str_to_uri("http://sub"), 0);
        let err = StatusListResponse::Jwt("invalid-token".into())
            .verify(
                &reference,
                100,
                &DummyVerifier(Ps384, Ok(true)),
                &dummy_jwk(),
            )
            .unwrap_err();

        assert!(matches!(err.error, Error::TokenParsingFailed));
    }

    #[test]
    fn test_status_list_token_parse_unverified_header_invalid_typ_fails() {
        let status_list = StatusListInternal::new(StatusBits::Eight, None);
        let claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            str_to_uri("http://sub"),
            100,
            None,
            None,
            status_list.into(),
        );
        let header = StatusListTokenHeader {
            alg: Es256,
            kid: Some("kid".to_owned()),
            x5c: None,
            typ: "not-status-list".to_owned(),
            crit: None,
            b64: None,
        };
        let jwt = sign_jwt_token(&header, &claims, &DummySigner(Es256, true)).unwrap();

        let err = StatusListTokenHeader::unverified_from_token(&jwt)
            .err()
            .unwrap();

        assert!(matches!(err.error, Error::InvalidTokenHeaderTyp(typ) if typ == "not-status-list"));
    }

    #[test]
    fn rejects_jwt_on_signature_verification_failure() {
        let reference = StatusClaim::new(str_to_uri("http://sub"), 0);
        let response = StatusListResponse::Jwt(get_valid_jwt(Ps384, reference.uri().clone()));
        let key = dummy_jwk();
        for verifier in [
            DummyVerifier(Ps256, Ok(true)),
            DummyVerifier(Ps384, Ok(false)),
            DummyVerifier(Ps384, Err(())),
        ] {
            let err = response
                .verify(&reference, 100, &verifier, &key)
                .unwrap_err();
            assert!(matches!(err.error, Error::TokenSignatureVerificationFailed));
        }
    }

    #[test]
    fn rejects_jwt_with_wrong_subject() {
        let sub = str_to_uri("http://sub");
        let sub_invalid = str_to_uri("http://sub-invalid");
        let response = StatusListResponse::Jwt(get_valid_jwt(Es256, sub_invalid.clone()));
        let reference = StatusClaim::new(sub.clone(), 0);

        let err = response
            .verify(
                &reference,
                100,
                &DummyVerifier(Es256, Ok(true)),
                &dummy_jwk(),
            )
            .unwrap_err();

        assert!(
            matches!(err.error, Error::InvalidTokenSub(sub_vc, sub_rec) if sub_vc == sub && sub_rec == sub_invalid)
        );
    }

    #[test]
    fn verifies_jwt_without_iss_and_checks_validity_boundaries() {
        use bh_jws_utils::{Es256Signer, Es256Verifier};
        use serde_json::json;

        let sub = str_to_uri("https://example.com/statuslists/1");
        let claims = json!({
            "sub": sub.as_str(),
            "iat": 100,
            "nbf": 100.25,
            "exp": 200,
            "status_list": { "bits": 1, "lst": "eNrbuRgAAhcBXQ" },
        });
        let signer = Es256Signer::generate("test".into()).unwrap();
        let key = signer.public_jwk().unwrap();
        let header = StatusListTokenHeader {
            alg: Es256,
            kid: Some("test".into()),
            x5c: None,
            typ: STATUS_LIST_TOKEN_TYP.to_owned(),
            crit: None,
            b64: None,
        };
        let jwt: jwt::Token<_, _, token::Signed> =
            signer.sign_jwt(jwt::Token::new(header, claims)).unwrap();
        let response = StatusListResponse::Jwt(jwt.into());
        let reference = StatusClaim::new(sub, 1);
        let error = response
            .verify(&reference, 100, &Es256Verifier, &key)
            .unwrap_err();
        assert!(matches!(error.error, Error::TokenNotYetValid));
        assert_eq!(
            response
                .verify(&reference, 199, &Es256Verifier, &key)
                .unwrap(),
            0
        );
        let error = response
            .verify(&reference, 200, &Es256Verifier, &key)
            .unwrap_err();
        assert!(matches!(error.error, Error::TokenExpired(200, 200)));
    }

    #[test]
    fn verifies_jwt_with_signer_policy() {
        use bh_jws_utils::{jwk_sha256_thumbprint_bytes, Es256Signer, Es256Verifier};
        use bhx5chain::Builder;

        let reference = StatusClaim::new(str_to_uri("https://example.com/statuslists/1"), 0);
        let signer = Es256Signer::generate("test".into()).unwrap();
        let chain = Builder::dummy()
            .generate_x5chain(&signer.public_key_pem().unwrap(), None)
            .unwrap();
        let fingerprint = jwk_sha256_thumbprint_bytes(signer.public_jwk().unwrap()).unwrap();
        let mut list = StatusListInternal::new(StatusBits::One, None);
        list.push(1).unwrap();
        let claims = StatusListTokenClaims::new(
            str_to_uri("https://example.com/issuer"),
            reference.uri().clone(),
            100,
            None,
            None,
            list.into(),
        );
        let token = StatusListToken::new(
            claims,
            None,
            Some(JwtX5Chain::try_from(chain.clone()).unwrap()),
            &signer,
        )
        .unwrap();
        let response = StatusListResponse::Jwt(token.to_string());

        let status = response
            .verify_with_certificate(
                &reference,
                100,
                &Es256Verifier,
                |parsed_chain, key, presented| -> Result<()> {
                    assert_eq!(parsed_chain, &chain);
                    assert_eq!(presented, chain.as_bytes().unwrap());
                    assert_eq!(
                        jwk_sha256_thumbprint_bytes(key.clone()).unwrap(),
                        fingerprint
                    );
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(status, 1);

        let error = response
            .verify_with_certificate(&reference, 100, &Es256Verifier, |_, _, _| -> Result<()> {
                Err(bherror::Error::root(Error::InvalidSignerCertificate))
            })
            .unwrap_err();
        assert!(matches!(error.error, Error::UnauthorizedSigner));
    }
}
