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

use bh_jws_utils::{jwt, JwkPublic, JwtSigner, JwtVerifier, SignatureVerifier, SigningAlgorithm};
use bherror::traits::{ForeignBoxed as _, PropagateError as _};
use bhx5chain::{JwtX5Chain, X5Chain};
use iref::Uri;
use serde::{de::IgnoredAny, Deserialize, Serialize};

use crate::{
    token,
    utils::{
        claims::{validate_claims, validate_validity_period},
        jwt::{parse_jwt_token_unverified, sign_jwt_token},
    },
    Error, Result, StatusList, StatusListTokenTiming, UriBuf,
};

const STATUS_LIST_TOKEN_TYP: &str = "statuslist+jwt";

/// Parsed JWT Status List Token from a fetched response.
pub(crate) struct JwtStatusListToken {
    compact: String,
    header: StatusListTokenHeader,
    claims: StatusListTokenClaims,
}

impl JwtStatusListToken {
    /// Parses the compact JWT and checks its protected header.
    pub(crate) fn parse(compact: String) -> Result<Self> {
        let (header, claims) = parse_jwt_token_unverified(&compact)?.into();
        header.verify()?;
        Ok(Self {
            compact,
            header,
            claims,
        })
    }

    /// The signature algorithm advertised in the protected header.
    pub(crate) fn algorithm(&self) -> SigningAlgorithm {
        self.header.alg
    }

    pub(crate) fn timing(&self) -> StatusListTokenTiming {
        StatusListTokenTiming {
            iat: self.claims.iat,
            nbf: self.claims.nbf,
            exp: self.claims.exp,
            ttl: self.claims.ttl,
        }
    }

    /// Returns the untrusted certificate chain from the JWT `x5c` header.
    pub(crate) fn certificate_chain(&self) -> Result<X5Chain> {
        let chain = self.header.x5c.clone().ok_or_else(|| {
            bherror::Error::root(Error::InvalidSignerCertificate).ctx("missing JWT x5c")
        })?;
        chain
            .try_into()
            .with_err(|| Error::InvalidSignerCertificate)
    }

    /// Verifies the signature and claims against the expected Status List URI.
    pub(crate) fn verify(
        &self,
        verifier: &(impl SignatureVerifier + ?Sized),
        public_key: &JwkPublic,
        current_time: u64,
        sub: &Uri,
    ) -> Result<&StatusList> {
        verifier
            .verify_jwt_signature(self, public_key)
            .foreign_boxed_err(|| Error::TokenSignatureVerificationFailed)?;
        let claims = &self.claims;
        validate_claims(
            &claims.sub,
            sub,
            claims.iss.as_deref(),
            claims.ttl,
            claims.audience_present,
        )?;
        validate_validity_period(current_time, claims.exp, claims.nbf)?;
        Ok(&claims.status_list)
    }
}

impl jwt::VerifyWithKey<()> for &JwtStatusListToken {
    fn verify_with_key(
        self,
        key: &impl jwt::VerifyingAlgorithm,
    ) -> std::result::Result<(), jwt::Error> {
        let token_algorithm = self.algorithm().into();
        let key_algorithm = key.algorithm_type();
        if token_algorithm != key_algorithm {
            return Err(jwt::Error::AlgorithmMismatch(
                token_algorithm,
                key_algorithm,
            ));
        }

        // The JWT parser checked the three segments. Verify the original
        // encoded header and payload without reserializing the parsed claims.
        let (header, rest) = self
            .compact
            .split_once('.')
            .ok_or(jwt::Error::NoClaimsComponent)?;
        let (claims, signature) = rest
            .split_once('.')
            .ok_or(jwt::Error::NoSignatureComponent)?;
        if !key.verify(header, claims, signature)? {
            return Err(jwt::Error::InvalidSignature);
        }
        Ok(())
    }
}

/// The cryptographically signed Status List in the JWT format.
///
/// More can be read [here][1].
///
/// [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-03#name-status-list-token
pub struct StatusListToken<S>(jwt::Token<StatusListTokenHeader, StatusListTokenClaims, S>);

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
    /// # Errors
    ///
    /// Returns [`Error::InvalidTokenClaims`] if the issuer claim is missing
    /// or is an invalid URI.
    /// If the signature fails to compute, the [`Error::TokenSigningFailed`]
    /// will be returned.
    pub fn new(
        claims: StatusListTokenClaims,
        kid: Option<String>,
        x5c: Option<JwtX5Chain>,
        key: &impl JwtSigner,
    ) -> Result<Self> {
        if !claims
            .iss
            .as_deref()
            .is_some_and(|iss| Uri::new(iss.as_bytes()).is_ok())
        {
            return Err(bherror::Error::root(Error::InvalidTokenClaims)
                .ctx("JWT iss must be an issuer URI"));
        }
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

        let signed_token = sign_jwt_token(header, claims, key)?;

        Ok(Self(signed_token))
    }

    /// Returns the [`StatusListToken`] token as a `&str`.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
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
    /// [`crate::ParsedStatusListToken::verify`].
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

/// Claims of the Status List Token in the JWT format.
///
/// The same claims are used to issue and parse tokens. Parsing decompresses
/// the received status list before signature verification.
#[derive(Serialize, Deserialize)]
#[non_exhaustive]
pub struct StatusListTokenClaims {
    /// The issuer identifier. The issuance constructor requires an issuer URI.
    #[serde(
        default,
        deserialize_with = "optional_claim",
        skip_serializing_if = "Option::is_none"
    )]
    pub iss: Option<String>,

    /// The URI of the Status List Token.
    ///
    /// It must exactly match the `uri` inside the credential's
    /// `status.status_list` object.
    pub sub: UriBuf,

    /// The time at which the Status List Token was issued.
    ///
    /// It is expressed in whole seconds since the Unix epoch.
    pub iat: u64,

    /// The optional expiration time of the Status List Token, after which the
    /// token is not valid anymore.
    ///
    /// It is expressed in whole seconds since the Unix epoch.
    #[serde(
        default,
        deserialize_with = "optional_claim",
        skip_serializing_if = "Option::is_none"
    )]
    pub exp: Option<u64>,

    /// The optional *time-to-live* parameter, specifying the maximum amount of
    /// time, in seconds, that the Status List Token can be cached before a
    /// fresh copy should be retrieved.
    #[serde(
        default,
        deserialize_with = "optional_claim",
        skip_serializing_if = "Option::is_none"
    )]
    pub ttl: Option<u64>,

    /// The Status List contained in the token.
    pub status_list: StatusList,

    #[serde(default, deserialize_with = "optional_claim", skip_serializing)]
    nbf: Option<u64>,
    #[serde(
        rename = "jti",
        default,
        deserialize_with = "optional_claim",
        skip_serializing
    )]
    _jwt_id: Option<String>,
    #[serde(
        rename = "aud",
        default,
        deserialize_with = "claim_present",
        skip_serializing
    )]
    audience_present: bool,
}

impl StatusListTokenClaims {
    /// Sets claims for the Status List Token.
    ///
    /// The arguments are as follows:
    /// - `iss`: the unique identifier of the Issuer of the Status List Token,
    /// - `sub`: the URI of the Status List Token,
    /// - `iat`: the time at which the Status List Token was issued,
    /// - `exp`: the expiration time of the Status List Token, after which the
    ///   token is not valid anymore,
    /// - `ttl`: the *time-to-live* parameter, specifying the maximum amount of
    ///   time, in seconds, that the Status List Token can be cached before a
    ///   fresh copy should be retrieved,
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
            iss: Some(iss.to_string()),
            sub,
            iat,
            exp,
            ttl,
            status_list,
            nbf: None,
            _jwt_id: None,
            audience_present: false,
        }
    }
}

/// Deserializes a present optional claim as `T` and wraps it in `Some`.
///
/// Pair this with `#[serde(default)]` so an omitted claim becomes `None`.
/// An explicit JSON `null` fails for the claim types that use this helper.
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
            u64::MAX - 1,
            Some(u64::MAX),
            None,
            status_list.into(),
        );

        let token = StatusListToken::new(
            claims,
            Some("kid".to_owned()),
            None,
            &DummySigner(Es256, true),
        )
        .unwrap();
        let parsed = parse_jwt_token_unverified::<serde_json::Value>(token.as_str()).unwrap();
        let claims = parsed.claims();

        assert_eq!(claims["iss"], "http://iss");
        assert_eq!(claims["iat"].as_u64(), Some(u64::MAX - 1));
        assert_eq!(claims["exp"].as_u64(), Some(u64::MAX));
        assert!(claims.get("nbf").is_none());
    }

    #[test]
    fn rejects_signing_without_issuer() {
        let status_list = StatusListInternal::new(StatusBits::Two, None);
        let mut claims = StatusListTokenClaims::new(
            str_to_uri("http://iss"),
            str_to_uri("http://sub"),
            100,
            None,
            None,
            status_list.into(),
        );
        claims.iss = None;

        let err = StatusListToken::new(claims, None, None, &DummySigner(Es256, true))
            .err()
            .unwrap();
        assert!(matches!(err.error, Error::InvalidTokenClaims));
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
        let err = StatusListResponse::Jwt("invalid-token".into())
            .parse()
            .err()
            .unwrap();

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
        let jwt = sign_jwt_token(header, claims, &DummySigner(Es256, true))
            .unwrap()
            .as_str()
            .to_owned();

        let err = StatusListTokenHeader::unverified_from_token(&jwt)
            .err()
            .unwrap();

        assert!(matches!(err.error, Error::InvalidTokenHeaderTyp(typ) if typ == "not-status-list"));
    }

    #[test]
    fn rejects_jwt_on_signature_verification_failure() {
        let reference = StatusClaim::new(str_to_uri("http://sub"), 0);
        let token = StatusListResponse::Jwt(get_valid_jwt(Ps384, reference.uri().clone()))
            .parse()
            .unwrap();
        let key = dummy_jwk();
        for verifier in [
            DummyVerifier(Ps256, Ok(true)),
            DummyVerifier(Ps384, Ok(false)),
            DummyVerifier(Ps384, Err(())),
        ] {
            let err = token.verify(&reference, 100, &verifier, &key).unwrap_err();
            assert!(matches!(err.error, Error::TokenSignatureVerificationFailed));
        }
    }

    #[test]
    fn rejects_invalid_jwt_status_list_while_parsing() {
        let claims = serde_json::json!({
            "iss": "http://iss",
            "sub": "http://sub",
            "iat": 100,
            "status_list": { "bits": 1, "lst": "!" },
        });
        let header = StatusListTokenHeader {
            alg: Es256,
            kid: None,
            x5c: None,
            typ: STATUS_LIST_TOKEN_TYP.into(),
            crit: None,
            b64: None,
        };
        let signed: jwt::Token<_, _, token::Signed> = DummySigner(Es256, true)
            .sign_jwt(jwt::Token::new(header, claims))
            .unwrap();
        let error = StatusListResponse::Jwt(signed.into())
            .parse()
            .err()
            .unwrap();
        assert!(matches!(error.error, Error::TokenParsingFailed));
    }

    #[test]
    fn rejects_jwt_with_wrong_subject() {
        let sub = str_to_uri("http://sub");
        let sub_invalid = str_to_uri("http://sub-invalid");
        let token = StatusListResponse::Jwt(get_valid_jwt(Es256, sub_invalid.clone()))
            .parse()
            .unwrap();
        let reference = StatusClaim::new(sub.clone(), 0);

        let err = token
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
        let issued_at = 1_u64 << 53;
        let not_before = issued_at + 1;
        let expires_at = issued_at + 4;
        let claims = json!({
            "sub": sub.as_str(),
            "iat": issued_at,
            "nbf": not_before,
            "exp": expires_at,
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
        let token = StatusListResponse::Jwt(jwt.into()).parse().unwrap();
        let reference = StatusClaim::new(sub, 1);
        let error = token
            .verify(&reference, not_before - 1, &Es256Verifier, &key)
            .unwrap_err();
        assert!(matches!(error.error, Error::TokenNotYetValid));
        assert_eq!(
            token
                .verify(&reference, not_before, &Es256Verifier, &key)
                .unwrap(),
            0
        );
        assert_eq!(
            token
                .verify(&reference, expires_at - 1, &Es256Verifier, &key)
                .unwrap(),
            0
        );
        assert_eq!(
            token.timing(),
            StatusListTokenTiming {
                iat: issued_at,
                nbf: Some(not_before),
                exp: Some(expires_at),
                ttl: None,
            }
        );
        let error = token
            .verify(&reference, expires_at, &Es256Verifier, &key)
            .unwrap_err();
        assert!(matches!(
            error.error,
            Error::TokenExpired(now, exp) if now == expires_at && exp == expires_at
        ));
    }

    #[test]
    fn rejects_jwt_timestamps_that_are_not_unsigned_integers() {
        use serde_json::json;

        for claim in ["iat", "exp", "nbf"] {
            for value in [json!(-1), json!(100.25), json!(100.0)] {
                let mut claims = json!({
                    "sub": "https://example.com/statuslists/1",
                    "iat": 100,
                    "status_list": { "bits": 1, "lst": "eNrbuRgAAhcBXQ" },
                });
                claims[claim] = value;
                assert!(serde_json::from_value::<StatusListTokenClaims>(claims).is_err());
            }
        }
    }

    #[test]
    fn verifies_jwt_with_signer_policy() {
        use bh_jws_utils::{Es256Signer, Es256Verifier};
        use bhx5chain::Builder;

        let reference = StatusClaim::new(str_to_uri("https://example.com/statuslists/1"), 0);
        let signer = Es256Signer::generate("test".into()).unwrap();
        let chain = Builder::dummy()
            .generate_x5chain(&signer.public_key_pem().unwrap(), None)
            .unwrap();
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
        let token = StatusListResponse::Jwt(token.to_string()).parse().unwrap();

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

        let error = token
            .verify_with_certificate(&reference, 100, &Es256Verifier, |_| -> Result<()> {
                Err(bherror::Error::root(Error::InvalidSignerCertificate))
            })
            .unwrap_err();
        assert!(matches!(error.error, Error::UnauthorizedSigner));
    }
}
