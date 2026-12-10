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

//! This module provides the [`Verifier`] type which is used to verify issued `mDoc` Credentials.

use bh_jws_utils::{JwkPublic, SignatureVerifier, SigningAlgorithm};
use bh_status_list::StatusClaim;
use bhx5chain::X509Trust;
use openssl::x509::X509;
use rand::Rng;

use crate::{
    identifier_list::{
        IdentifierListClient, IdentifierListReference, IdentifierListStatus,
        VerifiedIdentifierListReference,
    },
    models::{
        data_retrieval::{common::DocType, device_retrieval::response::Document, Claims},
        DeviceResponse,
    },
    utils::rand::generate_nonce,
    MdocError, Result,
};

/// Verifier of issued `mDoc` Credentials.
pub struct Verifier {
    client_id: String,
    response_uri: String,
    nonce: String,
}

/// Claims as verified by the [`Verifier`].
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct VerifiedClaims {
    /// The document type of the credential.
    pub doc_type: DocType,

    /// The actual claims of the credential.
    pub claims: Claims,

    /// The pointer to the status of the credential within the corresponding
    /// status list.
    pub status: Option<StatusClaim>,
}

/// The verified claims of one document and its identifier-list status.
///
/// The revocation result follows the identifier lookup in ISO/IEC DIS 18013-5:2025 §12.3.6.4.
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct VerifiedIdentifierListClaims {
    /// Claims extracted from the verified document.
    pub claims: VerifiedClaims,
    /// The issuer-signed identifier-list reference, if present in the MSO.
    pub identifier_list: Option<IdentifierListReference>,
    /// Result of evaluating the document's identifier-list reference.
    pub identifier_list_status: IdentifierListStatus,
}

/// The verified claims of one document and its authenticated identifier-list reference.
///
/// ISO/IEC DIS 18013-5:2025 §§12.3.6.2 and 12.3.6.4 define the reference in the MSO.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedClaimsWithIdentifierList {
    /// The verified mdoc claims.
    pub claims: VerifiedClaims,
    /// The identifier-list reference, if present in the authenticated MSO.
    pub identifier_list: Option<VerifiedIdentifierListReference>,
}

impl Verifier {
    /// Creates a new [`Verifier`].
    ///
    /// It will also create a new `nonce` value used by this verifier to later
    /// successfully verify a device signature. The provided `nonce_rng` will be
    /// used to generate that `nonce`.
    ///
    /// If you wish to provide your own `nonce` value, use [`Verifier::from_parts`].
    pub fn new<R: Rng + ?Sized>(
        client_id: String,
        response_uri: String,
        nonce_rng: &mut R,
    ) -> Self {
        let nonce = generate_nonce(nonce_rng);
        Self::from_parts(client_id, response_uri, nonce)
    }

    /// Create a new [`Verifier`] but with the provided `nonce` value.
    ///
    /// If you don't want to explicitly provide the `nonce` value, you may use [`Verifier::new`]
    /// which will generate it.
    pub fn from_parts(client_id: String, response_uri: String, nonce: String) -> Self {
        Self {
            client_id,
            response_uri,
            nonce,
        }
    }

    /// Verifies, extracts and returns the claims from the `mDoc` credential.
    ///
    /// One can optionally provide a [`X509Trust`], in which case, the
    /// authenticity of the Issuer will be verified against that `trust`. If
    /// `trust` is set to [`None`], the authenticity of the Issuer **WILL NOT**
    /// be verified.
    ///
    /// If the [`DeviceResponse`] was sent **encrypted** to the [`Verifier`],
    /// the `jwk_public` argument **MUST BE** the [`Verifier`]'s public JWK used
    /// to encrypt the response. Otherwise, it **MUST BE** [`None`].
    ///
    /// Revocation checks are separate from this method. For identifier lists, use
    /// [`Self::verify_with_identifier_lists`] to verify the presentation and check
    /// revocation in one call, or use [`Self::verify_identifier_list_references`]
    /// to obtain authenticated references for a separate list check.
    ///
    /// # Error
    ///
    /// An error is returned if the provided [`DeviceResponse`] does not contain
    /// any [`Document`]s or if there was an error during the verification
    /// process.
    pub fn verify<'a>(
        self,
        device_response: DeviceResponse,
        current_time: u64,
        jwk_public: Option<&JwkPublic>,
        trust: Option<&X509Trust>,
        get_signature_verifier: impl Fn(SigningAlgorithm) -> Option<&'a dyn SignatureVerifier>,
    ) -> Result<Vec<VerifiedClaims>> {
        self.verify_documents(
            device_response,
            current_time,
            jwk_public,
            trust,
            get_signature_verifier,
        )
        .and_then(|documents| {
            documents
                .into_iter()
                .map(|(document, _)| document_into_claims(document))
                .collect()
        })
    }

    /// Verifies the presented mdocs, then fetches and verifies their identifier lists.
    ///
    /// This method performs the optional MSO revocation check described in
    /// ISO/IEC DIS 18013-5:2025 §12.3.6.1 using the identifier-list mechanism in §12.3.6.4.
    ///
    /// All documents are authenticated against `trust` and validated before any list is fetched.
    /// An absent identifier-list reference returns [`IdentifierListStatus::NoIdentifierList`].
    /// A referenced list that cannot be fetched or validated is an error. A verified revocation
    /// is returned as [`IdentifierListStatus::Revoked`] for the caller to act on.
    /// An audience claim in a list token is checked against this verifier's client ID.
    ///
    /// The arguments for presentation verification are the same as for [`Self::verify`].
    pub async fn verify_with_identifier_lists<'a>(
        self,
        device_response: DeviceResponse,
        current_time: u64,
        jwk_public: Option<&JwkPublic>,
        trust: &X509Trust,
        get_signature_verifier: impl Fn(SigningAlgorithm) -> Option<&'a dyn SignatureVerifier>,
        client: &impl IdentifierListClient,
    ) -> Result<Vec<VerifiedIdentifierListClaims>> {
        let documents = self.verify_identifier_list_references(
            device_response,
            current_time,
            jwk_public,
            trust,
            get_signature_verifier,
        )?;

        let mut results = Vec::with_capacity(documents.len());
        for document in documents {
            let (identifier_list_status, identifier_list) = match document.identifier_list {
                Some(reference) => {
                    let status = reference.evaluate(client, current_time).await?;
                    (status, Some(reference.reference().clone()))
                }
                None => (IdentifierListStatus::NoIdentifierList, None),
            };
            results.push(VerifiedIdentifierListClaims {
                claims: document.claims,
                identifier_list,
                identifier_list_status,
            });
        }
        Ok(results)
    }

    /// Verifies the presented mdocs and returns their authenticated identifier-list references.
    ///
    /// To check revocation, fetch a token with [`VerifiedIdentifierListReference::fetch`]
    /// or use a cached token. Then call [`ParsedIdentifierListToken::verify_with_certificate`]
    /// with the authenticated reference.
    ///
    /// The arguments for presentation verification are the same as for [`Self::verify`].
    /// Issuer trust is required to establish the list signer's trust point under
    /// ISO/IEC DIS 18013-5:2025 §12.3.6.2.
    ///
    /// [`ParsedIdentifierListToken::verify_with_certificate`]:
    ///     crate::identifier_list::ParsedIdentifierListToken::verify_with_certificate
    pub fn verify_identifier_list_references<'a>(
        self,
        device_response: DeviceResponse,
        current_time: u64,
        jwk_public: Option<&JwkPublic>,
        trust: &X509Trust,
        get_signature_verifier: impl Fn(SigningAlgorithm) -> Option<&'a dyn SignatureVerifier>,
    ) -> Result<Vec<VerifiedClaimsWithIdentifierList>> {
        self.verify_documents(
            device_response,
            current_time,
            jwk_public,
            Some(trust),
            get_signature_verifier,
        )?
        .into_iter()
        .map(|(document, issuer)| {
            let identifier_list = document
                .identifier_list()?
                .map(|reference| {
                    VerifiedIdentifierListReference::new(reference, issuer, &self.client_id)
                })
                .transpose()?;
            Ok(VerifiedClaimsWithIdentifierList {
                claims: document_into_claims(document)?,
                identifier_list,
            })
        })
        .collect()
    }

    fn verify_documents<'a>(
        &self,
        device_response: DeviceResponse,
        current_time: u64,
        jwk_public: Option<&JwkPublic>,
        trust: Option<&X509Trust>,
        get_signature_verifier: impl Fn(SigningAlgorithm) -> Option<&'a dyn SignatureVerifier>,
    ) -> Result<Vec<(Document, Option<X509>)>> {
        device_response
            .into_documents()
            .ok_or_else(|| bherror::Error::root(MdocError::EmptyDeviceResponse))?
            .into_iter()
            .map(|document| {
                self.verify_document(
                    document,
                    jwk_public,
                    trust,
                    &get_signature_verifier,
                    current_time,
                )
            })
            .collect::<Result<_>>()
    }

    /// Gets the `nonce` value as `&str`.
    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    fn verify_document<'a>(
        &self,
        document: Document,
        jwk_public: Option<&JwkPublic>,
        trust: Option<&X509Trust>,
        get_signature_verifier: impl Fn(SigningAlgorithm) -> Option<&'a dyn SignatureVerifier>,
        current_time: u64,
    ) -> Result<(Document, Option<X509>)> {
        let issuer = document.verify(
            &self.client_id,
            &self.response_uri,
            self.nonce(),
            jwk_public,
            trust,
            get_signature_verifier,
        )?;

        document.validate(current_time)?;

        Ok((document, issuer))
    }
}

fn document_into_claims(document: Document) -> Result<VerifiedClaims> {
    Ok(VerifiedClaims {
        doc_type: document.doc_type().clone(),
        status: document.status()?,
        claims: document.into_claims(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bh_jws_utils::Es256Verifier;

    use super::*;
    use crate::{
        models::mdl::{MDL_DOCUMENT_TYPE, MDL_NAMESPACE},
        utils::test::{issuer_x509_trust, present_dummy_mdoc},
    };

    #[test]
    fn test_verify_successful_with_trust() {
        let verifier = Verifier::from_parts(
            "client_id".to_owned(),
            "response_uri".to_owned(),
            "nonce".to_owned(),
        );

        let device_response = present_dummy_mdoc(100, None, None);

        let expected_claims = vec![VerifiedClaims {
            doc_type: MDL_DOCUMENT_TYPE.into(),
            claims: Claims(HashMap::from([(
                MDL_NAMESPACE.into(),
                HashMap::from([("lastName".into(), "Doe".into())]),
            )])),
            status: None,
        }];

        let trust = issuer_x509_trust();

        let claims = verifier
            .verify(device_response, 105, None, Some(&trust), |_| {
                Some(&Es256Verifier)
            })
            .unwrap();

        assert_eq!(expected_claims, claims);
    }

    #[test]
    fn test_verify_fails_issuer_not_trusted() {
        let verifier = Verifier::from_parts(
            "client_id".to_owned(),
            "response_uri".to_owned(),
            "nonce".to_owned(),
        );

        let device_response = present_dummy_mdoc(100, None, None);

        // no Issuer is trusted (empty `trust`)
        let trust = X509Trust::new(vec![]);

        let err = verifier
            .verify(device_response, 105, None, Some(&trust), |_| {
                Some(&Es256Verifier)
            })
            .unwrap_err();

        assert_eq!(err.error, MdocError::X5Chain);
    }

    #[test]
    fn test_verify_successful_no_trust() {
        let verifier = Verifier::from_parts(
            "client_id".to_owned(),
            "response_uri".to_owned(),
            "nonce".to_owned(),
        );

        let device_response = present_dummy_mdoc(100, None, None);

        let expected_claims = vec![VerifiedClaims {
            doc_type: MDL_DOCUMENT_TYPE.into(),
            claims: Claims(HashMap::from([(
                MDL_NAMESPACE.into(),
                HashMap::from([("lastName".into(), "Doe".into())]),
            )])),
            status: None,
        }];

        // every Issuer is trusted (`trust` not provided)
        let claims = verifier
            .verify(device_response, 105, None, None, |_| Some(&Es256Verifier))
            .unwrap();

        assert_eq!(expected_claims, claims);
    }

    #[test]
    fn test_verify_successful_with_status() {
        let verifier = Verifier::from_parts(
            "client_id".to_owned(),
            "response_uri".to_owned(),
            "nonce".to_owned(),
        );

        let device_response = present_dummy_mdoc(
            100,
            Some(StatusClaim::new(
                "https://example.com/status-list".parse().unwrap(),
                74,
            )),
            None,
        );

        let expected_claims = vec![VerifiedClaims {
            doc_type: MDL_DOCUMENT_TYPE.into(),
            claims: Claims(HashMap::from([(
                MDL_NAMESPACE.into(),
                HashMap::from([("lastName".into(), "Doe".into())]),
            )])),
            status: Some(StatusClaim::new(
                "https://example.com/status-list".parse().unwrap(),
                74,
            )),
        }];

        // every Issuer is trusted (`trust` not provided)
        let claims = verifier
            .verify(device_response, 105, None, None, |_| Some(&Es256Verifier))
            .unwrap();

        assert_eq!(expected_claims, claims);
    }

    #[test]
    fn test_verify_with_jwk_public_success() {
        let jwk_public = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "Nd4Fg0Yp6UaNe2Kv8RcXt9kLm3Qw7Zx2Vc8Bn5Hs1Jd",
            "y": "Wp2Ls9Xd4Rf6Hy1Nm3Tq7Vb0Zj5UgPe4Ka9Mn2QorT8k",
        });
        let jwk_public = jwk_public.as_object().unwrap();

        let verifier = Verifier::from_parts(
            "client_id".to_owned(),
            "response_uri".to_owned(),
            "nonce".to_owned(),
        );

        let device_response = present_dummy_mdoc(100, None, Some(jwk_public));

        let expected_claims = vec![VerifiedClaims {
            doc_type: MDL_DOCUMENT_TYPE.into(),
            claims: Claims(HashMap::from([(
                MDL_NAMESPACE.into(),
                HashMap::from([("lastName".into(), "Doe".into())]),
            )])),
            status: None,
        }];

        // every Issuer is trusted (`trust` not provided)
        let claims = verifier
            .verify(device_response, 105, Some(jwk_public), None, |_| {
                Some(&Es256Verifier)
            })
            .unwrap();

        assert_eq!(expected_claims, claims);
    }
}
