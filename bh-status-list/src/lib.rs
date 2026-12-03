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

#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

//! A `crate` dedicated to dealing with Status Lists for Verifiable Credentials.
//!
//! The implementation is based on [this specification][1]. Status Lists are
//! used to keep track of statuses of specific Verifiable Credentials (in the
//! specification called the *Referenced Tokens*), e.g. active, revoked, etc.
//!
//! Status issuers maintain lists and sign the tokens that carry them. A
//! credential with a status reference contains the URI of its Status List
//! Token and the index of its status in that list. The status issuer and
//! credential issuer can be separate parties.
//!
//! The crate issues JWT Status List Tokens and verifies JWT and signed CWT
//! Status List Tokens.
//!
//! # Details
//!
//! The main data structures available in the crate are the [`StatusList`],
//! [`StatusListInternal`], [`StatusClaim`] and [`StatusListToken`]. Use
//! [`StatusListInternal`] to build and update a list and [`StatusList`] to
//! read its entries. [`StatusListToken`] represents a signed JWT,
//! and [`StatusClaim`] holds a credential's reference to a list entry.
//!
//! # Verification
//!
//! After verifying the credential, use [`StatusClaim::fetch`] with a
//! [`StatusListClient`] or construct a [`StatusListResponse`] from your own
//! transport. [`StatusListResponse::verify_with_certificate`] extracts the
//! token's signing certificate chain and calls your signer authorization
//! policy before verifying the token signature. [`StatusListResponse::verify`]
//! takes a key you already authorized.
//! Both methods verify JWT or CWT, bind the list to the credential's URI, and
//! return the status at its index.
//!
//! # Example
//!
//! Construct a [`StatusList`], [`StatusListToken`], implement a dummy
//! [`StatusListClient`] and verify a [`StatusClaim`].
//! ```
//! use bh_jws_utils::{Es256Signer, Es256Verifier};
//! use bh_status_list::{UriBuf, StatusBits, StatusList,
//!  StatusListInternal, StatusClaim, StatusListResponse,
//!  StatusListToken, StatusListTokenClaims, StatusListClient};
//!
//!
//! // Struct representing our dummy client
//! struct DummyClient(Es256Signer);
//!
//! // Dummy error type for the client.
//! struct DummyErr;
//!
//! // `BhError` trait requires `std::fmt::Display` to be implemented.
//! impl std::fmt::Display for DummyErr {
//!     fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
//!         Ok(())
//!     }
//! }
//!
//! impl bherror::BhError for DummyErr {}
//!
//! fn iss_uri() -> UriBuf {
//!     UriBuf::new(b"http://example.com/issuer".to_vec()).unwrap()
//! }
//!
//! fn status_list_uri() -> UriBuf {
//!    UriBuf::new(b"http://example.com/status_list".to_vec()).unwrap()
//! }
//!
//! // Dummy client implementation of the `StatusListClient` trait.
//! impl StatusListClient for DummyClient {
//!     type Err = bherror::Error<DummyErr>;
//!     async fn get_status(&self, _uri: &UriBuf) -> Result<StatusListResponse, Self::Err> {
//!         let mut status_list = StatusListInternal::new(StatusBits::Two, None);
//!         status_list.push(0b00).unwrap();
//!         status_list.push(0b01).unwrap();
//!         status_list.push(0b10).unwrap();
//!         status_list.push(0b11).unwrap();
//!         let status_list_claims = StatusListTokenClaims::new(
//!             iss_uri(),
//!             status_list_uri(),
//!             1000,
//!             None,
//!             None,
//!             status_list.status_list().clone(),
//!         );
//!         let status_list_token =
//!             StatusListToken::new(
//!                 status_list_claims,
//!                 Some("example_kid".to_string()),
//!                 None,
//!                 &self.0,
//!             )
//!                 .unwrap();
//!
//!         Ok(StatusListResponse::Jwt(
//!             status_list_token.as_str().to_string(),
//!         ))
//!     }
//! }
//!
//! // Generate a new key pair for the signer using `bh-jws-utils`.
//! let signer = Es256Signer::generate("example_kid".to_string()).unwrap();
//! let public_jwk = signer.public_jwk().unwrap();
//! let client = DummyClient(signer);
//!
//! // Create a new claim to verify.
//! let status_claim = StatusClaim::new(
//!     status_list_uri(),
//!     1,
//! );
//!
//! // Fetch and verify the status using the authorized key.
//! let response = tokio_test::block_on(status_claim.fetch(&client)).unwrap();
//! let status = response
//!     .verify(&status_claim, 1000, &Es256Verifier, &public_jwk)
//!     .unwrap();
//! assert_eq!(status, 0b01);
//! ```
//!
//! [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21

pub mod client;
mod cwt;
mod error;
mod status_list;
mod status_list_token;
mod utils;
mod vc_claim;

pub use bh_jws_utils::jwt::Error as JwtError;
pub use client::{
    SignerCertificate, StatusListClient, StatusListResponse, STATUS_LIST_CWT_MEDIA_TYPE,
    STATUS_LIST_JWT_MEDIA_TYPE,
};
pub use error::{Error, Result};
pub use iref::{InvalidUri, UriBuf};
pub use status_list::{StatusBits, StatusList, StatusListInternal};
pub use status_list_token::{StatusListToken, StatusListTokenClaims, StatusListTokenHeader};
pub use vc_claim::StatusClaim;

/// Reexports the [`bh_jws_utils`] JWT signing state.
pub mod token {
    pub use bh_jws_utils::jwt::token::Signed;
}
