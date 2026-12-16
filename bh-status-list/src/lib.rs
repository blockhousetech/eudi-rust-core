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
//! The Status Lists are created, updated and **signed** by issuers of
//! Verifiable Credentials, and are publicly available. They contain statuses of
//! multiple credentials, where each credential contains an URI to fetch a
//! Status List and an index of its status on that list.
//!
//! The crate issues and verifies JWT and signed CWT Status List Tokens.
//!
//! # Details
//!
//! The main data structures available in the crate are the [`StatusList`],
//! [`StatusListInternal`], [`StatusClaim`], [`jwt::StatusListToken`], and
//! [`cwt::StatusListToken`].
//!
//! The [`StatusList`] and [`StatusListInternal`] structs are used to create and
//! manage the Status List. [`jwt::StatusListToken`] issues JWT tokens, and
//! [`cwt::StatusListToken`] issues signed CWT tokens with a protected signing
//! certificate chain. [`StatusClaim`] represents a single status claim within
//! a Status List.
//!
//! The trait [`StatusListClient`] is provided to allow the user to implement
//! their own client to fetch the Status List from a given URI.
//!
//! # Verification
//!
//! After verifying the credential, use [`StatusClaim::fetch`] with a
//! [`StatusListClient`] to get a [`ParsedStatusListToken`], or construct a
//! [`StatusListResponse`] from your own transport and call
//! [`StatusListResponse::parse`]. [`ParsedStatusListToken::verify_with_certificate`] extracts the
//! token's signing certificate chain and calls your signer authorization
//! policy before verifying the token signature. [`ParsedStatusListToken::verify`]
//! takes a key you already authorized.
//! Both methods verify JWT or CWT, match the token's subject to the list URI
//! in the credential, and return the status at the referenced index.
//! After verification, use [`ParsedStatusListToken::timing`] to apply your
//! freshness and caching policy.
//!
//! # Example
//!
//! Construct a [`StatusList`], [`jwt::StatusListToken`], implement a dummy
//! [`StatusListClient`] and verify a [`StatusClaim`].
//! ```
//! use bh_jws_utils::{Es256Signer, Es256Verifier};
//! use bh_status_list::{UriBuf, StatusBits, StatusList,
//!  StatusListInternal, StatusClaim, StatusListResponse,
//!  StatusListClient};
//! use bh_status_list::jwt::{StatusListToken, StatusListTokenClaims};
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
//!             Some(1600),
//!             Some(300),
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
//! let token = tokio_test::block_on(status_claim.fetch(&client)).unwrap();
//! let status = token
//!     .verify(&status_claim, 1000, &Es256Verifier, &public_jwk)
//!     .unwrap();
//!
//! // Check the status we retrieved from the client.
//! assert_eq!(status, 0b01);
//!
//! // Read the verified token's timing claims for freshness and caching.
//! let timing = token.timing();
//! assert_eq!(timing.iat, 1000);
//! assert_eq!(timing.nbf, None);
//! assert_eq!(timing.exp, Some(1600));
//! assert_eq!(timing.ttl, Some(300));
//! ```
//!
//! [1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21

pub mod client;
pub mod cwt;
mod error;
pub mod jwt;
mod status_list;
mod utils;
mod vc_claim;

pub use bh_jws_utils::jwt::Error as JwtError;
pub use client::{
    ParsedStatusListToken, StatusListClient, StatusListResponse, StatusListTokenTiming,
    STATUS_LIST_CWT_MEDIA_TYPE, STATUS_LIST_JWT_MEDIA_TYPE,
};
pub use error::{Error, Result};
pub use iref::{InvalidUri, UriBuf};
pub use status_list::{StatusBits, StatusList, StatusListInternal};
pub use vc_claim::StatusClaim;

/// Reexporting the [`bh_jws_utils`] crate's JWT signing type for convenience.
pub mod token {
    pub use bh_jws_utils::jwt::token::Signed;
}
