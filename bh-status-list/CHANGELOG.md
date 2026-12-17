# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Rust's Cargo Semantic
Versioning](https://doc.rust-lang.org/cargo/reference/semver.html).

## [Unreleased]

## [0.5.0] - 2026-12-17

### Added

- Issue signed CWT status lists through `cwt::StatusListToken::new`, with binary
  output from `as_bytes` or `into_bytes` and a protected signing certificate chain.

### Removed

- Remove crate-root re-exports of `StatusListToken`, `StatusListTokenClaims`,
  and `StatusListTokenHeader` now that both JWT and CWT provide a
  `StatusListToken` type. Import JWT types from `bh_status_list::jwt` and the
  CWT token from `bh_status_list::cwt` to select the format explicitly.

## [0.4.0] - 2026-12-08

### Added

- Verify JWT and signed CWT status lists through a shared API that passes a
  `bhx5chain::X5Chain` to the caller's signer authorization policy.
- Accept untagged `COSE_Sign1` and CWT tag 61 wrapping tag 18 for compatibility with earlier publishers.

### Changed

- `StatusClaim::fetch` returns a parsed JWT or CWT with `iat`, `nbf`, `exp`, and
  `ttl` available for the caller's validity, freshness, and cache policy.
- JWT issuance and verification share `StatusListTokenClaims`. Its `iss`
  field is optional for parsing, and issuance still requires an issuer URI.
- JWT and CWT parsing and verification use unsigned whole-second timestamps.
- Limit JWT and CWT list decompression to 16 MiB of status bytes.
- Validate expiration and not-before claims and reject out-of-bounds status references.

### Removed

- Remove issuer-bound JWT verification through `StatusListToken::verify` and
  `StatusClaim::evaluate`, along with the `token::Verified` re-export and
  `Error::InvalidTokenIss`. Use `ParsedStatusListToken::verify` or
  `ParsedStatusListToken::verify_with_certificate` to verify a JWT or CWT and read
  the referenced status.

## [0.3.0] - 2026-04-14

### Changed

- Change `kid` field in `StatusListTokenHeader` from mandatory to optional.

### Added

- Added `x5c` optional field to `StatusListTokenHeader`
- Added `StatusListTokenHeader::unverified_from_token` function

## [0.2.1] - 2026-04-01

### Changed

- The `bh-jws-utils` dependency is bumped to version `0.6` (from `0.5`).

## [0.2.0] - 2025-09-11

### Changed

- The `bh-jws-utils` dependency is bumped to version `0.5` (from `0.3`).

## [0.1.0] - 2025-05-08

### Added

- This CHANGELOG file for tracking changes important to end users of the
  `bh-status-list` library.
- README.md describing the crate.
- Initial version of the `bh-status-list` crate.


[Unreleased]: <https://github.com/blockhousetech/eudi-rust-core/compare/bh-status-list/v0.5.0...HEAD>
[0.5.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-status-list/v0.5.0>
[0.4.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-status-list/v0.4.0>
[0.3.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-status-list/v0.3.0>
[0.2.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-status-list/v0.2.1>
[0.2.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-status-list/v0.2.0>
[0.1.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-status-list/v0.1.0>
