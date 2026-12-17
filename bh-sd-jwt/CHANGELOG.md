# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Rust's Cargo Semantic
Versioning](https://doc.rust-lang.org/cargo/reference/semver.html).

## [Unreleased]

## [0.7.2] - 2026-12-17

### Changed

- The `bh-status-list` dependency is bumped to version `0.5` (from `0.3`).

## [0.7.1] - 2026-10-23

### Fixed

- Reject Key Binding JWTs whose issuance time differs from the verifier's
  current time by more than five minutes, in either direction.

## [0.7.0] - 2026-10-21

### Changed

- Claim `iss` is now OPTIONAL, as specified by latest current draft 19.

### Fixed

- When parsing, disclosures containing non-selectively-disclosable registered
  JWT claims at the top level are rejected.
- The set of non-selectively-disclosable registered JWT claims is updated to draft 19.

## [0.6.2] - 2026-09-09

### Added

- `Holder::present_without_key_binding` method implemented.

## [0.6.1] - 2026-09-01

### Added

- Added `to_sd_jwt` method to `SdJwtKB` type

## [0.6.0] - 2026-08-21

### Changed

- Claim `cnf` in SD-JWT is OPTIONAL to allow implementation of issuance, presentation
  and verification of SD-JWT without Holder Key Binding.

### Added

- SD-JWT type is now part of crate`s public API
- Verifier which verifies only the SD-JWT without Key Binding is implemented and
  part of crate`s public API

## [0.5.1] - 2026-04-14

### Changed

- The `bh-status-list` dependency is bumped to version `0.3` (from `0.2`).

## [0.5.0] - 2026-03-11

### Changed

- Replace `vc+sd-jwt` with `dc+sd-jwt` in `typ` header parameter in the SD-JWT.

## [0.4.1] - 2026-01-13

### Changed

- Removed the check in `X5ChainIssuerPublicKeyLookup::lookup` that the `iss`
  value is a valid HTTPS URL and that it corresponds to a URI/DNS SAN in the leaf
  certificate of the `x5c` header field. This is because this requirement was
  removed as of draft 10 of the SD-JWT VC standard.

## [0.4.0] - 2025-11-10

### Changed

- The `bh-jws-utils` dependency is bumped to version `0.6` (from `0.5`).

### Added

- Check that `iss` value uses the `HTTPS` scheme.

## [0.3.0] - 2025-09-11

### Changed

- The `bh-jws-utils` dependency is bumped to version `0.5` (from `0.3`).
- The `bh-status-list` dependency is bumped to version `0.2` (from `0.1`).
- The `bhx5chain` dependency is bumped to version `0.3` (from `0.2`).

## [0.2.1] - 2025-09-08

### Added

- `sub` and `iat` methods on the `IssuerJwt`, that return the
  corresponding claims.

## [0.2.0] - 2025-06-17

### Changed

- Updated `JsonNodePathSegment` handling to use the `$.node1.node2`
  path format instead of the previous `$['node1']['node2']` format.
  This change was made to align with third-party holders,
  who use the dot notation format.

## [0.1.0] - 2025-06-10

### Added

- This CHANGELOG file for tracking changes important to end users of the
  `bh-sd-jwt` library.
- README.md describing the crate.
- Initial version of the `bh-sd-jwt` crate.

[Unreleased]: <https://github.com/blockhousetech/eudi-rust-core/compare/bh-sd-jwt/v0.7.2...HEAD>
[0.7.2]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.7.2>
[0.7.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.7.1>
[0.7.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.7.0>
[0.6.2]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.6.2>
[0.6.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.6.1>
[0.6.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.6.0>
[0.5.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.5.1>
[0.5.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.5.0>
[0.4.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.4.1>
[0.4.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.4.0>
[0.3.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.3.0>
[0.2.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.2.1>
[0.2.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.2.0>
[0.1.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bh-sd-jwt/v0.1.0>
