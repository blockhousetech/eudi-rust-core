# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Rust's Cargo Semantic
Versioning](https://doc.rust-lang.org/cargo/reference/semver.html).

## [Unreleased]

## [0.7.0] - 2026-12-22

### Added

- `VerifiedClaims::identifier_list` exposes the optional ISO/IEC DIS 18013-5:2026
  identifier-list reference. Callers can use `evaluate()` to fetch and verify
  the list or check a cached CWT separately. Without issuer trust or an
  explicit MSO certificate, verification checks the list's signature and
  claims without authenticating the signer.

### Changed

- MSO deserialization now rejects malformed `identifier_list` references,
  including text identifiers, even when revocation checking is disabled.

## [0.6.5] - 2026-12-17

### Changed

- The `bh-status-list` dependency is bumped to version `0.5` (from `0.3`).

## [0.6.4] - 2026-11-17

### Added

- The `doc_type` field on `VerifiedClaims`, exposing the verified credential's
  document type.
- The `Document::doc_type` method for accessing the credential's document type.

## [0.6.3] - 2026-05-14

### Added

- Added the `Device::device_key` function.

## [0.6.2] - 2026-04-14

### Changed

- The `bh-status-list` dependency is bumped to version `0.3` (from `0.2`).

## [0.6.1] - 2026-03-19

### Changed

- The `Device` will no longer additionally sign the disclosed claims.

### Added

- The Mobile Security Object now includes the `KeyAuthorizations`, allowing the
  Device to present all of the issued claims (name spaces).

## [0.6.0] - 2026-02-25

### Changed

- The stable OpenID4VP specification is now supported:
    - the `mdoc_generated_nonce` is effectively replaced by the Verifier's JWK
      SHA-256 Thumbprint, thus changing the calculation of the payload for the
      Device's signature.

## [0.5.0] - 2026-01-20

### Added

- The optional `status` argument to the `issue` methods to allow including the
  pointer to the status of the credential within the credential itself.
- The `status` method on the `IssuerAuth`, `Document`, `IssuerSigned`, and
  `Device` structures.
- The `status` parameter to the `MobileSecurityObject` and its constructor.

### Changed

- The `Verifier`'s `verify` now returns the optional corresponding credential
  status pointers, along with the claims, within the new `VerifiedClaims`
  structure.

## [0.4.1] - 2026-01-13

### Changed

- Replace expired hardcoded certs used for testing

## [0.4.0] - 2025-11-10

### Added

- The associated function `new` for the `ValidityInfo`.
- Implemented `From<DateTime> for chrono::DateTime<Utc>`.

### Changed

- The `DateTime` no longer allows the use of sub-second precision and
  non-UTC time zones.
- The `ValidityInfo` can no longer be created nor deserialized with
  `validFrom` set to before `signed`, and `validUntil` set to before
  `validFrom`.
- `IssuerSigned` and `DeviceResponse` no longer allow `Base64` paddings
  for deserializing from `base64url`-encoded strings.
- Untagged `tdate` values are no longer accepted, i.e., in order to
  deserialize `DateTime`, it needs to be tagged with `0`.
- Updated `bh-jws-utils` dependency from 0.5 to 0.6.

## [0.3.0] - 2025-09-11

### Changed

- The `bh-jws-utils` dependency is bumped to version `0.5` (from `0.3`).
- The `bhx5chain` dependency is bumped to version `0.3` (from `0.2`).

## [0.2.1] - 2025-09-08

### Added

- The `ValidityInfo` is now publicly exposed, along with all its
  properties.
- The `Device` now has a public `validity_info` method that fetches the
  `ValidityInfo` of the contained credential.

## [0.2.0] - 2025-04-24

### Added

- The `Verifier` can now optionally verify the Issuer's authenticity.
- `Claims` now implements `Debug`, `Clone`, and `PartialEq`.
- The _mdoc_ Device `Signer` must now match the `DeviceKey` signed by
the Issuer.

## [0.1.0] - 2025-04-22

### Added

- This CHANGELOG file for tracking changes important to end users of the
  `bhmdoc` library.
- README.md describing the crate.
- Initial version of the `bhmdoc` crate.

[Unreleased]: <https://github.com/blockhousetech/eudi-rust-core/compare/bhmdoc/v0.7.0...HEAD>
[0.7.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.7.0>
[0.6.5]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.6.5>
[0.6.4]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.6.4>
[0.6.3]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.6.3>
[0.6.2]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.6.2>
[0.6.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.6.1>
[0.6.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.6.0>
[0.5.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.5.0>
[0.4.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.4.1>
[0.4.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.4.0>
[0.3.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.3.0>
[0.2.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.2.1>
[0.2.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.2.0>
[0.1.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhmdoc/v0.1.0>
