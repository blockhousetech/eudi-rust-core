# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Rust's Cargo Semantic
Versioning](https://doc.rust-lang.org/cargo/reference/semver.html).

## [Unreleased]

## [0.3.4] - 2026-12-22

### Added

- `X5Chain::verified_issuer` validates the chain against trusted roots and
  returns the leaf certificate's immediate issuer from the validated path.
  A directly trusted self-signed leaf returns `None`.
- `X5Chain::verify_against_trust_point` validates the chain up to a certificate
  trusted by the caller, which can be an intermediate CA.

## [0.3.3] - 2026-10-06

### Added

- Public method to check if the `X5Chain` consists of only a single self-signed
  certificate.

### Changed

- `X5Chain` now omits a trailing self-signed root certificate during construction,
  while preserving chains containing only a single self-signed certificate.

## [0.3.2] - 2025-12-10

### Changed

- Replace expired hardcoded certs used for testing

## [0.3.1] - 2025-11-04

### Added

- Methods `to_pem`, `to_pem_concat` and `from_pem_concat` for `X5Chain`
  serialization and deserialization PEM format support.

## [0.3.0] - 2025-09-10

### Changed

- The `Builder` API is refactored and its documentation updated.
  - Correctly takes the leaf _public_ key when issuing a certificate; previously
    it had mistakenly required the _private_ key, which was an impractically
    strong requirement.
  - Takes `&str` for PEM-encoded strings, rather than `&[u8]`.
  - The overall purpose and limitations of the API are clarified in the rustdoc.

## [0.2.1] - 2025-09-03

### Added

- The method `X5Chain::from_pem` for parsing the certificate chain from the PEM format.

## [0.2.0] - 2025-04-07

### Removed

- The chain is no longer verified against trusted root certificates upon
  creation.

### Added

- The `X509Trust` structure to hold the trusted root certificates.
- The method on the `X5Chain` that verifies the certificate chain against the
  trusted root certificates within the `X509Trust`.

## [0.1.0] - 2025-03-26

### Added

- This CHANGELOG file for tracking changes important to end users of the
  `bhx5chain` library.
- README.md describing the crate.
- Initial version of the `bhx5chain` crate.


[Unreleased]: <https://github.com/blockhousetech/eudi-rust-core/compare/bhx5chain/v0.3.4...HEAD>
[0.3.4]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.3.4>
[0.3.3]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.3.3>
[0.3.2]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.3.2>
[0.3.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.3.1>
[0.3.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.3.0>
[0.2.1]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.2.1>
[0.2.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.2.0>
[0.1.0]: <https://github.com/blockhousetech/eudi-rust-core/releases/tag/bhx5chain/v0.1.0>
