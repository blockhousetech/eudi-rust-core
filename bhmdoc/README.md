# bhmdoc

This library provides functionality for working with the mDL/mdoc specification
as defined in [ISO/IEC 18013-5][1] and expanded on in [ISO/IEC TS
18013-7:2024][2] to include integration with [openid4vc][3].

## Details

The primary way to use this library is to use the `Issuer`, `Device` and
`Verifier` structs to issue, present and verify issued mdoc documents as defined
in the [openid4vc][3] specifications.

For additional documentation & examples, take a look at the [crate
documentation][4].

## Verifying identifier lists

ISO/IEC DIS 18013-5:2026 §12.3.6.2 covers the MSO reference and its trust point,
§12.3.6.3 covers the signed token, and §12.3.6.4 covers the list format and
revocation lookup. Annex D.6 provides examples. [ISO catalogue][6]

For mdocs with an identifier-list reference, `Verifier::verify_with_identifier_lists`
authenticates the presentation, fetches the list, and returns a revocation
status for each document. Supply your own `IdentifierListClient` to retrieve
the list.

To manage caching yourself, call `Verifier::verify_identifier_list_references`
and use the authenticated reference on each returned document. Use
`reference.fetch(&client).await?` to fetch a parsed token you can keep in
memory, or use `ParsedIdentifierListToken::parse` with CWT bytes from your cache.

```rust
let status = token.verify_with_certificate(reference, now)?;
let timing = token.timing();
```

Verification binds the list signer to the certificate designated by the signed
MSO or to the CA that signed the mdoc's issuer certificate. Verify the token
for each reference before using its status or timing claims. Use `iat` for
freshness checks and `exp`, `ttl`, and the fetch time to schedule cache
refreshes. [Token Status List draft, §8.3][5]

Identifier-list verification supports ES256 with P-256. Timestamp claims
must be encoded as unsigned CBOR integers in seconds since the Unix epoch.

## Changelog

The changelog can be found [here](CHANGELOG.md).

## License

<sup> Licensed under <a href="../COPYING">GNU Affero General Public License,
Version 3</a>. </sup>

[1]: https://www.iso.org/obp/ui/en/#iso:std:iso-iec:18013:-5:ed-1:v1:en
[2]: https://www.iso.org/obp/ui/en/#iso:std:iso-iec:ts:18013:-7:ed-1:v1:en
[3]: https://openid.net/sg/openid4vc/specifications/
[4]: https://docs.rs/bhmdoc
[5]: https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-12.html#section-8.3
[6]: https://www.iso.org/standard/91081.html
