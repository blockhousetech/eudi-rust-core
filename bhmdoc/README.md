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

`Verifier::verify` returns the optional identifier-list reference in
`VerifiedClaims::identifier_list` without fetching the list. To check a document
for revocation, supply your own `IdentifierListClient` and call
`reference.evaluate(&client, now).await?`. A successful check returns
`IdentifierListStatus::Revoked` or `IdentifierListStatus::NotRevoked`.

The verifier always enforces an explicit identifier-list certificate in the
signed MSO. If the MSO omits it, the behavior depends on issuer trust.

- With configured trust, the verifier uses the document signer's immediate
  issuer from the validated path. If that path has no issuer, `evaluate()`
  fails before fetching the list.
- With `trust: None`, the verifier ignores the document's issuing CA even if
  the document includes it. It checks the token signature using the list's
  own protected `x5chain` and checks the URI, audience and validity period.
  **An unrelated signer can supply a list that passes these checks.**

Only use this mode when unauthenticated results are acceptable. Enforce the
client's URI policy before sending requests or following redirects.

To manage caching yourself, use
`reference.fetch(&client).await?` to fetch a parsed token you can keep in
memory, or use `ParsedIdentifierListToken::parse` with CWT bytes from your cache.

```rust
let status = token.verify_with_certificate(reference, now)?;
let timing = token.timing();
```

Verify the token for each reference before using its status or timing claims.
Use `iat` for freshness checks and `exp`, `ttl`, and the fetch time to schedule cache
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
