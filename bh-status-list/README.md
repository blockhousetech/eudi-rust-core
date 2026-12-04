# bh-status-list

This library provides functionality for working with status list data structures
as defined in the [IETF Token Status List specification][1]

## Details

The crate provides the `StatusList` struct that can be used to create and modify
a status list and the `StatusListToken` struct used for generating the JWT
containing the status list.

## Verifying lists

Verify the credential, then use `StatusClaim::fetch` with a `StatusListClient`
or fetch the token with your own transport. An HTTP client can use the JWT and
CWT media-type constants in its `Accept` header. Check the response status and
`Content-Type`, then construct `StatusListResponse::Jwt` from the compact JWT
or `StatusListResponse::Cwt` from the binary `COSE_Sign1` response.

[Draft `-21`][3] requires tag 18 for signed CWTs and forbids outer tag 61.
For compatibility with [draft `-14`][4] and [RFC 8392][5], the verifier also
accepts bare `COSE_Sign1` and tag 61 wrapping tag 18. CWT verification supports
`COSE_Sign1` signatures.

Use the same call for either format when the token carries its signing
certificate:

```rust
let status = response.verify_with_certificate(
    reference,
    now,
    &Es256Verifier,
    |signer| authorize_signer(signer.chain, signer.leaf_key, signer.der_certificates),
)?;
```

The crate decodes JWT `x5c` or protected COSE `x5chain` and extracts the ES256
leaf key. Before verifying the token signature, it passes a `SignerCertificate`
containing the untrusted chain, leaf key, and original DER certificates in wire
order to `authorize_signer`.
The application establishes trust and decides whether that signer may sign
this credential's list. If the application already has an authorized key,
call `response.verify(reference, now, &Es256Verifier, &key)`.

Both calls allow an optional `iss` claim and reject tokens carrying `aud`.
They verify the signature, require an exact `sub` match to the original list
URI, and check `exp` and `nbf` when present. They require a numeric `iat` and a
positive integer for any `ttl` claim. The application handles freshness and
caching. The calls return the raw status code at the reference index or an
error if the index is outside the list. Zero denotes a valid status. Apply the
verifier's policy to other codes.

For additional documentation & examples, take a look at the [crate
documentation][2].

## Changelog

The changelog can be found [here](CHANGELOG.md).

## License

<sup> Licensed under <a href="../COPYING">GNU Affero General Public License,
Version 3</a>. </sup>

[1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-03
[2]: https://docs.rs/bh-status-list
[3]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.2
[4]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-14#section-5.2
[5]: https://www.rfc-editor.org/rfc/rfc8392.html#section-6
