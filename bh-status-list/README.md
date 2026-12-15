# bh-status-list

This library provides functionality for working with status list data structures
as defined in the [IETF Token Status List specification][1]

## Details

The crate provides the `StatusList` struct that can be used to create and modify
a status list and the `jwt::StatusListToken` struct used for generating the JWT
containing the status list. `cwt::StatusListToken` generates signed CWTs using
the same status list and signing backend.

## Verifying lists

Verify the credential, then use `StatusClaim::fetch` with a `StatusListClient`
to obtain a `ParsedStatusListToken`. An HTTP client can use the JWT and
CWT media-type constants in its `Accept` header. Check the response status and
`Content-Type`, then construct `StatusListResponse::Jwt` from the compact JWT
or `StatusListResponse::Cwt` from the binary `COSE_Sign1` response. If you use
your own transport directly, call `StatusListResponse::parse` on that response.

JWT lists are decompressed during parsing. CWT lists are decompressed during
verification. Both formats are limited to 16 MiB of decompressed status bytes.

[Draft `-21`][3] requires tag 18 for signed CWTs and forbids outer tag 61.
For compatibility with [draft `-14`][4] and [RFC 8392][5], the verifier also
accepts bare `COSE_Sign1` and tag 61 wrapping tag 18. CWT verification supports
`COSE_Sign1` signatures.

Use the same call for either format when the token carries its signing
certificate:

```rust
let status = token.verify_with_certificate(
    reference,
    now,
    &Es256Verifier,
    authorize_signer,
)?;
let timing = token.timing();
```

The crate reads JWT `x5c` or protected COSE `x5chain` and extracts the ES256
leaf key. Before verifying the token signature, it passes the untrusted
`bhx5chain::X5Chain` to `authorize_signer`. The application can use
`verify_against_trusted_roots` to validate the chain and must authorize the
leaf for this credential's list. If the application already has an authorized
key, call `token.verify(reference, now, &Es256Verifier, &key)`.

Both calls allow an optional `iss` claim and reject tokens carrying `aud`.
They verify the signature, match `sub` exactly against the URI in the
credential, and check `exp` when present. They require `iat` and a positive
integer for any `ttl` claim. They also check `nbf` when present
under the JWT and CWT rules. [Draft `-21` §8.3][6], [RFC 7519 §4.1.5][7],
[RFC 8392 §3.1.5][8]

The crate reads `iat`, `exp`, and `nbf` as unsigned integer seconds since the
Unix epoch in both JWT and CWT.

After verification, the caller can use `timing.iat` to check the token's age,
`timing.exp` to determine when it expires, and `timing.ttl` to schedule a cache
refresh. Use the fetch time if your policy measures `ttl` from retrieval.
[Draft `-21` §13.7][9]

The optional `timing.nbf` gives the earliest time the token may be accepted.

Both verification methods return the raw status code at the reference index
or an error if the index is outside the list. Zero denotes a valid status.
Apply the verifier's policy to other codes.

For additional documentation & examples, take a look at the [crate
documentation][2].

## Changelog

The changelog can be found [here](CHANGELOG.md).

## License

<sup> Licensed under <a href="../COPYING">GNU Affero General Public License,
Version 3</a>. </sup>

[1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21
[2]: https://docs.rs/bh-status-list
[3]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-5.2
[4]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-14#section-5.2
[5]: https://www.rfc-editor.org/rfc/rfc8392.html#section-6
[6]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-8.3
[7]: https://www.rfc-editor.org/rfc/rfc7519.html#section-4.1.5
[8]: https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1.5
[9]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21#section-13.7
