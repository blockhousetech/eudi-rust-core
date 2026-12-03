# bh-status-list

This library provides functionality for working with status list data structures
as defined in the [IETF Token Status List specification][1].

## Creating lists

Use `StatusListInternal` to build and update lists, and `StatusListToken` to issue
JWT Status List Tokens.

## Verifying lists

`StatusClaim::evaluate` fetches a JWT and checks the credential's status in one
call. Use it when you know the signing key before fetching and require the
token's `iss` to match the credential issuer. `StatusListToken::verify` applies
the same issuer check to a JWT you already have.

Verify the credential, then fetch its list URI. An HTTP client can use the JWT
and CWT media-type constants in its `Accept` header and check the returned
`Content-Type`. Construct `StatusListResponse::Jwt` from the compact JWT or
`StatusListResponse::Cwt` from the binary `COSE_Sign1` response. CWT
verification accepts both draft `-14` and draft `-21` envelopes.

Use the same call for either format when the token carries its signing
certificate:

```rust
let status = response.verify_with_certificate(
    reference,
    now,
    &Es256Verifier,
    |chain, leaf_key, certificates| authorize_signer(chain, leaf_key, certificates),
)?;
```

The crate decodes JWT `x5c` or protected COSE `x5chain` and extracts the leaf
key. The application supplies `authorize_signer` and uses its verified issuer
context to decide whether that chain and key may sign this credential's list.
The callback also receives the original DER certificates in wire order for
rules about the presented chain. If the application already has an authorized
key, call `response.verify(reference, now, &Es256Verifier, &key)`.

Both calls accept an optional `iss`. They verify the signature, list URI, time
claims, and reference index, then return the raw status code. Zero denotes a
valid status. Apply the verifier's policy to other codes.

For additional documentation & examples, take a look at the [crate
documentation][2].

## Changelog

The changelog can be found [here](CHANGELOG.md).

## License

<sup> Licensed under <a href="../COPYING">GNU Affero General Public License,
Version 3</a>. </sup>

[1]: https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21
[2]: https://docs.rs/bh-status-list
