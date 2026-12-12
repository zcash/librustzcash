# pczt

This library implements the Partially Created Zcash Transaction (PCZT) format.
This format enables splitting up the logical steps of creating a Zcash transaction
across distinct entities. The entity roles roughly match those specified in
[BIP 174: Partially Signed Bitcoin Transaction Format] and [BIP 370: PSBT Version 2],
with additional Zcash-specific roles.

[BIP 174: Partially Signed Bitcoin Transaction Format]: https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
[BIP 370: PSBT Version 2]: https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki

## Scope

A PCZT holds global fields and one bundle for each pool of a Zcash transaction:
transparent, Sapling, Orchard, and Ironwood. The protocol crates define the types that
give a bundle's values their meaning: `zcash_transparent` for the transparent pool,
`sapling-crypto` for the Sapling pool, and `orchard` for the Orchard and Ironwood pools.

This crate provides the operations on a PCZT that need none of the protocol types:

- the data model, which holds each bundle's values in the form that the PCZT encodings
  carry;
- the encoding and decoding of each PCZT version;
- checks of the rules for the whole transaction;
- the merging of PCZTs, and the removal of fields from a PCZT;
- the PCZT roles. Each role applies these operations to a PCZT, and calls the protocol
  crates for every other operation.

The protocol crates, and `zcash_primitives` for the transaction as a whole, provide
every operation that needs the protocol types:

- parsing a bundle into the protocol crate's types;
- interpreting scripts, keys, commitments, key derivation paths, and addresses;
- computing signature hashes, signing, proving, and finalizing spends.

The "Scope" section of the crate's API documentation lists how the roles call the
protocol crates.

## License

Licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

