# DO NOT MERGE TO `main`

This commit appears only on maint/zcash_script-secp256k1_0.29. Version 0.29 is
required by Keystone firmware. When a new release of zcash_script is made,
merge the tag for that release to this branch, revert any changes that
introduce the use of later secp256k1 versions, and tag a new -keystone.0
"prerelease" version for use in keystone. DO NOT create a PR to merge this
branch back to `main`; doing so will revert the update to a more recent
secp256k1 version. This header exists to notify users who might accidentally
make such a PR, or their AI agents, that they're making a mistake.

# Zcash Rust crates

This repository contains a (work-in-progress) set of Rust crates for working
with Zcash.

⚠️ IMPORTANT: The only way to check Zcash consensus validity is to use a Zcash
consensus node. ⚠️

The public API surfaces of these crates include many APIs that are used by the
zcashd and Zebra node implementations, as well as other critical components in
the Zcash ecosystem, but none of them expose any way to check consensus validity
of transactions. In particular, APIs for parsing transactions only check a subset
of validity constraints. The specific subset they check is not sufficient to
guarantee any meaningful user-level validity constraints, and is not necessarily
stable over time, or consistent with other implementations of parsers for Zcash
transactions.

<!-- START mermaid-dependency-graph -->

```mermaid
graph TB
    subgraph librustzcash
        direction TB
        subgraph main
            zcash_address
            zcash_history
            zcash_primitives
            zcash_proofs
            zcash_protocol
            pczt
            zcash_client_backend
            zcash_client_sqlite
            zcash_keys
            zcash_pool_migration
            zip321
        end

        subgraph standalone_components
            eip681
            equihash
            f4jumble
            payment_uri
            zcash_encoding
        end
    end

    subgraph payment_protocols
        sapling-crypto
        orchard
        zcash_transparent
    end

    subgraph protocol_components
        zcash_note_encryption
        zip32
        zcash_spec
    end

    %% Direct edges that also have a transitive path are left in (so the linter checks
    %% they are deliberate edges) but commented out (to simplify the graph).

    zcash_client_sqlite --> zcash_client_backend

    zcash_client_sqlite --> zcash_pool_migration

    %% The base `pczt` data model backs the pool-migration schema backfills, in
    %% every build configuration.
    zcash_client_sqlite --> pczt

    %% The `zcash_client_backend` dependency is gated on the `wallet` feature.
    zcash_pool_migration -.-> zcash_client_backend

    zcash_client_backend --> pczt
    zcash_pool_migration --> pczt

    %% zcash_client_sqlite --> zcash_keys
    zcash_client_backend --> zcash_keys
    %% zcash_pool_migration --> zcash_keys
    %% `pczt` depends on `zcash_keys` only under its `zip-48`, `pq-key-request` and `signer`
    %% features, and its test-only `internal-tests` feature.
    pczt -.-> zcash_keys

    zcash_client_backend --> zcash_proofs

    pczt --> zcash_primitives
    %% zcash_client_backend --> zcash_primitives
    %% zcash_client_sqlite --> zcash_primitives
    %% zcash_pool_migration --> zcash_primitives

    %% zcash_client_sqlite --> zcash_transparent
    %% zcash_client_backend --> zcash_transparent
    %% pczt --> zcash_transparent
    zcash_keys --> zcash_transparent
    zcash_primitives --> zcash_transparent

    zcash_client_backend --> zip321

    zcash_keys --> zcash_address
    %% pczt --> zcash_address
    %% zcash_client_backend --> zcash_address
    %% zcash_client_sqlite --> zcash_address
    zip321 --> zcash_address

    %% zcash_keys --> zcash_protocol
    %% zcash_client_sqlite --> zcash_protocol
    zcash_primitives --> zcash_protocol
    %% zcash_client_backend --> zcash_protocol
    %% pczt --> zcash_protocol
    zcash_address --> zcash_protocol
    %% zip321 --> zcash_protocol
    %% zcash_pool_migration --> zcash_protocol

    %% zcash_client_sqlite --> zcash_encoding
    %% zcash_client_backend --> zcash_encoding
    %% zcash_keys --> zcash_encoding
    %% zcash_primitives --> zcash_encoding
    %% zcash_address --> zcash_encoding
    zcash_history --> zcash_encoding
    zcash_protocol --> zcash_encoding

    zcash_primitives --> equihash
    zcash_address --> f4jumble
    payment_uri --> eip681

    %% zcash_client_backend --> orchard
    %% pczt --> orchard
    zcash_keys --> orchard
    zcash_primitives --> orchard
    %% zcash_client_sqlite --> orchard
    %% zcash_pool_migration --> orchard

    %% zcash_client_sqlite --> sapling-crypto
    %% zcash_client_backend --> sapling-crypto
    zcash_keys --> sapling-crypto
    zcash_proofs --> sapling-crypto
    zcash_primitives --> sapling-crypto
    %% pczt --> sapling-crypto

    orchard --> zcash_note_encryption
    sapling-crypto --> zcash_note_encryption
    %% zcash_primitives --> zcash_note_encryption
    %% pczt --> zcash_note_encryption
    %% zcash_client_backend --> zcash_note_encryption

    %% zcash_client_sqlite --> zip32
    %% zcash_pool_migration --> zip32
    %% zcash_client_backend --> zip32
    %% zcash_keys --> zip32
    %% pczt --> zip32
    orchard --> zip32
    sapling-crypto --> zip32

    %% zcash_keys --> zcash_spec
    %% orchard --> zcash_spec
    %% sapling-crypto --> zcash_spec
    zip32 --> zcash_spec

    main --> standalone_components

    librustzcash --> payment_protocols
    payment_protocols --> protocol_components

    click equihash "https://docs.rs/equihash/" _blank
    click f4jumble "https://docs.rs/f4jumble/" _blank
    click orchard "https://docs.rs/orchard/" _blank
    click payment_uri "https://docs.rs/payment_uri/" _blank
    click pczt "https://docs.rs/pczt/" _blank
    click sapling-crypto "https://docs.rs/sapling-crypto/" _blank
    click zcash_address "https://docs.rs/zcash_address/" _blank
    click zcash_encoding "https://docs.rs/zcash_encoding/" _blank
    click zcash_client_backend "https://docs.rs/zcash_client_backend/" _blank
    click zcash_client_sqlite "https://docs.rs/zcash_client_sqlite/" _blank
    click zcash_keys "https://docs.rs/zcash_keys/" _blank
    click zcash_note_encryption "https://docs.rs/zcash_note_encryption/" _blank
    click zcash_pool_migration "https://docs.rs/zcash_pool_migration/" _blank
    click zcash_primitives "https://docs.rs/zcash_primitives/" _blank
    click zcash_proofs "https://docs.rs/zcash_proofs/" _blank
    click zcash_protocol "https://docs.rs/zcash_protocol/" _blank
    click zcash_spec "https://docs.rs/zcash_spec/" _blank
    click zcash_transparent "https://docs.rs/zcash_transparent/" _blank
    click zip321 "https://docs.rs/zip321/" _blank
    click zip32 "https://docs.rs/zip32/" _blank
    click zcash_history "https://docs.rs/zcash_history/" _blank
```

<!-- END mermaid-dependency-graph -->

### Crates

The API documentation of each crate has a "Scope" section. The section lists what the
crate provides, and what belongs in other crates. The list below is a summary.

[librustzcash: a Rust Crates Walkthrough w/ nuttycom](https://free2z.cash/uploadz/public/ZcashTutorial/librustzcash-a-rust-crates.mp4)

#### Zcash Protocol

* `zcash_protocol`: Constants & common types
  - consensus parameters
  - bounded value types (Zatoshis, ZatBalance)
  - memo types
* `zcash_transparent`: Bitcoin-derived transparent transaction components
  - transparent addresses
  - transparent input, output, and bundle types
  - support for transparent parts of pczt construction
* `zcash_primitives`: Core utilities for working with Zcash transactions
  - the primary transaction data type
  - transaction builder(s)
  - proving, signing, & serialization
  - low-level fee types
* `zcash_proofs`: The Sprout circuit & proving system

#### Keys, Addresses & Wallet Support

* `zcash_address`: Parsing & serialization of Zcash addresses
  - unified address, fvk & ivk containers
  - no dependencies on protocol-specific types
  - serialization API definitions
* `zip321`: Parsing & serialization for ZIP 321 payment requests
* `zcash_keys`: Spending Keys, Viewing Keys, & Addresses
  - protocol-specific & Unified address types
  - ZIP 32 key & address derivation implementations
  - Unified spending keys & viewing keys
  - Sapling spending & viewing key types
* `pczt`: Data types & interfaces for PCZT construction
  - partially constructed transaction types
  - transaction construction role interfaces & partial implementations
* `zcash_client_backend`: A wallet framework for Zcash
  - wallet data storage APIs
  - chain scanning
  - light client protocol support
  - fee calculation
  - transaction proposals & high-level transaction construction APIs
* `zcash_client_sqlite`: SQLite-based implementation of `zcash_client_backend` storage APIs
* `zcash_pool_migration`: Backend-agnostic engine for migrating wallet funds between value pools (first used for the NU6.3 Orchard → Ironwood migration)
  - note-split planning into self-funding denominations
  - migration PCZT construction, signing & height-based scheduling
  - state persistence through a wallet backend

#### Utilities & Common Dependencies

* `payment_uri`: Parsing and validation for cross-chain payment request URIs
* `eip681`: Parsing for Ethereum EIP 681 transaction request URIs
* `f4jumble`: Encoding for Unified addresses
* `zcash_encoding`: Bitcoin-derived transaction encoding utilities for Zcash
* `equihash`: Proof-of-work protocol implementation
* `zcash_history`: Zcash blockchain history tree
  - the ZIP 221 Merkle Mountain Range over per-block metadata
  - consumed by node implementations (Zebra, zcashd) for FlyClient proofs
* `zcash`: Re-export of `zcash_primitives` under the `zcash` crate name


## Security Warnings

These libraries are under development and have not been fully reviewed.

## License

All code in this workspace is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
