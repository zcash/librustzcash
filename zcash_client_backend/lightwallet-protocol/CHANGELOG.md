# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v0.7.0] - 2026-12-14

The PQ transaction layout (PQ input and output lists in the v7 transparent
bundle) is specified in [ZIP 248](https://zips.z.cash/zip-0248) and
[ZIP 273](https://zips.z.cash/zip-0273).

### Added
- `compact_formats.CompactPqTxOut`, which represents an output of the
  post-quantum (PQ) output list of a v7 transaction's transparent bundle. Its
  `index` is the output's index `n + j` in its transaction's outpoint space.
  Its fields are `value` (1), `format` (2), `scheme` (3), `commitment` (4) and
  `index` (5).
- `compact_formats.CompactTx` has added fields `pqVin` and `pqVout`, which
  represent the PQ inputs and outputs of the transparent bundle.
- `service.PoolType` has added value `PQ_TRANSPARENT`, which selects `pqVin`
  and `pqVout`. A server that does not serve PQ transparent data must reject a
  `GetBlockRange` or `GetMempoolTx` request that names it.
- `service.LightdInfo` has added field `pqTransparentSupport` (19). It is true
  when the transparent address methods accept PQ addresses.
- `service.LightdInfo` has added field `pqCompactSupport` (20). It is true
  when compact RPCs serve `CompactTx.pqVin` and `CompactTx.pqVout` for v7
  transactions. Clients must check it before trusting a PQ compact scan.
- `service.PqOutputData`, which holds the `format`, `scheme` and `commitment`
  of a PQ transparent output.
- `service.GetAddressUtxosReply` has added field `pq` (7), which is present
  only for a PQ coin.

### Changed
- `GetBlock` returns `pqVin` and `pqVout` when `pqCompactSupport` is true.
  `GetBlockRangeNullifiers` ignores `PQ_TRANSPARENT`.
- PQ receivers have a 33-byte `scheme || commitment` payload under typecode
  `0x04`. ZIP 273 format 0 commits to the body using
  `BLAKE2b-256("ZcashIP273Script", body)`. When `pqCompactSupport` is false,
  `GetBlockRange` and `GetMempoolTx` return `UNIMPLEMENTED` for requests
  naming `PQ_TRANSPARENT`.
- `CompactTxIn.prevoutIndex` is documented as an index in the outpoint space,
  which PQ outputs share with transparent outputs.
- `CompactTx.fee` documents the explicit fee of a v7 transaction: the negated
  fee-bundle delta, available to stateless servers too. A coinbase
  transaction pays no fee.
- The address arguments of `GetTaddressTxids`, `GetTaddressTransactions`,
  `GetTaddressBalance`, `GetTaddressBalanceStream`, `GetAddressUtxos` and
  `GetAddressUtxosStream` may be PQ addresses when
  `LightdInfo.pqTransparentSupport` is true. A PQ lookup address is a ZIP 316
  Revision 2 Unified Address (`tu`, `tutest` or `turegtest`) whose only
  receiver is one PQ receiver, typecode 0x04 (provisional); valid metadata
  items may also be present. Address Expiry items are accepted and ignored;
  strings over 256 characters are rejected. A
  `GetAddressUtxosReply` for a PQ coin names the key by its canonical address
  (lowercase, without metadata), has an empty `script`, sets `pq`, and its
  `index` is the outpoint index `n + j`. A server without PQ address support
  returns `UNIMPLEMENTED` for a valid PQ lookup address. Clients must check
  `pqTransparentSupport` before they send one.
- PQ address history includes both funding and spending transactions in the
  requested range, even if a spent output was created before the range.
  Servers fail rather than return partial PQ history.

## [v0.6.0] - 2026-10-19

### Added
- `service.CompactTxStreamer` has added rpc `GetStandardFee`, returning the
  new `service.StandardFee` message (`feeZat`, `estimatorVersion`): the ZIP
  317 marginal fee in zatoshis per logical action and the backend
  fee-estimator version. Servers whose backend lacks the `getstandardfee`
  JSON-RPC return `Unimplemented`.

## [v0.5.0] - 2026-06-30

### Added
- `compact_formats.ChainMetadata` has added field `ironwoodCommitmentTreeSize`.
- `compact_formats.CompactTx` has added field `ironwoodActions`, which may be
  used to represent Ironwood action data.
- `service.PoolType` has added value `IRONWOOD`.
- `service.ShieldedProtocol` has added value `ironwood`.
- `service.TreeState` has added field `ironwoodTree`, which represents the
  Ironwood commitment tree state.

### Changed
- Documentation has been updated throughout to reflect that the Ironwood pool
  is included in the shielded pools that service methods return data for by
  default. See [#29](https://github.com/zcash/lightwallet-protocol/pull/29).

### Removed
- `compact_formats.CompactBlock.protoVersion` has been removed. The field
  number `1` and name `protoVersion` are now reserved. See
  [#25](https://github.com/zcash/lightwallet-protocol/issues/25).

## [v0.4.1] - 2026-02-20

### Added
- `README.md`

### Changed
- Designate `GetBlockNullifiers` and `GetBlockRangeNullifiers` as deprecated
- Document `GetBlock` transparent data behavior
- Clarify documentation of `GetBlockNullifiers` and `GetBlockRangeNullifiers`

## [v0.4.0] - 2025-12-03

### Added
- `compact_formats.CompactTxIn`
- `compact_formats.TxOut`
- `service.PoolType`
- `service.LightdInfo` has added fields `upgradeName`, `upgradeHeight`, and
  `lightwalletProtocolVersion`
- `compact_formats.CompactTx` has added fields `vin` and `vout`,
  which may be used to represent transparent transaction input and output data.
- `service.BlockRange` has added field `poolTypes`, which allows
  the caller of service methods that take this type as input to cause returned
  data to be filtered to include information only for the specified protocols.
  For backwards compatibility, when this field is set the default (empty) value,
  servers should return Sapling and Orchard data. This field is to be ignored
  when the type is used as part of a `service.TransparentAddressBlockFilter`.

### Changed
- The `hash` field of `compact_formats.CompactTx` has been renamed to `txid`.
  This is a serialization-compatible clarification, as the index of this field
  in the .proto type does not change.
- `service.Exclude` has been renamed to `service.GetMempoolTxRequest` and has
  an added `poolTypes` field, which allows the caller of this method to specify
  which pools the resulting `CompactTx` values should contain data for.

### Deprecated
- `service.CompactTxStreamer`:
    - The `GetBlockNullifiers` and `GetBlockRangeNullifiers` methods are
      deprecated.

## [v0.3.6] - 2025-05-20

### Added
- `service.LightdInfo` has added field `donationAddress`
- `service.CompactTxStreamer.GetTaddressTransactions`. This duplicates
  the `GetTaddressTxids` method, but is more accurately named.

### Deprecated
- `service.CompactTxStreamer.GetTaddressTxids`. Use `GetTaddressTransactions`
  instead.

## [v0.3.5] - 2023-07-03

### Added
- `compact_formats.ChainMetadata`
- `service.ShieldedProtocol`
- `service.GetSubtreeRootsArg`
- `service.SubtreeRoot`
- `service.CompactTxStreamer.GetBlockNullifiers`
- `service.CompactTxStreamer.GetBlockRangeNullifiers`
- `service.CompactTxStreamer.SubtreeRoots`

### Changed
- `compact_formats.CompactBlock` has added field `chainMetadata`
- `compact_formats.CompactSaplingOutput.epk` has been renamed to `ephemeralKey`

## [v0.3.4] - UNKNOWN

### Added
- `service.CompactTxStreamer.GetLatestTreeState`

## [v0.3.3] - 2022-04-02

### Added
- `service.TreeState` has added field `orchardTree`

### Changed
- `service.TreeState.tree` has been renamed to `saplingTree`

## [v0.3.2] - 2021-12-09

### Changed
- `compact_formats.CompactOrchardAction.encCiphertext` has been renamed to
  `CompactOrchardAction.ciphertext`

## [v0.3.1] - 2021-12-09

### Added
- `compact_formats.CompactOrchardAction`
- `service.CompactTxStreamer.GetMempoolTx` (removed in 0.3.0) has been reintroduced.
- `service.Exclude` (removed in 0.3.0) has been reintroduced.

### Changed
- `compact_formats.CompactSpend` has been renamed `CompactSaplingSpend`
- `compact_formats.CompactOutput` has been renamed `CompactSaplingOutput`

## [v0.3.0] - 2021-07-23

### Added
- `service.CompactTxStreamer.GetMempoolStream`

### Removed
- `service.CompactTxStreamer.GetMempoolTx` has been replaced by `GetMempoolStream`
- `service.Exclude` has been removed as it is now unused.

## [v0.2.4] - 2021-01-14

### Changed
- `service.GetAddressUtxosArg.address` has been replaced by the
  repeated field `addresses`. This is a [conditionally-safe](https://protobuf.dev/programming-guides/proto3/#conditionally-safe-changes)
  format change.
- `service.GetAddressUtxosReply` has added field `address`

## [v0.2.3] - 2021-01-14

### Added
- `service.LightdInfo` has added fields:
  - `estimatedHeight`
  - `zcashdBuild`
  - `zcashdSubversion`

## [v0.2.2] - 2020-10-22

### Added
- `service.TreeState`
- `service.GetAddressUtxosArg`
- `service.GetAddressUtxosReply`
- `service.GetAddressUtxosReplyList`
- `service.CompactTxStreamer.GetTreeState`
- `service.CompactTxStreamer.GetAddressUtxos`
- `service.CompactTxStreamer.GetAddressUtxosStream`

## [v0.2.1] - 2020-10-06

### Added
- `service.Address`
- `service.AddressList`
- `service.Balance`
- `service.Exclude`
- `service.CompactTxStreamer.GetTaddressBalance`
- `service.CompactTxStreamer.GetTaddressBalanceStream`
- `service.CompactTxStreamer.GetMempoolTx`
- `service.LightdInfo` has added fields:
  - `gitCommit`
  - `branch`
  - `buildDate`
  - `buildUser`

## [v0.2.0] - 2020-04-24

### Added
- `service.Duration`
- `service.PingResponse`
- `service.CompactTxStreamer.Ping`

### Removed
- `service.TransparentAddress` was removed (it was unused in any service API).

## [v0.1.1] - 2019-11-27

### Added
- `service.Empty`
- `service.LightdInfo`
- `service.TransparentAddress`
- `service.TransparentAddressBlockFilter`
- `service.CompactTxStreamer.GetTaddressTxids`
- `service.CompactTxStreamer.GetLightdInfo`
- `service.RawTransaction` has added field `height`

## [v0.1.0] - 2019-09-19

Initial release
