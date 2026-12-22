# Lean model of input selection

This directory holds a Lean 4 model of the rules that wallet input selection in
`zcash_client_backend` follows. The files cover the closure states of the value pools
and rule V2.

The model consists of executable definitions and theorems about them. The example
modules hold examples that Lean checks during the build. The root module
`InputSelection` and the four model modules import no example module. `lake build`
checks every example module, because the glob `InputSelection.*` of `lakefile.toml`
includes every module under `InputSelection/`.

## Build

Run `lake build --wfail` in this directory. The model needs Lean 4.35.0 (see
`lean-toolchain`) and has no dependencies. `lakefile.toml` sets `autoImplicit` and
`relaxedAutoImplicit` to `false` and `linter.missingDocs` to `true`.

## Files

| Lean file | What it defines |
|---|---|
| `InputSelection.lean` | The root module, which imports the four model modules `Basic`, `Closure`, `Payouts` and `RuleV2`. |
| `InputSelection/Basic.lean` | The value pools (`Pool`), sums over the value pools (`sumPools`, `sumExcept`), spend counts (`SpendCounts`), input totals (`InputTotals`), and amounts in zatoshis with checked construction and checked sums (`Zatoshis`, `MAX_MONEY`). |
| `InputSelection/Closure.lean` | The closure states and their order (`Closure`), what a transaction does in one value pool (`PoolUsage`), the rule of each closure state (`Closure.Rule`), and assignments of closure states (`PoolClosures`). |
| `InputSelection/Payouts.lean` | Payouts (`Payouts`), the shielded change and the change destination (`ShieldedChange`, `ChangeDestination`, `changePool`), the outputs in a value pool (`Payouts.outputCountIn`, `Payouts.outputValueIn`), and the range lemmas for the values in rule V2. |
| `InputSelection/RuleV2.lean` | Rule V2 (`RuleV2.usageIn`, `RuleV2At`, `RuleV2`) and the theorems about rule V2. |
| `InputSelection/Examples/Amounts.lean` | Examples of `Zatoshis` at the boundary of the range. |
| `InputSelection/Examples/ClosureStates.lean` | The closure states under the consensus rules from NU5 until NU6.3, from NU6.3 and from NU8, and examples of the rule of each closure state. |
| `InputSelection/Examples/RuleV2Cases.lean` | Examples of transactions for which rule V2 holds or does not hold. |

## Glossary

- **Value pool.** One of the shielded value pools Sapling, Orchard and Ironwood (`Pool`).
- **Pool order.** The order Sapling, Orchard, Ironwood, in which the network upgrades
  introduced the value pools (`Pool.all`).
- **Closure state.** The state of a value pool at the target height of a transaction
  (`Closure`). The four states are open, the first stage of closure, the second stage
  of closure, and not active, in increasing order of strictness. A value pool in the
  first or the second stage of closure is closed. A transaction can spend the notes of a
  value pool in each of the first three states.
- **Output.** In the rules of the closure states, an output in a value pool is a payment
  or a shielded change output. Dummy outputs are not counted.
- **Open.** A closure state with no condition on a transaction in the value pool. The
  constructor is `Closure.notClosed`, because `open` is a keyword of Lean.
- **First stage of closure.** A closure state in which the outputs of a transaction in
  the value pool must be worth zero, or strictly less than the spends of the
  transaction in the value pool.
- **Second stage of closure.** A closure state in which a transaction must have no
  output in the value pool, also none of the value zero. A node cannot tell an output of
  the value zero from any other output. If the proofs of the value pool are unsound, a
  person can create an output whose value exceeds what the transaction spends. In the
  second stage of closure, no transaction has an output in the value pool, so no
  transaction can create such an output there.
- **Not active.** The strictest closure state. A transaction must have no spend and no
  output in the value pool. A value pool is not active before the network upgrade that
  introduces it, and from the network upgrade at which the consensus rules permit
  neither spends from the value pool nor outputs in the value pool.
- **Spend count.** For a set of notes and a value pool, the number of notes of the set
  in that value pool (`SpendCounts`).
- **Input total.** For a set of notes and a value pool, the total value in zatoshis of
  the notes of the set in that value pool (`InputTotals`).
- **Payouts.** The outputs that a transaction must have to pay a payment request: the
  payments in each value pool, the transparent payments, and the ephemeral transparent
  output of ZIP 320. The structure `Payouts` holds, for each value pool, the list of the
  values of the payments there (`Payouts.payments`), and one total for everything else
  that leaves the transaction for the request (`Payouts.outsideValuePools`). The number
  of payments in a value pool is `Payouts.paymentCount`, and their value is
  `Payouts.paymentValue`. A payment of the value zero counts as a payment.
- **ZIP 233 amount.** The value that a transaction removes from circulation under
  ZIP 233. The ZIP 233 amount is not an output. The model counts the ZIP 233 amount in
  `Payouts.outsideValuePools`, together with the transparent payments and the ZIP 320
  output, as part of the value that leaves the transaction.
- **Fee.** The fee `fee` is the fee under the fee rule of the wallet for the layout of
  the transaction, before the wallet adds any part of the surplus to the fee that the
  transaction pays. The balance equation uses that fee. The layout is, for each shielded
  bundle, its spends and outputs, and for the transparent part, its inputs and outputs.
  The numbers of inputs and outputs alone do not fix the fee, because transparent inputs
  of different sizes can have different fees. The model takes the fee as a given
  natural number.
- **`Payouts.outflowExcept`.** For a value pool `x`, the value that leaves the
  transaction apart from the payments in `x`: the payments in the other value pools,
  plus everything else that leaves the transaction for the request, plus the fee.
- **Surplus.** The sum of the input totals, minus the payouts plus the ZIP 233 amount
  (`Payouts.total`), minus the fee. The model represents the surplus as a natural number
  `r` with `sumPools t = po.total + fee + r`. This equation is the balance equation.
- **Shielded change.** The value pool of the shielded change outputs of a transaction,
  and their number, which is at least 1, also when the surplus is 0
  (`ShieldedChange`).
- **Change destination.** The shielded change of a transaction, if the transaction has
  one (`ChangeDestination`). The value `none` covers every transaction without a
  shielded change output: a transaction with transparent change, and a transaction with
  no change output. "The change goes to `x`" means that the shielded change outputs are
  in the value pool `x` (`changePool`).
- **Rule V2.** For every value pool, the rule of its closure state holds for the spends
  and the outputs of the transaction there (`RuleV2`). The spends in a value pool are as
  many notes as the spend count of that value pool, worth the input total of that value
  pool. In the value pool of the shielded change, the outputs are the payments in that
  value pool and the shielded change outputs, worth the payments plus the whole surplus.
  In every other value pool, the outputs are the payments in it. For a transaction
  without a shielded change output, the outputs in every value pool are the payments in
  it, whatever the surplus is.
