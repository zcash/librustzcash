# Lean model of input selection

This directory holds a Lean 4 model of the rules that wallet input selection in
`zcash_client_backend` follows. The files cover the closure states of the value pools,
rule V2, the shielded change outputs of a change mode, rule V1, candidates and change
modes, rules V3 and V0, and the conditions under which a candidate is admissible or
sufficient in a change mode.

The model consists of executable definitions and theorems about them. The example
modules hold examples that Lean checks during the build. The root module
`InputSelection` and the model modules import no example module. `lake build`
checks every example module, because the glob `InputSelection.*` of `lakefile.toml`
includes every module under `InputSelection/`.

## Build

Run `lake build --wfail` in this directory. The model needs Lean 4.35.0 (see
`lean-toolchain`) and has no dependencies. `lakefile.toml` sets `autoImplicit` and
`relaxedAutoImplicit` to `false` and `linter.missingDocs` to `true`.

## Files

| Lean file | What it defines |
|---|---|
| `InputSelection.lean` | The root module, which imports the model modules `Basic`, `Closure`, `Payouts`, `RuleV2`, `Lists`, `ChangeOutputs`, `RuleV1`, `ChangeThreshold`, `Mode` and `Admissible`. |
| `InputSelection/Basic.lean` | The value pools (`Pool`), sums over the value pools (`sumPools`, `sumExcept`), spend counts (`SpendCounts`), input totals (`InputTotals`), and amounts in zatoshis with checked construction and checked sums (`Zatoshis`, `MAX_MONEY`). |
| `InputSelection/Closure.lean` | The closure states and their order (`Closure`), what a transaction does in one value pool (`PoolUsage`), the rule of each closure state (`Closure.Rule`), and assignments of closure states (`PoolClosures`). |
| `InputSelection/Payouts.lean` | Payouts (`Payouts`), the shielded change and the change destination (`ShieldedChange`, `ChangeDestination`, `changePool`), the outputs in a value pool (`Payouts.outputCountIn`, `Payouts.outputValueIn`), and the range lemmas for the values in rule V2. |
| `InputSelection/RuleV2.lean` | Rule V2 (`RuleV2.usageIn`, `RuleV2At`, `RuleV2`), the forms of rule V2 (`RuleV2Forms`), and the theorems about rule V2. |
| `InputSelection/Lists.lean` | Lemmas and functions for lists of natural numbers (namespace `InputSelection.ListNat`): sums, `addToFirst`, and the comparison at each position `PointwiseLe`. |
| `InputSelection/ChangeOutputs.lean` | Splits with their checked construction (`Split`, `Split.ofList?`), the shielded change outputs of a change mode (`ChangeOutputs`), their number (`ChangeOutputs.count`) and their shielded change (`ChangeOutputs.toShieldedChange`), and the division of an amount among the outputs of a split (`SplitDivision`, `SplitDivision.divide`). |
| `InputSelection/RuleV1.lean` | The settings of rule V1 (`DustAction`, `DustOutputPolicy`, `ChangeSettings`), rule V1 (`ruleV1`, `RuleV1Result`, `RuleV1Admits`), and the theorems about rule V1. |
| `InputSelection/ChangeThreshold.lean` | The change threshold (`changeThreshold`, `changeThreshold?`), the condition for listing a change mode (`ChangeOutputs.Listable`), and their theorems, among them `ruleV1Admits_iff_changeThreshold`. |
| `InputSelection/Mode.lean` | Sets of value pools (`PoolSet`), candidates (`Candidate`, `Candidate.sources`, `Candidate.CountsAgree`), change targets (`ChangeTarget`), change modes (`ChangeMode`) with their change target, change destination, rule V1 (`ChangeMode.RuleV1Admits`, `ChangeMode.applyRuleV1`) and change threshold (`ChangeMode.changeThreshold`), the context of rules V0 to V3 (`RuleContext`), and the facts about the context that the wallet guarantees (`RuleContext.Guarantees`). |
| `InputSelection/Admissible.lean` | Rule V3 (`RuleV3`), rule V0 (`RuleV0`), the surplus of a candidate and its checked form (`RuleContext.surplus`, `RuleContext.surplus?`), rule V2 at the surplus (`RuleContext.RuleV2Holds`), admissible and sufficient candidates (`Admissible`, `Sufficient`), and their theorems. |
| `InputSelection/Examples/Amounts.lean` | Examples of `Zatoshis` at the boundary of the range. |
| `InputSelection/Examples/ClosureStates.lean` | The closure states under the consensus rules from NU5 until NU6.3, from NU6.3 and from NU8, and examples of the rule of each closure state. |
| `InputSelection/Examples/RuleV2Cases.lean` | Examples of transactions for which rule V2 holds or does not hold. |
| `InputSelection/Examples/RuleV1Cases.lean` | Results of rule V1 for one change output under each dust action, results for splits, and an example of rule V1 after rule V2. |
| `InputSelection/Examples/AdmissibleCases.lean` | Candidates on both sides of rules V3, V0, V2 and V1, admissible and sufficient candidates, a context with change only in a value pool in the first stage of closure, and contexts that each break one guarantee. |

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
- **Surplus.** The sum of the input totals, minus the sum of the payouts and the ZIP 233
  amount (`Payouts.total`), minus the fee. The model represents the surplus as a natural
  number `r` with `sumPools t = po.total + fee + r`. This equation is the balance
  equation.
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
- **Change mode.** Where the change of a transaction goes, and in how many outputs
  (`ChangeMode`). In this model every change mode has shielded change outputs in one value
  pool (`ChangeMode.shielded`): one change output, or a split into two or more change
  outputs (`ChangeOutputs`). A change output can have the value zero. The change
  destination of a change mode is `ChangeMode.destination`.
- **Split.** A change mode with two or more change outputs (`Split`,
  `ChangeOutputs.split`). A split has a least value for each of its outputs, in the order
  of the outputs, largest first. `Split.ofList?` builds a split from a list, and returns
  `none` for a list with fewer than two elements or not in that order. The wallet gives
  each output of a split at least its least value. The wallet divides the rest of the
  surplus in equal parts, or adds all of the rest to the first output (`SplitDivision`).
  With equal parts, the first output also receives the remainder of the integer
  division.
- **Dust action.** What the wallet does with a surplus that is positive and less than
  the policy dust threshold, when the change mode has one shielded change output
  (`DustAction`): `reject`, `allowDustChange` or `addDustToFee`. The three actions are
  those of `DustAction` in `zcash_client_backend`. The result for a split does not
  depend on the dust action.
- **Policy dust threshold.** A setting of the wallet in zatoshis, which can be zero
  (`DustOutputPolicy.dustThreshold`). The structure `DustOutputPolicy` holds the dust
  action and the policy dust threshold.
- **`maxSurplusToFee`.** A cap in zatoshis. The wallet adds a surplus to the fee only if
  the surplus is at most `maxSurplusToFee`. The surplus that the wallet adds to the fee
  is also less than the policy dust threshold. The wallet sets `maxSurplusToFee` to ten
  times the least ZIP 317 fee of any transaction at the target height.
- **Settings of rule V1.** The dust output policy, `maxSurplusToFee`, and the way in
  which the wallet divides an amount among the outputs of a split (`ChangeSettings`).
- **Rule V1.** The rule by which the wallet decides what to do with the surplus
  (`ruleV1`). For one change output, the wallet admits every surplus, except a surplus
  that is positive and less than the policy dust threshold under `reject`. The change
  output is worth the surplus, and the transaction pays the fee. Under `addDustToFee`,
  the wallet adds to the fee a surplus that is less than the policy dust threshold and
  at most `maxSurplusToFee`, and the change output is worth zero. For a split, the
  wallet admits a surplus of at least the sum of the least values, and the transaction
  pays the fee. `RuleV1Admits` is the condition under which the wallet admits a surplus.
  The function `ruleV1` computes with natural numbers. A caller that stores its result
  as amounts of type `Zatoshis` must check the range.
- **Change threshold.** A value of a change mode (`changeThreshold`). For one change
  output, the change threshold is the policy dust threshold under `reject`, and zero
  under the other two dust actions. For a split, the change threshold is the sum of the
  least values. The wallet admits every surplus of at least the change threshold. Below
  the change threshold, the wallet admits only the surplus 0, and only for one change
  output. When the change threshold exceeds `MAX_MONEY`, the change threshold has no
  value of type `Zatoshis` (`changeThreshold?`).
- **List a change mode.** The change strategy of the wallet is its implementation of
  `ChangeStrategy` of the crate `zcash_client_backend`. The change strategy of the
  wallet lists a change mode when the change strategy includes the change mode among the
  change modes that the wallet may use for a transaction.
- **Condition for listing a change mode.** The change strategy of the wallet lists a
  split only if the dust action is `allowDustChange`, or each least value is at least
  the policy dust threshold (`ChangeOutputs.Listable`). The change strategy can list one
  change output under every dust action. The wallet does not test this condition when
  it applies rule V1.
- **Set of value pools.** A function from the value pools to `Bool` (`PoolSet`). The
  value pool `x` is in the set `s` when `s x = true`.
- **Candidate.** A set of notes that the wallet evaluates during input selection
  (`Candidate`). The model represents a candidate by its spend counts and its input
  totals.
- **Source value pool.** A value pool in which the spend count of a candidate is
  positive (`Candidate.sources`). For a transaction, a value pool from which the
  transaction spends at least one note.
- **Agreement of the spend counts and the input totals.** For every value pool, the spend
  count of a candidate is 0 exactly when the input total of the candidate is 0
  (`Candidate.CountsAgree`). The spend counts and the input totals of a set of notes agree
  when every note of the set is worth more than 0.
- **Usable value pool.** A value pool whose closure state is not "not active", whose
  bundle a transaction of the version that the wallet creates can have, and for which
  the wallet can compute an anchor at the anchor height (`RuleContext.usable`).
- **Value pools in which the account can receive change.** The usable value pools for
  which the account has a receiver, and that are not in the second stage of closure
  (`RuleContext.canReceiveChange`).
- **Mode fee.** For a change mode and spend counts, the fee under the fee rule of the
  wallet for the layout of a transaction with that change mode and those spend counts
  (`RuleContext.modeFee`). The model takes the mode fee as a given function. The mode
  fee is the fee that rule V1 takes as its argument `fee`, and the fee of the balance
  equation.
- **Change modes that the change strategy lists.** For a set of source value pools, the
  list of change modes that the change strategy of the wallet lists, most preferred
  first (`RuleContext.changeModes`). The change strategy has other inputs besides the
  set of source value pools. A context holds the list that the change strategy returns
  for one fixed choice of those other inputs, and every use of one context refers to
  that one list. Rule V3 uses only the change targets of the listed change modes.
- **Context of the rules.** The values that the wallet uses when it applies rules V0 to
  V3, for one evaluation of a candidate (`RuleContext`): the closure states, the
  payouts, the settings of rule V1, the usable value pools, the value pools in which the
  account can receive change, the mode fee, and the change modes that the change
  strategy lists.
- **Guarantees of the context.** Six facts about the context that the wallet guarantees
  before it applies rules V0 to V3 (`RuleContext.Guarantees`). No usable value pool is in
  the state "not active". Every value pool that holds a payment is usable. No value pool
  in the second stage of closure holds a payment, also none of the value zero. The
  account can receive change only in a usable value pool that is not in the second stage
  of closure. Every change mode that the change strategy lists has its change in a value
  pool in which the account can receive change. A change mode that the change strategy
  lists has its change in a value pool in the first stage of closure only if that value
  pool is a source value pool. The facts about listed change modes constrain only change
  modes with shielded change outputs.
- **Change target.** The kind of change of a change mode, and for shielded change the
  value pool of the change outputs (`ChangeTarget`, `ChangeMode.target`). The number of
  change outputs and their least values are not part of the change target. Rule V2 uses
  the change destination, and the wallet compares change targets under rule V3.
  Transparent change and no change output have the same change destination `none`. The
  change target is the value that the wallet compares under rule V3, so these two kinds
  of change can have different change targets. In this model every change target is
  shielded change in one value pool.
- **One change output.** A change mode with exactly one change output
  (`ChangeMode.IsOneOutput`).
- **Rule V3.** For the source value pools of the candidate, the change strategy of the
  wallet lists a change mode with the change target of the change mode (`RuleV3`). Rule
  V3 depends on the change target alone, not on the number of change outputs or their
  least values.
- **Rule V0.** The payouts with the ZIP 233 amount, plus the mode fee, are worth at most
  the sum of the input totals of the candidate (`RuleV0`).
- **Surplus of a candidate.** For a candidate in a change mode, the sum of the input
  totals, minus `Payouts.total`, minus the mode fee (`RuleContext.surplus`). The value is a
  natural number, and it is the surplus only when rule V0 holds. Under rule V0 the
  balance equation holds for it (`ruleV0_balance`). The checked surplus
  (`RuleContext.surplus?`) is `none` exactly when rule V0 fails.
- **Rule V2 at the surplus.** Rule V2 for a candidate in a change mode, with the surplus
  of the candidate (`RuleContext.RuleV2Holds`).
- **Forms of rule V2.** For every value pool in the first stage of closure, the condition
  of form 1 if the change does not go to the value pool, and the inequality of forms 2
  and 3 if the change goes to the value pool (`RuleV2Forms`). Under the hypotheses of
  `ruleV2_iff_forms`, rule V2 holds exactly when the forms hold.
- **Admissible.** A candidate is admissible in a change mode when rule V3 holds, the sum
  of the input totals is at most `MAX_MONEY`, and rules V0, V2 and V1 hold, with rule V2
  and rule V1 at the surplus of the candidate (`Admissible`). The wallet applies the
  rules in the order V3, V0, V2, V1 and reports the first rule that fails. After rule V3
  and before rule V0, the wallet tests that the sum of the input totals is at most
  `MAX_MONEY`. Only the reported failure depends on the order. The wallet applies the
  rules only to candidates whose source value pools are usable and whose spend counts
  and input totals agree. Neither condition is part of any of the rules.
- **Sufficient.** A candidate is sufficient in a change mode when the candidate is
  admissible in the change mode and its surplus is at least the change threshold of the
  change mode (`Sufficient`).
