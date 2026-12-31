# Glossary of the Lean model

This document holds the terms of the Lean model of wallet input selection, with one entry for each
term. Many entries also name the Lean declarations of their term, in backticks. The entries are
grouped by the parts of the documentation. Within a part, the entries stand in the order in which
the model introduces their terms, so that an entry uses only terms of earlier entries where it can.
The index lists all terms in alphabetical order.

[`README.md`](README.md) describes the model and says how to navigate it. [`modules.md`](modules.md)
describes each Lean file, grouped by the same parts.

## Index

**A** [A search followed by a further search](#a-search-followed-by-a-further-search) ·
[Address of a transparent output](#address-of-a-transparent-output) · [Admissible](#admissible) ·
[Agreement of the fee argument](#agreement-of-the-fee-argument) · [Agreement of the spend counts and
the input totals](#agreement-of-the-spend-counts-and-the-input-totals) ·
[All-funds request](#all-funds-request) · [All-notes call](#all-notes-call) ·
[All-notes candidate](#all-notes-candidate) ·
[Amount above the mode fee](#amount-above-the-mode-fee) ·
[Arrangement ordered most valuable first](#arrangement-ordered-most-valuable-first) ·
[Attempt](#attempt) ·
[Attempt in the value pool of the payments](#attempt-in-the-value-pool-of-the-payments) ·
[Attempt of a proposal with further inputs](#attempt-of-a-proposal-with-further-inputs) ·
[Attempts of a search](#attempts-of-a-search) · [Attempts of the report](#attempts-of-the-report) ·
[Auxiliary fee](#auxiliary-fee)

**B** [Balance of a candidate at its residual](#balance-of-a-candidate-at-its-residual) ·
[Balance test](#balance-test) · [`balanceInMode`](#balanceinmode) ·
[Binary search with errors](#binary-search-with-errors) ·
[Bound of a request on the spend counts](#bound-of-a-request-on-the-spend-counts) ·
[Bound on the size](#bound-on-the-size) · [Bundle style](#bundle-style) ·
[Byte budget](#byte-budget)

**C** [Call](#call) · [Call of the balance function](#call-of-the-balance-function) ·
[Call that returns the error of the fee rule](#call-that-returns-the-error-of-the-fee-rule) ·
[Candidate](#candidate) · [Candidate of a selection](#candidate-of-a-selection) ·
[Candidate of notes](#candidate-of-notes) ·
[Candidate of the first notes of a list](#candidate-of-the-first-notes-of-a-list) ·
[Candidate that is admissible at a residual](#candidate-that-is-admissible-at-a-residual) ·
[Candidate with more value](#candidate-with-more-value) · [Candidates of an attempt with one source
value pool](#candidates-of-an-attempt-with-one-source-value-pool) · [Cap](#cap) ·
[Cap of a transparent input class](#cap-of-a-transparent-input-class) ·
[Change destination](#change-destination) · [Change memo](#change-memo) ·
[Change mode](#change-mode) ·
[Change mode that the wallet reaches](#change-mode-that-the-wallet-reaches) ·
[Change mode without a split](#change-mode-without-a-split) ·
[Change modes that the change strategy lists](#change-modes-that-the-change-strategy-lists) ·
[Change outputs of the list of a change
strategy](#change-outputs-of-the-list-of-a-change-strategy) ·
[Change strategy of the wallet](#change-strategy-of-the-wallet) ·
[Change threshold](#change-threshold) · [Checked mode fee](#checked-mode-fee) ·
[Checked mode fee at the caps](#checked-mode-fee-at-the-caps) ·
[Checked total of a note list](#checked-total-of-a-note-list) ·
[Checks of a request](#checks-of-a-request) · [Choice of counts](#choice-of-counts) ·
[Choice of earlier counts](#choice-of-earlier-counts) ·
[Choice of the change mode](#choice-of-the-change-mode) ·
[Choice of the reason](#choice-of-the-reason) ·
[Class that the transaction excludes](#class-that-the-transaction-excludes) ·
[Closure state](#closure-state) ·
[Condition for listing a change mode](#condition-for-listing-a-change-mode) ·
[Conditions for an attempt](#conditions-for-an-attempt) ·
[Conditions of a sweep plan on the layout](#conditions-of-a-sweep-plan-on-the-layout) ·
[Conditions on the fee of a sweep](#conditions-on-the-fee-of-a-sweep) ·
[Context of the rules](#context-of-the-rules) ·
[Conversion of a result of rule V1](#conversion-of-a-result-of-rule-v1) ·
[Counts and totals from the lists](#counts-and-totals-from-the-lists) ·
[Counts in increasing order and each once](#counts-in-increasing-order-and-each-once) ·
[Covers the payouts](#covers-the-payouts)

**D** [Dominance of the most valuable notes](#dominance-of-the-most-valuable-notes) ·
[Dummy output](#dummy-output) · [Dust action](#dust-action) · [Dust cutoff](#dust-cutoff) ·
[Dust note](#dust-note)

**E** [Eligible note](#eligible-note) ·
[Eligible notes of a lock class](#eligible-notes-of-a-lock-class) ·
[Eligible notes of an attempt](#eligible-notes-of-an-attempt) ·
[Eligible transparent output](#eligible-transparent-output) · [Empty bundle](#empty-bundle) ·
[Entry of an all-notes call](#entry-of-an-all-notes-call) ·
[Ephemeral receiver](#ephemeral-receiver) · [Error of a change memo](#error-of-a-change-memo) ·
[Error of a request](#error-of-a-request) · [Error that ends a search](#error-that-ends-a-search) ·
[Errors of `balanceInMode`](#errors-of-balanceinmode) ·
[Evaluation and probe](#evaluation-and-probe) ·
[Evaluation of a candidate](#evaluation-of-a-candidate) ·
[Exactness of the reason "insufficient funds"](#exactness-of-the-reason-insufficient-funds)

**F** [Failed test](#failed-test) · [Families from the lists](#families-from-the-lists) ·
[Family](#family) · [Family by age and family by value](#family-by-age-and-family-by-value) ·
[Family of the most valuable notes](#family-of-the-most-valuable-notes) · [Fee](#fee) ·
[Fee argument](#fee-argument) · [Fee rule](#fee-rule) · [Fee saved](#fee-saved) ·
[Fee test for free inputs](#fee-test-for-free-inputs) ·
[Final proposal of an all-funds request](#final-proposal-of-an-all-funds-request) ·
[First failure of rule V2](#first-failure-of-rule-v2) ·
[First proposal of an all-funds request](#first-proposal-of-an-all-funds-request) ·
[First stage of closure](#first-stage-of-closure) ·
[First value pools of a set](#first-value-pools-of-a-set) · [Fixed context](#fixed-context) ·
[Fixed context with another dust action](#fixed-context-with-another-dust-action) · [Fixed context
with the lists of a change strategy](#fixed-context-with-the-lists-of-a-change-strategy) · [Fixed
context with the residual output at a value](#fixed-context-with-the-residual-output-at-a-value) ·
[Floor](#floor) · [Floor of an input class](#floor-of-an-input-class) ·
[Form of a bundle](#form-of-a-bundle) ·
[Forms of rule V2](#forms-of-rule-v2) · [Free input](#free-input) ·
[Free inputs of an all-funds request](#free-inputs-of-an-all-funds-request) ·
[Free output of a class](#free-output-of-a-class) ·
[Function for a request](#function-for-a-request) ·
[Function for a request with its report](#function-for-a-request-with-its-report) · [Function for
the inputs that one transaction can
spend](#function-for-the-inputs-that-one-transaction-can-spend) ·
[Further notes of a proposal](#further-notes-of-a-proposal) ·
[Further transparent inputs of a proposal](#further-transparent-inputs-of-a-proposal)

**G** [Grace actions](#grace-actions) · [Guarantees of the context](#guarantees-of-the-context) ·
[Guarantees of the fixed context](#guarantees-of-the-fixed-context)

**I** [Input class](#input-class) ·
[Input from outside a value pool](#input-from-outside-a-value-pool) · [Input total](#input-total) ·
[Inputs of `balanceInMode`](#inputs-of-balanceinmode) ·
[Inputs of one input class](#inputs-of-one-input-class) ·
[Inputs that do not qualify](#inputs-that-do-not-qualify)

**K** [Kept choice](#kept-choice) · [Kept upward](#kept-upward) ·
[Kind of an attempt](#kind-of-an-attempt) · [Kind of record](#kind-of-record)

**L** [Last value pool and earlier value pools](#last-value-pool-and-earlier-value-pools) ·
[Layout](#layout) · [Layout context](#layout-context) · [Least count](#least-count) ·
[Least covering count](#least-covering-count) · [Least residual](#least-residual) ·
[Least sufficient count of a family](#least-sufficient-count-of-a-family) ·
[Limit test](#limit-test) · [Limits](#limits) · [List a change mode](#list-a-change-mode) ·
[List from storage](#list-from-storage) · [List of a change strategy](#list-of-a-change-strategy) ·
[List of a named input class](#list-of-a-named-input-class) ·
[List of the free inputs of a value pool](#list-of-the-free-inputs-of-a-value-pool) ·
[List with splits](#list-with-splits) · [List without splits](#list-without-splits) ·
[Lists of a search](#lists-of-a-search) ·
[Lists of a sweep plan that fit the result](#lists-of-a-sweep-plan-that-fit-the-result) ·
[Lists of change modes for every kind](#lists-of-change-modes-for-every-kind) ·
[Lists of outputs of a search](#lists-of-outputs-of-a-search) · [Lock class](#lock-class) ·
[Lock classes of an attempt](#lock-classes-of-an-attempt) · [Logical action](#logical-action) ·
[Logical actions of a bundle](#logical-actions-of-a-bundle) ·
[Lower-bound mode](#lower-bound-mode)

**M** [Managed value pool](#managed-value-pool) · [Marginal fee](#marginal-fee) ·
[`maxSurplusToFee`](#maxsurplustofee) · [Minimum fee](#minimum-fee) ·
[Missing value](#missing-value) · [Mode fee](#mode-fee) ·
[Most valuable first](#most-valuable-first) · [Most valuable notes](#most-valuable-notes)

**N** [Named input class](#named-input-class) ·
[Net value of a value pool](#net-value-of-a-value-pool) ·
[No payment in a bundle with separate actions](#no-payment-in-a-bundle-with-separate-actions) ·
[Not active](#not-active) · [Note](#note) · [Note counts](#note-counts) ·
[Note list of an attempt](#note-list-of-an-attempt) · [Note selection](#note-selection) ·
[Note-management policy](#note-management-policy) ·
[Number of change outputs in a value pool](#number-of-change-outputs-in-a-value-pool) · [Number of
eligible inputs of a named input class](#number-of-eligible-inputs-of-a-named-input-class) ·
[Number of further spends](#number-of-further-spends)

**O** [One more note](#one-more-note) · [One shielded change output](#one-shielded-change-output) ·
[Open](#open) · [Order by age](#order-by-age) · [Order by value](#order-by-value) ·
[Order of a note list](#order-of-a-note-list) · [Order of the choices](#order-of-the-choices) ·
[Order of the transparent input classes](#order-of-the-transparent-input-classes) ·
[Outcome of a search within an attempt](#outcome-of-a-search-within-an-attempt) ·
[Outcome of the search over the attempts](#outcome-of-the-search-over-the-attempts) ·
[Output](#output) · [Outputs enabled](#outputs-enabled)

**P** [Padding](#padding) · [Padding of a caller](#padding-of-a-caller) ·
[Pair of an all-notes call](#pair-of-an-all-notes-call) ·
[Pairs of a choice and a family](#pairs-of-a-choice-and-a-family) ·
[Parameters of a search](#parameters-of-a-search) · [Payouts](#payouts) ·
[Payouts in one value pool](#payouts-in-one-value-pool) ·
[`Payouts.outflowExcept`](#payoutsoutflowexcept) · [Permitted value pool](#permitted-value-pool) ·
[Policy dust threshold](#policy-dust-threshold) · [Pool order](#pool-order) ·
[Post-quantum change output](#post-quantum-change-output) ·
[Potential attempt](#potential-attempt) ·
[Preconditions of an all-funds request](#preconditions-of-an-all-funds-request) ·
[Preferred lock class](#preferred-lock-class) · [Price of a choice](#price-of-a-choice) ·
[Proposal](#proposal) · [Proposal of a request](#proposal-of-a-request) ·
[Proposal of a sweep](#proposal-of-a-sweep) ·
[Proposal that delivers a residual](#proposal-that-delivers-a-residual) ·
[Proposal with free inputs](#proposal-with-free-inputs) ·
[Proposal with the greatest residual](#proposal-with-the-greatest-residual)

**Q** [Qualifying set](#qualifying-set) · [Queries of a search](#queries-of-a-search) ·
[Query](#query)

**R** [Rank of an entry](#rank-of-an-entry) · [Real output](#real-output) ·
[Reason of a failure](#reason-of-a-failure) · [Reason of an all-funds request without a
proposal](#reason-of-an-all-funds-request-without-a-proposal) ·
[Record of a candidate that fails rule V1](#record-of-a-candidate-that-fails-rule-v1) ·
[Record of the search over a list of attempts](#record-of-the-search-over-a-list-of-attempts) ·
[Relay dust threshold](#relay-dust-threshold) · [Remainder](#remainder) ·
[Report of a search without a result](#report-of-a-search-without-a-result) · [Reports of storage
for a request for everything](#reports-of-storage-for-a-request-for-everything) ·
[Request for everything](#request-for-everything) · [Request to storage before the choice of the
change mode](#request-to-storage-before-the-choice-of-the-change-mode) ·
[Request with a split](#request-with-a-split) ·
[Required amount of "value too low"](#required-amount-of-value-too-low) ·
[Required amount without a pair](#required-amount-without-a-pair) · [Residual](#residual) ·
[Residual output](#residual-output) · [Result of a query](#result-of-a-query) · [Round](#round) ·
[Rounds of a request](#rounds-of-a-request) ·
[Rule context of an attempt](#rule-context-of-an-attempt) · [Rule V0](#rule-v0) ·
[Rule V1](#rule-v1) · [Rule V2](#rule-v2) · [Rule V2 at the surplus](#rule-v2-at-the-surplus) ·
[Rule V3](#rule-v3) · [Run over a list of candidates](#run-over-a-list-of-candidates)

**S** [Same addresses](#same-addresses) ·
[Same source classes](#same-source-classes) · [Search of a request](#search-of-a-request) ·
[Search over a list of attempts](#search-over-a-list-of-attempts) ·
[Search within a family](#search-within-a-family) ·
[Search within an attempt](#search-within-an-attempt) · [Search within an attempt with one source
value pool](#search-within-an-attempt-with-one-source-value-pool) · [Search within an attempt with
several source value pools](#search-within-an-attempt-with-several-source-value-pools) ·
[Searched change modes](#searched-change-modes) ·
[Second stage of closure](#second-stage-of-closure) · [Selection](#selection) · [Selection of
eligible inputs for an all-funds request](#selection-of-eligible-inputs-for-an-all-funds-request) ·
[Sequence by age and sequence by value](#sequence-by-age-and-sequence-by-value) ·
[Sequence of searches](#sequence-of-searches) · [Set of sources](#set-of-sources) ·
[Set of transparent outputs](#set-of-transparent-outputs) ·
[Set of value pools](#set-of-value-pools) · [Settings of rule V1](#settings-of-rule-v1) ·
[Shielded change](#shielded-change) · [Size estimate](#size-estimate) ·
[Sound proposal](#sound-proposal) ·
[Sound proposal with free inputs](#sound-proposal-with-free-inputs) ·
[Sound proposal with further inputs](#sound-proposal-with-further-inputs) ·
[Sound result](#sound-result) · [Source class](#source-class) · [Source summary](#source-summary) ·
[Source value pool](#source-value-pool) · [Spend count](#spend-count) ·
[Spendable note](#spendable-note) · [Spendable transparent output](#spendable-transparent-output) ·
[Split](#split) · [Split change mode](#split-change-mode) ·
[Step of a binary search with errors](#step-of-a-binary-search-with-errors) ·
[Step of a search within an attempt](#step-of-a-search-within-an-attempt) ·
[Successor](#successor) · [Sufficient](#sufficient) ·
[Sum over the input classes](#sum-over-the-input-classes) · [Surplus](#surplus) ·
[Surplus for a fee](#surplus-for-a-fee) · [Surplus of a candidate](#surplus-of-a-candidate) ·
[Sweep](#sweep) · [Sweep plan](#sweep-plan)

**T** [Taken choice](#taken-choice) · [Test of a new candidate](#test-of-a-new-candidate) ·
[Test of the range](#test-of-the-range) ·
[Test of the range for the notes](#test-of-the-range-for-the-notes) ·
[Test of the range of an all-funds request](#test-of-the-range-of-an-all-funds-request) ·
[Test that leaves out a choice](#test-that-leaves-out-a-choice) ·
[Tests of a candidate with further inputs](#tests-of-a-candidate-with-further-inputs) ·
[The laws of the mode fee](#the-laws-of-the-mode-fee) · [The layout is a function of the change mode
and the spend counts](#the-layout-is-a-function-of-the-change-mode-and-the-spend-counts) ·
[The numbers do not fall when the counts grow](#the-numbers-do-not-fall-when-the-counts-grow) ·
[The surplus after one more input](#the-surplus-after-one-more-input) ·
[Total value of the further inputs](#total-value-of-the-further-inputs) ·
[Transparent change output](#transparent-change-output) ·
[Transparent input class](#transparent-input-class) ·
[Transparent outputs of a proposal](#transparent-outputs-of-a-proposal) ·
[Transparent source class of a request](#transparent-source-class-of-a-request) ·
[Transparent sources of a request](#transparent-sources-of-a-request)

**U** [Uneconomic output](#uneconomic-output) · [Unswept proposal](#unswept-proposal) ·
[Unswept proposal of an all-funds request](#unswept-proposal-of-an-all-funds-request) ·
[Usable value pool](#usable-value-pool) · [Useful length](#useful-length)

**V** [Value pool](#value-pool) ·
[Value pool of "closed pool deposit"](#value-pool-of-closed-pool-deposit) ·
[Value pool searched for free inputs](#value-pool-searched-for-free-inputs) · [Value pools in which
the account can receive change](#value-pools-in-which-the-account-can-receive-change) ·
[Value pools of a group](#value-pools-of-a-group) ·
[Value pools of the request](#value-pools-of-the-request) ·
[Value pools of the shielded change](#value-pools-of-the-shielded-change) ·
[Value pools with queries](#value-pools-with-queries) · [View of the wallet](#view-of-the-wallet)

**W** [Within the limits of an all-funds request](#within-the-limits-of-an-all-funds-request) ·
[Witness of the transfer](#witness-of-the-transfer) · [Work limit](#work-limit) ·
[Work of a request](#work-of-a-request) · [Work of a set of sources](#work-of-a-set-of-sources)

**Z** [ZIP 218 number](#zip-218-number) · [ZIP 233 amount](#zip-233-amount)

## Rules of a transaction

### Value pool

One of the shielded value pools Sapling, Orchard and Ironwood (`Pool`).

### Pool order

The order Sapling, Orchard, Ironwood, in which the network upgrades introduced the value pools
(`Pool.all`). The position of a value pool in this order is `Pool.index`: 0 for Sapling, 1 for
Orchard and 2 for Ironwood.

### Closure state

The state of a value pool at the target height of a transaction (`Closure`). The four states are
open, the first stage of closure, the second stage of closure, and not active, in increasing order
of strictness. A value pool in the first or the second stage of closure is closed. A transaction can
spend the notes of a value pool in each of the first three states.

### Output

In the rules of the closure states, an output in a value pool is a payment or a shielded change
output. Dummy outputs are not counted.

### Open

A closure state with no condition on a transaction in the value pool. The constructor is
`Closure.notClosed`, because `open` is a keyword of Lean.

### First stage of closure

A closure state with two conditions on a transaction. The outputs of the transaction in the value
pool are worth zero, or strictly less than the spends of the transaction in the value pool. And a
transaction with an output in the value pool, also one of the value zero, has no input from outside
the value pool.

### Input from outside a value pool

A transparent input, or a spend of a note of another value pool. The number of the inputs of a
candidate from outside the value pool `x` is the sum of its spend counts in the input classes other
than the notes of `x` (`PoolUsage.outsideCount`, `RuleV2.usageIn`). Dummy spends are not counted.

### Second stage of closure

A closure state in which a transaction must have no output in the value pool, also none of the value
zero. A node cannot tell an output of the value zero from any other output. If the proofs of the
value pool are unsound, a person can create an output whose value exceeds what the transaction
spends. In the second stage of closure, no transaction has an output in the value pool, so no
transaction can create such an output there.

### Not active

The strictest closure state. A transaction must have no spend and no output in the value pool. A
value pool is not active before the network upgrade that introduces it, and from the network upgrade
at which the consensus rules permit neither spends from the value pool nor outputs in the value
pool.

### Spend count

For a set of inputs and an input class, the number of inputs of the set in that input class
(`SpendCounts`). For the notes of a value pool, the number of notes of the set in that value pool.

### Input total

For a set of inputs and an input class, the total value in zatoshis of the inputs of the set in that
input class (`InputTotals`). For the notes of a value pool, the total value of the notes of the set
in that value pool.

### Payouts

The outputs that a transaction must have to pay a payment request: the payments in each value pool,
the transparent payments, and the ephemeral transparent output of ZIP 320. The structure `Payouts`
holds, for each value pool, the list of the values of the payments there (`Payouts.payments`), the
list of the transparent payments, each with its value and the serialized size of its output
(`Payouts.transparentPayments`, `TransparentOutput`), the value of the ephemeral output of ZIP 320
when the request has one (`Payouts.ephemeralOutput`), and the ZIP 233 amount
(`Payouts.zip233Amount`).

The transparent outputs that the request fixes are `Payouts.transparentOutputs`: the outputs of the
transparent payments, and the ephemeral output with the size of a P2PKH output. The total value of
everything that leaves the transaction for the request outside the payments in the value pools is
`Payouts.outsideValuePools`: the transparent payments, the ephemeral output and the ZIP 233 amount.

The number of payments in a value pool is `Payouts.paymentCount`, and their value is
`Payouts.paymentValue`. A payment of the value zero counts as a payment, in a value pool and among
the transparent payments.

### ZIP 233 amount

The value that a transaction removes from circulation under ZIP 233 (`Payouts.zip233Amount`). The
ZIP 233 amount is not an output. `Payouts.outsideValuePools` is the sum of the transparent payments,
the ZIP 320 output and the ZIP 233 amount: the ZIP 233 amount is part of the value that leaves the
transaction.

### Fee

The fee `fee` is the fee under the fee rule of the wallet for the layout of the transaction, before
the wallet adds any part of the surplus to the fee that the transaction pays. The balance equation
uses that fee. The layout is, for each shielded bundle, its spends and outputs, and for the
transparent part, its inputs and outputs. The numbers of inputs and outputs alone do not fix the
fee, because transparent inputs of different sizes can have different fees. In the model, the fee is
a given natural number.

### `Payouts.outflowExcept`

For a value pool `x`, the value that leaves the transaction apart from the payments in `x`: the
payments in the other value pools, plus everything else that leaves the transaction for the request,
plus the fee.

### Surplus

The sum of the input totals, minus the sum of the payouts and the ZIP 233 amount (`Payouts.total`),
minus the fee. The model represents the surplus as a natural number `r` with
`sumClasses t = po.total + fee + r`. This equation is the balance equation.

### Shielded change

The value pool of the shielded change outputs of a transaction, and their number, which is at least
1, also when the surplus is 0 (`ShieldedChange`).

### Change destination

The shielded change of a transaction, if the transaction has one (`ChangeDestination`). The value
`none` covers every transaction without a shielded change output: a transaction with transparent
change, and a transaction with no change output. "The change goes to `x`" means that the shielded
change outputs are in the value pool `x` (`changePool`).

### Rule V2

For every value pool, the rule of its closure state holds for the spends and the outputs of the
transaction there (`RuleV2`). The spends in a value pool are as many notes as the spend count of the
notes of that value pool, worth their input total. In the value pool of the shielded change, the
outputs are the payments in that value pool and the shielded change outputs, worth the payments plus
the whole surplus. In every other value pool, the outputs are the payments in it. For a transaction
without a shielded change output, the outputs in every value pool are the payments in it, whatever
the surplus is.

### Change mode

Where the change of a transaction goes, and in how many outputs (`ChangeMode`). A change mode has
shielded change outputs in one value pool (`ChangeMode.shielded`): one change output, or a split
into two or more change outputs (`ChangeOutputs`). Or it has one transparent change output
(`ChangeMode.transparent`). Or it has no change output (`ChangeMode.noChangeOutput`), and then it
holds its successor.

One shielded change output can have the value zero when the caller gave a change memo. No other
change output has it. The change destination of a change mode is `ChangeMode.destination`, `none`
for transparent change and for a change mode without a change output. The number of its change
outputs is `ChangeMode.outputCount`. The definitions by cases on the form of a change mode or of a
successor are in the modules `Mode` and `ModeRuleV1`, and that of the dust cutoff of a successor
(`DustOutputPolicy.dustCutoff`) is in the module `NoChangeRuleV1`.

### Split

A change mode with two or more change outputs (`Split`, `ChangeOutputs.split`). A split has a
positive least value for each of its outputs, in the order of the outputs, largest first.
`Split.ofList?` builds a split from a list, and returns `none` for a list with fewer than two
elements, not in that order, or with an element 0. So no output of a split is worth 0
(`SplitDivision.pos_of_mem_divide`).

The wallet gives each output of a split at least its least value. The wallet divides the rest of the
surplus in equal parts, or adds all of the rest to the first output (`SplitDivision`). With equal
parts, the first output also receives the remainder of the integer division.

### Dust action

What the wallet does with a surplus that is positive and less than the policy dust threshold, when
the change mode has one shielded change output (`DustAction`): `reject`, `allowDustChange` or
`addDustToFee`. The three actions are those of `DustAction` in `zcash_client_backend`. The result
for a split does not depend on the dust action. For a transparent change output, the dust action
decides which of two thresholds is the change threshold (`transparentChangeThreshold`). Without a
change output, the wallet can admit more positive surpluses under `addDustToFee` than under the
other two (`SurplusToFee`).

### Policy dust threshold

A setting of the wallet in zatoshis, which can be zero: for a shielded change output
`DustOutputPolicy.dustThreshold`, and for a transparent change output a value for the input class of
an input that spends the output (`DustOutputPolicy.transparentDustThreshold`). The structure
`DustOutputPolicy` holds the dust action and these thresholds.

When the caller sets one threshold, it is the threshold of every change output. When the caller sets
none, the wallet uses default thresholds (`DustOutputPolicy.withDefaults`): under every fee rule,
the floor of the input class of an input that spends the output, from the floors that the fee rule
states (`FeeRule.floor`, and `FeeRule.transparentInputFloor` for a transparent input).

Under a fixed rule every default threshold is 0, so no positive surplus is below a default
threshold. The relay dust threshold of a transparent change output also applies with the policy dust
threshold 0.

### `maxSurplusToFee`

A cap in zatoshis. The wallet adds a surplus to the fee only if the surplus is at most
`maxSurplusToFee`. With one shielded change output, the wallet adds a surplus to the fee only with a
change memo, and the surplus is also less than the policy dust threshold. The wallet sets
`maxSurplusToFee` to ten times the least ZIP 317 fee of any transaction at the target height.

### Settings of rule V1

The dust output policy, `maxSurplusToFee`, the way in which the wallet divides an amount among the
outputs of a split, and whether the caller gave a change memo (`ChangeSettings`).

### Change memo

A memo that the caller wants on the change. Only a shielded change output can carry it. The settings
of rule V1 hold whether the caller gave one (`ChangeSettings.hasMemo`). Without one, no change
output is worth 0: the condition on the value of a change output is that the value is positive or
the caller gave a change memo (`ChangeSettings.AllowsChangeValue`).

The list of a change strategy also depends on the change memo. `SearchContext.withMemo` is the fixed
context with or without a change memo, and `RuleContext.withMemo` is the context of rules V0 to V3
with or without one. The lists of change modes stay as they are in both. For the lists of a change
strategy, apply `SearchContext.withMemo` before `SearchContext.withStrategy`, which computes the
lists from the settings of its context.

### Rule V1

The rule by which the wallet decides what to do with the surplus (`ruleV1`, and `transparentRuleV1`
for a transparent change output). For one shielded change output with a change memo
(`ruleV1WithMemo`), the wallet admits every surplus, except a surplus that is positive and less than
the policy dust threshold under `reject`. The change output is worth the surplus, and the
transaction pays the fee.

Under `addDustToFee`, the wallet adds to the fee a surplus that is less than the policy dust
threshold and at most `maxSurplusToFee`, and the change output is worth zero. Without a change memo,
the wallet refuses each surplus for which the change output would be worth zero, and the rule is the
same for every other surplus (`ruleV1_one_eq`).

For a split, the wallet admits a surplus of at least the sum of the least values, and the
transaction pays the fee. For a transparent change output, the wallet admits a surplus of at least
the change threshold, and never the surplus 0. The change output is worth the whole surplus, and the
transaction pays the fee. Without a change output (`noChangeRuleV1`), the wallet admits the surplus
0 under every dust action. It admits a positive surplus only when the surplus is at most
`maxSurplusToFee`, and one of two conditions holds: the change output of the successor would hold
exactly 0, under every dust action, or it would hold less than its dust cutoff, under
`addDustToFee`. In the first case the transaction pays the mode fee of the successor.

Without a successor or without an auxiliary fee, it admits only the surplus 0. The transaction pays
the fee plus the surplus. `ChangeMode.RuleV1Admits` is the condition under which the wallet admits a
surplus in a change mode, and `RuleV1Admits` is that condition for shielded change outputs. For a
candidate in a change mode, `RuleContext.RuleV1Holds` is `ChangeMode.RuleV1Admits` at the surplus of
the candidate, and `RuleContext.ruleV1Result?` is the result at its mode fee and surplus. `ruleV1`
is a function over natural numbers. A caller that stores its result as amounts of type `Zatoshis`
must check the range.

### Change threshold

A value of a change mode with a change output (`changeThreshold`). For one shielded change output
with a change memo, the change threshold is the policy dust threshold under `reject`, and zero under
the other two dust actions. Without a change memo, it is the greater of 1 and the cutoff from which
the change output has a positive surplus whole (`ChangeSettings.wholeSurplusThreshold`). That
greater number is the least surplus that the wallet admits (`ruleV1Admits_iff_of_not_hasMemo`).

For a split, the change threshold is the sum of the least values. For a transparent change output,
it is the relay dust threshold under `allowDustChange`, and under the other two dust actions the
dust cutoff: the greater of the relay dust threshold and the policy dust threshold
(`DustOutputPolicy.transparentDustCutoff`). The wallet admits every surplus of at least the change
threshold (`ChangeMode.MeetsThreshold`).

Below the change threshold, the wallet admits only the surplus 0, and only for one shielded change
output with a change memo. A change mode without a change output has no change threshold, and no
candidate is sufficient in it. When the change threshold exceeds `MAX_MONEY`, the change threshold
has no value of type `Zatoshis` (`changeThreshold?`, and `ChangeMode.changeThreshold?` for a change
mode).

### List a change mode

The change strategy of the wallet is its implementation of `ChangeStrategy` of the crate
`zcash_client_backend`. The change strategy of the wallet lists a change mode when the change
strategy includes the change mode among the change modes that the wallet may use for a transaction.

### Condition for listing a change mode

The change strategy of the wallet lists a split only if the dust action is `allowDustChange`, or
each least value is at least the policy dust threshold (`ChangeOutputs.Listable`). The change
strategy can list one change output, shielded or transparent, and a change mode without a change
output, under every dust action. The wallet does not test this condition when it applies rule V1.

### Set of value pools

A function from the value pools to `Bool` (`PoolSet`). The value pool `x` is in the set `s` when
`s x = true`.

### Candidate

A set of inputs of a transaction: notes and transparent outputs (`Candidate`). The model represents
a candidate by its spend counts and its input totals.

### Source value pool

A value pool in whose notes the spend count of a candidate is positive (`Candidate.sources`). For a
transaction, a value pool from which the transaction spends at least one note.

### Agreement of the spend counts and the input totals

For every input class, the spend count of a candidate is 0 exactly when the input total of the
candidate is 0 (`Candidate.CountsAgree`). The spend counts and the input totals of a set of notes
agree when every note of the set is worth more than 0.

### Usable value pool

A value pool whose closure state is not "not active", whose bundle a transaction of the version that
the wallet creates can have, for which the wallet can compute an anchor at the anchor height, and
whose bundle the wallet can build in the form that applies under its closure state
(`RuleContext.usable`).

### Value pools in which the account can receive change

The usable value pools for which the account has a receiver, and that are not in the second stage of
closure (`RuleContext.canReceiveChange`).

### Source class

For a candidate, an input class with a positive spend count. A value pool is a source value pool
exactly when its notes are a source class.

The notes of a value pool are the only source class of a source summary when that value pool is the
only source value pool and no source class is a transparent input class
(`SourceSummary.OnlySource`). For a candidate, this holds exactly when the candidate has inputs of
the notes of that value pool and of no other input class (`Candidate.onlySource_iff`).

### Same source classes

Two spend counts have the same source classes when each input class has a positive count in both or
in neither (`SameSources`). The relation `LeSameSources` also has that each count of the first is at
most the count of the second. The model has both relations for counts on any type of keys. Every
candidate of one attempt has the source classes of the attempt. A comparison of two candidates with
the hypothesis `LeSameSources` is for more inputs of the same source classes, and not for the first
input of a class.

### Source summary

The source value pools of a transaction, and three facts about its source classes: whether one is a
transparent input class, whether one holds coinbase outputs, and whether one holds post-quantum
outputs (`SourceSummary`). The list of a change strategy of this model depends on the source classes
only through the source summary. The source summary of a candidate is `Candidate.sourceSummary`. For
a candidate of notes it is that of the notes of its source value pools (`SourceSummary.ofPools`,
`Candidate.NotesOnly.sourceSummary_eq`). Two candidates can have the same source value pools and
different source summaries.

A value of the type `SourceSummary` can have a source class with coinbase outputs or with
post-quantum outputs and no transparent source class. The facts of such a value do not agree
(`SourceSummary.FactsAgree`). The facts of the source summary of every candidate, of every attempt
and of every potential attempt agree (`Candidate.factsAgree_sourceSummary`,
`Attempt.factsAgree_sourceSummary`, `PotentialAttempt.factsAgree_sourceSummary`).

### Change modes that the change strategy lists

For a source summary, the list of change modes that the change strategy of the wallet lists, most
preferred first (`RuleContext.changeModes`). The change strategy has other inputs besides the source
summary. A context holds the list that the change strategy returns for one fixed choice of those
other inputs, and every use of one context refers to that one list. Rule V3 for a change mode `m` is
membership of `m.withoutSplit` in that list.

### Context of the rules

The values that the wallet uses when it applies rules V0 to V3, for one evaluation of a candidate
(`RuleContext`): the closure states, the payouts, the settings of rule V1, the usable value pools,
the value pools in which the account can receive change, the mode fee, and the change modes that the
change strategy lists.

### Guarantees of the context

Six facts about the context that the wallet guarantees before it applies rules V0 to V3
(`RuleContext.Guarantees`). No usable value pool is in the state "not active". Every value pool that
holds a payment is usable. No value pool in the first or the second stage of closure holds a
payment, also none of the value zero. The account can receive change only in a usable value pool
that is not in the second stage of closure.

The change of a listed change mode goes only to a value pool in which the account can receive
change. A change mode that the change strategy lists has its change in a value pool in the first
stage of closure only if the notes of that value pool are the only source class: no other value pool
is a source value pool, and no transparent input class is a source class. The facts about listed
change modes constrain only change modes with shielded change outputs.

### Split change mode

A change mode with two or more change outputs (`ChangeMode.IsSplit`).

### One shielded change output

A change mode with one change output in a value pool (`ChangeMode.IsOneShieldedOutput`).

### Change mode without a split

For shielded change outputs in a value pool: one change output in that value pool
(`ChangeMode.withoutSplit`). A change mode that is not a split is its own change mode without a
split.

### Rule V3

For the source summary of the candidate, the change strategy of the wallet lists the change mode
without a split (`RuleV3`, with `ChangeMode.withoutSplit`). For a change mode that is not a split,
rule V3 is membership in the list. For a split, rule V3 does not depend on the number of change
outputs or their least values. Rule V3 depends on a candidate only through its source summary
(`ruleV3_iff_of_sourceSummary_eq`).

### Rule V0

The payouts with the ZIP 233 amount, plus the mode fee, are worth at most the sum of the input
totals of the candidate (`RuleV0`).

### Surplus of a candidate

For a candidate in a change mode, the sum of the input totals, minus `Payouts.total`, minus the mode
fee (`RuleContext.surplus`). The value is a natural number, and it is the surplus only when rule V0
holds. Under rule V0 the balance equation holds for it (`ruleV0_balance`). The checked surplus
(`RuleContext.surplus?`) is `none` exactly when rule V0 fails.

### Rule V2 at the surplus

Rule V2 for a candidate in a change mode, with the surplus of the candidate
(`RuleContext.RuleV2Holds`).

### Forms of rule V2

For every value pool in the first stage of closure, the condition of form 1 if the change does not
go to the value pool, and the condition of form 2 if the change goes to the value pool
(`RuleV2Forms`). The condition of form 1 holds without a payment in the value pool. With a payment
there, it holds when the transaction has no input from outside the value pool, and the payments
there are worth 0 or less than the spends there. The condition of form 2 is that the transaction has
no input from outside the value pool, and that the value that leaves the transaction apart from the
payments in the value pool is positive. Under the hypotheses of `ruleV2_iff_forms`, rule V2 holds
exactly when the forms hold. Under the guarantees of the context, a closed value pool holds no
payment.

Let every source value pool of a candidate be usable, and let rule V3 hold. Then rule V2 holds at
every value pool to which the change does not go (`ruleV2At_of_changePool_ne`). Let the change go to
a value pool in the first stage of closure. The notes of that value pool are then the only source
class of the candidate (`ruleV3_firstStage_onlySource`). Let the spend counts and the input totals
of the candidate agree, and let rule V0 hold. Then rule V2 holds exactly when the payouts with the
ZIP 233 amount, plus the mode fee, are more than 0 (`ruleV2Holds_iff_of_changePool_firstStage`).

Without the guarantees, rule V2 fails for every candidate with a payment or a change output in a
value pool in the first stage of closure and an input from outside that value pool, whatever the
input totals are (`not_ruleV2At_of_outputCountIn_pos`).

### Admissible

A candidate is admissible in a change mode when rule V3 holds, the sum of the input totals is at
most `MAX_MONEY`, and rules V0, V2 and V1 hold, with rule V2 and rule V1 at the surplus of the
candidate (`Admissible`). The wallet applies the rules in the order V3, V0, V2, V1 and reports the
first rule that fails. After rule V3 and before rule V0, the wallet tests that the sum of the input
totals is at most `MAX_MONEY`. Only the reported failure depends on the order. The wallet applies
the rules only to candidates whose source value pools are usable and whose spend counts and input
totals agree. Neither condition is part of any of the rules.

### Sufficient

A candidate is sufficient in a change mode when the candidate is admissible in the change mode and
its surplus is at least the change threshold of the change mode (`Sufficient`,
`ChangeMode.MeetsThreshold`).

### Inputs of `balanceInMode`

The spend counts of a candidate, and the input total of each input class as an amount of type
`Zatoshis` (`BalanceInputs`). Each input total is at most `MAX_MONEY`, and the sum of the input
totals can exceed `MAX_MONEY`. The candidate with these spend counts and input totals is
`BalanceInputs.toCandidate`.

### Fee argument

The argument of `balanceInMode` that holds the result of the fee rule of the wallet for the change
mode and the spend counts: `some fee` for the fee `fee`, and `none` when the wallet could not
compute the fee under its fee rule.

### Agreement of the fee argument

A fee that the fee argument holds equals the mode fee of the context (`RuleContext.FeeAgrees`). The
theorems that compare `balanceInMode` with `Admissible` have this agreement as a hypothesis. Those
about rule V1 also have the hypothesis that the argument of the auxiliary fee is the auxiliary fee
of the context. The result of `balanceInMode` does not depend on the mode fee of the context.

### Successor

The change mode with one change output, shielded or transparent, that follows a change mode without
a change output directly in the list without splits (`Successor`, `ChangeMode.successor?`). The last
change mode of the list has none. In the list of a change strategy without a change memo, the
successor is the first change output of the list, or none when the list has no change output. Two
change modes without a change output and with different successors are different change modes.

### Dust cutoff

For a successor (`DustOutputPolicy.dustCutoff`): the policy dust threshold for a shielded change
output, and the greater of the relay dust threshold and the policy dust threshold for a transparent
one. It is a natural number, and can differ from the change threshold: under `addDustToFee` the
change threshold of one shielded change output is 0 with a change memo, and at most
`maxSurplusToFee + 1` without one.

### Auxiliary fee

For a change mode without a change output: the mode fee of its successor for the same spend counts,
as an amount (`RuleContext.auxiliaryFee?`). It is `none` when that mode fee exceeds `MAX_MONEY`, and
for a change mode without a successor. It is an argument of rule V1 for a change mode and of
`balanceInMode`. The definition has no condition on the dust action or on the surplus, and the model
has no notion of when the wallet asks the fee rule for the auxiliary fee. Whether the wallet admits
a surplus depends on the auxiliary fee only for a positive surplus of at most `maxSurplusToFee`
(`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`).

### Surplus for a fee

The sum of the input totals, minus `Payouts.total`, minus a given fee, and 0 when this difference is
negative (`RuleContext.surplusWith`). For the mode fee, this value is the surplus of the candidate.

### First failure of rule V2

The first value pool in the pool order for which the rule of its closure state fails under rule V2
(`RuleContext.firstRuleV2Failure?`).

### `balanceInMode`

The function by which the wallet applies rules V3, V0, V2 and V1 to a candidate in a change mode,
with amounts of type `Zatoshis`. The wallet applies the tests in this order: rule V3, the fee, the
sum of the input totals at most `MAX_MONEY`, rule V0, rule V2 and rule V1. The result is the first
failure (`ModeError`), or the values of the change outputs and the fee that the transaction pays
(`TransactionBalance`).

The result does not include the dummy outputs of the layout. Under the agreement of the fee argument
and of the auxiliary fee, the function returns a result exactly when the fee argument holds a fee
and the candidate is admissible (`balanceInMode_isOk_iff`).

### Errors of `balanceInMode`

The six constructors of `ModeError`, one for the failure of each test: `changeModeNotPermitted`
(rule V3), `feeUnavailable` (the wallet could not compute the fee under its fee rule),
`inputTotalOutOfRange` (the sum of the input totals exceeds `MAX_MONEY`), `valueTooLow` (rule V0),
`closedPoolDeposit` (rule V2) and `changeBelowThreshold` (rule V1).

### Required amount of "value too low"

The payouts with the ZIP 233 amount plus the fee that the function received as its fee argument,
when this sum is at most `MAX_MONEY`. Under the agreement of the fee argument, rule V0 holds for a
candidate with the same spend counts exactly when the sum of its input totals is at least this
amount.

### Value pool of "closed pool deposit"

The first value pool in the pool order for which rule V2 fails, for a candidate that passes the
tests before rule V2 (`balanceInMode_eq_closedPoolDeposit_iff`). Under the guarantees of the
context, and when every source value pool of the candidate is usable, this value pool is in the
first stage of closure, and the change goes to it (`balanceInMode_closedPoolDeposit_changePool`).

### Conversion of a result of rule V1

The change values and the fee of a result of rule V1 as amounts of type `Zatoshis`
(`RuleV1Result.toBalance`, and `ChangeMode.applyRuleV1_toBalance` for a result of rule V1 for a
change mode). The arguments include proofs that each of these values is at most `MAX_MONEY`. In
`balanceInMode`, these proofs follow from the earlier tests.

## Layout, limits and fees

### Mode fee

For a change mode and spend counts, the fee under the fee rule of the wallet for the layout of a
transaction with that change mode and those spend counts (`RuleContext.modeFee`). In the context of
the rules, the mode fee is a given function. The mode fee is the argument `fee` of rule V1, and the
fee of the balance equation. The mode fee under a fee rule is `LayoutContext.modeFeeUnder`: the fee
under the rule for the total logical actions of the layout.

A context of the rules has the mode fee under a fee rule when its field `modeFee` is that function
(`RuleContext.HasModeFee`). `RuleContext.withModeFee` is the context with the field replaced by that
function.

### Real output

An output of a bundle that is a payment or a change output in the value pool of the bundle
(`BundleLayout.realOutputs`).

### Dummy output

An output of a bundle that is not a real output (`BundleLayout.dummyOutputs`). A builder creates
each dummy output with the value zero.

### Padding

The dummy spends and the dummy outputs that a builder adds to a bundle, so that the bundle has at
least a minimum number of outputs or actions. The default minimum of a builder is 2
(`defaultPaddingMinimum`). Whether a builder pads the outputs of a bundle with separate spends and
outputs follows from the form of the bundle.

### Form of a bundle

Whether a builder pads the bundle of a value pool to a minimum (`BundleForm`). The form follows from
the style of the bundle, the closure state of the value pool and the inputs of the transaction
(`BundleStyle.form`, `LayoutContext.form`). An action bundle always has the form
`BundleForm.padded`. For a bundle with separate spends and outputs:

- in an open value pool, the form is `BundleForm.padded`: a non-empty bundle has at least 2 outputs.
  With two or more real outputs, a builder adds no dummy output;
- in the first stage of closure, it is `BundleForm.padded` when the transaction has no input from
  outside the value pool, and `BundleForm.realOutputsOnly` when it has one;
- in the second stage of closure, and for a value pool that is not active, it is
  `BundleForm.realOutputsOnly`.

In the form `BundleForm.realOutputsOnly`, the outputs of the bundle are its real outputs. When rule
V2 holds, there is none, and the bundle has as many logical actions as spends, and the same ZIP 218
number (`LayoutContext.layout_of_realOutputsOnly`). For the same style of the bundle and the same
closure state of the value pool, two transactions with the same source classes have bundles in the
same form (`LayoutContext.form_eq_of_sameSources`). The theorem `LayoutContext.layout_outputs` is
about the numbers of spends and of outputs for each style and closure state.

### Padding of a caller

The padding that the caller passes for the action bundle of a value pool (`BundlePadding`, the type
`BundlePadding` of `zcash_primitives`): whether a builder builds the bundle when the bundle has no
spend and no real output, and the least number of actions of the bundle. A padding requires the
bundle when its field `bundleRequired` is `true`.

The default padding (`BundlePadding.default`) does not require the bundle and has the minimum
`defaultPaddingMinimum`. For `r` requested actions, a builder of `orchard` 0.17.0 builds
`BundlePadding.actions` actions: the larger of `r` and the minimum when `0 < r`; `max minimum 1` for
`r = 0` when the padding requires the bundle; and 0 otherwise.

The layout context holds a padding for each value pool (`LayoutContext.padding`). A builder takes no
padding argument for a bundle with separate spends and outputs (`BundleStyle.takesPadding`), and
builds that bundle with the default padding. A padding requires a bundle of a style
(`BundleStyle.requiresBundle`) when its field `bundleRequired` is `true` and a builder takes a
padding argument for the style.

For the default padding, the hypothesis that the padding does not require the bundle holds for every
style by `rfl`. Each hypothesis that `defaultPaddingMinimum` or `1 + defaultPaddingMinimum` bounds
the minimum of the padding holds for the default padding by `fun _ => by decide`. The theorems about
a bundle that its padding requires do not apply to the default padding.

### Bundle style

How a builder places the spends and the outputs of a bundle (`BundleStyle`). A bundle with separate
spends and outputs has spend descriptions and output descriptions, as the Sapling bundle has. In an
action bundle, each action holds one spend and one output. A spend and an output can share an action
in the Orchard bundle before NU6.3 and in the Ironwood bundle. A spend and a real output never share
an action in the Orchard bundle from NU6.3. The layout context holds the style of each value pool.

### Outputs enabled

Whether a builder must build the bundle of a value pool with its outputs enabled (`outputsEnabled`):
`false` exactly for a value pool in the second stage of closure. The wallet must pass this value as
the flag `enableOutputs` to a builder of action bundles that supports the flag. The numbers of an
action bundle do not depend on the flag.

### Empty bundle

A bundle with no spend and no real output. Each number of an empty bundle is 0, except for an action
bundle that its padding requires: that bundle has `max minimum 1` actions, each with a dummy spend
and a dummy output, and both numbers are its actions
(`BundleLayout.ofCounts_zero_zero_of_required`). These actions count toward the logical actions and
the ZIP 218 numbers of the transaction (`LayoutContext.logicalActions_layout_of_required`,
`LayoutContext.zip218Total_layout_of_required`).

### Logical actions of a bundle

The part of the bundle in the logical actions of the ZIP 317 fee (`BundleLayout.logicalActions`).
The number is the larger of the spends and the outputs with padding
(`BundleLayout.logicalActions_ofCounts`). For an action bundle the outputs with padding are the
actions. One more spend in a non-empty bundle adds at most one logical action, for every padding.
The first spend of an empty bundle adds `BundleLayout.firstSpendActions` logical actions. The number
is `defaultPaddingMinimum` for a bundle whose outputs a builder pads, and one for a bundle with
separate spends and outputs in the form `BundleForm.realOutputsOnly`.

For an action bundle the number is `max 1 minimum` when the padding does not require the bundle, and
0 when it does. With the default padding the number is at most `defaultPaddingMinimum`. The shielded
logical actions of a transaction are the sum over the value pools
(`TransactionLayout.logicalActions`).

### ZIP 218 number

The number that ZIP 218 bounds for a bundle (`BundleLayout.zip218Count`). The number is the spends
plus the outputs with padding for a bundle with separate spends and outputs, and the number of
actions for an action bundle.

### Layout

For each shielded bundle of a transaction: the spends, the real outputs, the dummy outputs, the
logical actions and the ZIP 218 number (`BundleLayout`, `TransactionLayout`). For the transaction,
also its transparent part (`TransactionLayout.transparent`, `TransparentLayout`): the number of
inputs of each transparent input class, the serialized size of one input of each class, and the
serialized size of each transparent output.

The layout of a transaction is the value of `LayoutContext.layout` for the layout context, the
context of the rules, the change mode and the spend counts. The field `TransactionLayout.shielded`
holds the layout of the shielded bundle of each value pool. The real outputs in a value pool are the
payments there, and the change outputs of the change mode when its change goes to that value pool.

### Layout context

The values that the wallet uses to compute the layout and its size estimate (`LayoutContext`): the
style of each bundle, the padding that the caller passes for the bundle of each value pool, the
number of bytes for each spend of each value pool, the size estimate, and the serialized size of a
transparent input of each kind and size slot (`LayoutContext.inputSize`). The size of an input of a
transparent input class is the size of its kind and its size slot (`LayoutContext.classSize`), the
same for both coinbase statuses.

### Size estimate

An upper bound in bytes on the serialized size of a transaction, as a function of its layout. In the
model, the size estimate is a given function of the layout (`LayoutContext.sizeEstimate`). The
theorems have three separate properties as hypotheses. First, the estimate does not fall when the
numbers of a layout grow: for two layouts with `TransactionLayout.NumbersLe`, the estimate of the
first is at most that of the second (`LayoutContext.EstimateMonotone`).

For layouts built from counts, the estimate then does not fall when the spends or the real outputs
of a bundle grow (`LayoutContext.EstimateMonotone.ofCounts`). Second, the estimate covers the
spends: it is at least the spends of each value pool times the number of bytes for each spend of
that value pool (`LayoutContext.EstimateCoversSpends`). Third, that number of bytes is positive
(`LayoutContext.ValidEstimate.spendSize_pos`).

The theorem about the cap has the second and the third property as hypotheses. The theorems about a
larger vector of spend counts have the first. The second property alone holds with 0 bytes for each
spend, which makes every cap 0, so positivity is a separate property. `LayoutContext.ValidEstimate`
holds these three properties. Fourth, the estimate covers the transparent inputs: it is at least the
input bytes of each transparent input class (`LayoutContext.EstimateCoversTransparentInputs`). The
theorem about the cap of a transparent input class has the fourth property and a positive size of
the class as hypotheses.

### Limits

Four kinds of bound on the layout of a transaction (`Limits`, `Limit`): for each value pool, a limit
on the ZIP 218 number of its bundle; a limit on the sum of the ZIP 218 numbers, the global budget of
ZIP 218; a bound on the size estimate; and the byte budget of the transparent inputs. A value of
`Limits` holds the effective values.

For each limit other than the byte budget, the effective value is the lesser of the configured value
and the value under the consensus rules at the target height, and the configured value where the
consensus rules have no such limit at the target height. The effective value of the byte budget is
the lesser of the configured byte budget and the effective size bound; the consensus rules have no
byte budget of their own.

The model contains no computation of that minimum. The theorems of the model hold for every value of
`Limits`, also one whose byte budget is more than its size bound. A layout is within the limits when
it respects each of them (`Limits.WithinLimits`), and breaks a limit when it does not respect that
limit (`Limits.Respects`). The wallet tests the limits in the order of `Limit.order`: the bundle of
each value pool in the pool order, then the sum, then the size bound, then the byte budget.

The wallet reports the first limit that the layout breaks (`Limits.firstBreak?`). A layout can break
the size bound alone, the byte budget alone, or both; in the last case the wallet reports the size
bound.

### No payment in a bundle with separate actions

No value pool whose bundle has separate actions holds a payment
(`LayoutContext.NoPaymentInSeparateActions`). When cross-address transfers are disabled, the builder
of `orchard` refuses every plain output, also an output to the address of a spent note, and adds
change through a separate path. The wallet sends a payment for such a value pool to another value
pool. Under this condition every real output of such a bundle is a change output.

### Cap

For a value pool, the lesser of two numbers (`Limits.cap`). The first is the limit on the bundle of
the value pool. It is lower by 2 when a builder pads the outputs of that bundle in every transaction
(`BundleStyle.alwaysPadsOutputs`), as the Sapling bundle of an open value pool, and 0 when that
difference is negative (`Limits.bundleCap`). The second is the size bound divided by the number of
bytes for each spend of the value pool, rounded down (`Limits.sizeCap`).

With a size estimate that covers the spends and a positive number of bytes for each spend of the
value pool, the spend count of the value pool in every layout within the limits is at most the cap
(`Limits.counts_le_cap`). The cap does not depend on the paddings (`Limits.cap_withPadding`): with a
large minimum, a layout whose spend counts are at the cap can break the limit on its bundle. So can
a layout of Sapling notes alone in the first stage of closure.

### The layout is a function of the change mode and the spend counts

The numbers with a limit, among them the size estimate, are functions of the layout context, the
context of the rules, the change mode and the spend counts. `LayoutContext.layout` is a function of
these four values. A transaction has exactly the change outputs of its change mode
(`LayoutContext.layout_realOutputs` for shielded change outputs, and
`LayoutContext.layout_transparent_outputSizes` for a transparent change output), and the layout
depends on the context of the rules only through the closure states, the number of payments in each
value pool and the sizes of the transparent outputs (`LayoutContext.layout_congr`).

### The numbers do not fall when the counts grow

In a fixed change mode, each number with a limit, and the logical actions, do not fall when a spend
count grows and the source classes stay the same (`LeSameSources`). This fact is not for the first
input of a class: with that input, a builder can stop adding dummy outputs to the bundle of another
value pool. For fixed spend counts and a fixed value pool of the change, the same numbers do not
fall when the number of change outputs grows (`LayoutContext.layout_numbersLe`,
`LayoutContext.sizeEstimate_layout_le`). For the size estimate, both facts hold when the estimate
does not fall as the numbers of a layout grow (`LayoutContext.EstimateMonotone`).

The transparent input bytes do not depend on the change mode, and do not fall when a spend count
grows (`LayoutContext.totalInputBytes_layout_le`). The dummy outputs alone can fall when a real
output is added. The consequence, under the same condition on the estimate: in a fixed change mode,
if spend counts break a limit, then all spend counts with the same source classes and at least as
many inputs of each class break that limit too (`Limits.not_respects_of_counts_le`).

### Logical action

The unit of the ZIP 317 fee. The logical actions of a transaction are the shielded logical actions
plus the logical actions of the transparent part. Under ZIP 317, the logical actions of the
transparent part are the larger of its input actions and its output actions
(`FeeRule.transparentActions`, `TransparentRates.actions`). With the legacy input bytes `T`, the
post-quantum input bytes `P`, the output bytes `O`, and the rates `D`, `U` and `w` of the rule, the
input actions are `ceilDiv (w * T + P) (w * D)` and the output actions are `ceilDiv O U`
(`ceilDiv`).

The fixed rule has no logical action of the transparent part. The total logical actions of a layout
under a fee rule are its shielded logical actions plus the logical actions of its transparent part
under the rule (`TransactionLayout.totalLogicalActions`).

### Marginal fee

The fee in zatoshis for each logical action under ZIP 317. Under the standard ZIP 317 rule, the
marginal fee depends on the target height: 5,000 zatoshis before the fee reduction of ZIP 2009, and
1,000 zatoshis from it (`zip317::marginal_fee`). A non-standard ZIP 317 rule has its own marginal
fee at every height. In the model, the marginal fee is a parameter of the ZIP 317 rule.

### Grace actions

A number of logical actions under ZIP 317. A transaction with fewer logical actions pays the fee of
the grace actions. The standard number is 2 (`GRACE_ACTIONS`, `zip317GraceActions`).

### Fee rule

The rule under which the wallet computes the fee of a transaction from its logical actions
(`FeeRule`). Under the ZIP 317 rule with the marginal fee `f` and `g` grace actions, the fee for `n`
logical actions is `f * max g n`. Under the fixed rule, the fee is the same for every transaction.
The standard ZIP 317 rule has 2 grace actions (`FeeRule.standard`).

A ZIP 317 rule also holds the rates of its transparent part (`TransparentRates`): the legacy input
bytes for one logical action `D` (`inputBytesPerAction`), the output bytes for one logical action
`U` (`outputBytesPerAction`), and the number `w` of post-quantum input bytes that count as one
legacy input byte (`legacyByteWeight`). The standard rates are 150, 34 and 1 before NU8, and 160, 34
and 5 from NU8.

### Floor

The greatest difference between the fee for `n + 1` logical actions and the fee for `n` logical
actions under a fee rule, over all `n` (`FeeRule.floor`): the marginal fee for the ZIP 317 rule, and
0 for the fixed rule. The fees are natural numbers, and the difference is taken before any test of
the range of `Zatoshis`. The difference is at most the floor for every `n`, also below the grace
actions (`FeeRule.fee_succ_le`), and equals the floor for some `n` (`FeeRule.exists_fee_succ_eq`).

The fee rule states its floor: the floor of the parameters of a search
(`SearchContext.params_floor`) and the default policy dust threshold of a shielded change output
(`DustOutputPolicy.withDefaults_dustThreshold`) are the value `FeeRule.floor` of the rule.

### Floor of an input class

The floor of the fee rule for the notes of a value pool, and for a transparent input class `t` the
marginal fee times `ceilDiv a (w * D)`, where `a` is the weighted size of an input of `t`: `w` times
its size for a legacy class, and its size for a post-quantum class (`LayoutContext.classFloor`,
`FeeRule.transparentInputFloor`). Under the fixed rule the floor of every class is 0
(`LayoutContext.classFloor_fixed`).

With one more input of a transparent input class, also the first input of the class, the mode fee is
at most the mode fee before plus the floor of the class; with one more note of a value pool that is
already a source, it is at most the mode fee before plus the floor of the rule
(`LayoutContext.modeFeeUnder_addOne_le_classFloor`).

For a transparent input class, for some spend counts, the mode fee with one more input of the class
is the mode fee before plus exactly the floor
(`LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor`). So no smaller number is such a bound for
all spend counts (`LayoutContext.classFloor_le_of_forall`). The floor of the notes of a value pool
is the floor of the eligible notes and of the dust notes of the search.

### Minimum fee

The least fee under a fee rule for any number of logical actions (`FeeRule.minimumFee`): the
marginal fee times the grace actions for the ZIP 317 rule (`zip317::minimum_fee` for the standard
rule), and the fixed fee for the fixed rule. The wallet sets `maxSurplusToFee` to ten times the
minimum fee of the standard ZIP 317 rule at the target height (`FeeRule.maxSurplusToFee`), whatever
the fee rule of its change strategy, also for a fixed fee (`RuleContext.MaxSurplusToFeeStandard`).

### Checked mode fee

The mode fee under a fee rule as an amount of type `Zatoshis`, and `none` when the mode fee exceeds
`MAX_MONEY` (`LayoutContext.modeFeeUnder?`). The wallet passes the checked mode fee to
`balanceInMode` as the fee argument in every call (`balanceInModeUnder`). For a context that has the
mode fee under the rule, the checked mode fee agrees with the mode fee of the context
(`RuleContext.feeAgrees_of_hasModeFee`).

### The laws of the mode fee

The mode fee does not depend on the input totals. In a fixed change mode, the mode fee does not fall
when a spend count grows and the source classes stay the same
(`LayoutContext.modeFeeUnder_le_of_counts_le`). For fixed spend counts and a fixed value pool of the
change, the mode fee does not fall when the number of change outputs grows. The mode fee can fall
with the first input of a class, because a builder can then add no dummy output to the bundle of
another value pool. With one more spend in a value pool that is already a source, the mode fee is at
most the mode fee before plus the floor (`LayoutContext.modeFeeUnder_addOne_le_of_pos`), for every
padding.

With one more spend in any value pool, also the first spend of an empty bundle, the mode fee is at
most the mode fee before plus the floor times the larger of 1 and the logical actions that the first
spend adds to the bundle of that value pool (`LayoutContext.firstSpendActions`), for every padding
(`LayoutContext.modeFeeUnder_addOne_le_firstSpend`).

When the first spend adds at most `defaultPaddingMinimum` logical actions, as it does with the
default padding, the bound is `defaultPaddingMinimum` times the floor
(`LayoutContext.modeFeeUnder_addOne_le_padding`).

### The surplus after one more input

Let one more input worth `v` be added to a candidate (`Candidate.AddsInput`): a note of a source
value pool, or a transparent input, also the first of its class. Write `floor` for the floor of its
input class, `S` and `F` for the sum of the input totals and the mode fee before, and `S'` and `F'`
after. Without any further hypothesis, `S + F' + v ≤ S' + F + floor`
(`sumClasses_add_modeFeeUnder_add_le_of_addInput`): the difference `S' - F'` as an integer exceeds
`S - F` when `v` exceeds the floor.

The surplus of the model is a natural number. Its strict growth holds under rule V0 for the smaller
candidate (`surplus_lt_of_addInput`). For an input worth at least the floor, the surplus does not
fall, with no condition on rule V0 (`surplus_le_of_addInput`). For such an input, under rule V0 for
the smaller candidate, and with the sum of the input totals of the larger candidate at most
`MAX_MONEY`, the larger candidate has a checked mode fee (`modeFeeUnder?_isSome_of_addInput`).

## Lower-bound modes and the most valuable notes

### Candidate of notes

A candidate whose spend counts are 0 in every input class without a value pool
(`Candidate.NotesOnly`). The candidate of a list of notes for each value pool without a transparent
output is one (`Candidate.notesOnly_ofNotes`). For a request without a transparent source class,
every candidate that the wallet evaluates is one.

### Note counts

For each value pool, a number of notes (`NoteCounts`). In its search, the wallet uses note counts
for the number of notes that it takes from the list of each value pool. The note counts of a list of
notes for each value pool are the lengths of the lists (`NoteCounts.ofNotes`).

### Lower-bound mode

A change mode with a change output (`ChangeMode.HasChangeOutput`). For given spend counts, the input
totals of a sufficient candidate have a lower bound, and no upper bound other than `MAX_MONEY`: a
sufficient candidate stays sufficient with more value (`sufficient_of_totals_le`). The claim is for
candidates whose spend counts and input totals agree, before and after. A note of the value 0 can
make it false. A change mode with a sufficient candidate has a change output
(`Sufficient.hasChangeOutput`).

The property holds whatever the closure states and the source value pools are. Rule V2 has two cases
for a value pool in the first stage of closure:

- When the value pool does not receive the change and holds a payment, rule V2 fails for all input
  totals if the transaction has an input from outside the value pool. Without such an input, the
  condition of rule V2 is a lower bound on the input total of the value pool. Without a payment
  there, rule V2 holds.
- When the change goes to the value pool, rule V2 holds only when the transaction has no input from
  outside the value pool (`sumClassesExcept_counts_eq_zero_of_ruleV2At`). With more value in the
  value pool, rule V2 still holds (`ruleV2At_form2_of_totals_le`).

In a change mode without a change output, no candidate is sufficient. The wallet admits no surplus
above `maxSurplusToFee` there, so more value can make an admissible candidate inadmissible.

### Candidate with more value

For a candidate `c`, a candidate `c'` with `c.TotalsLe c'` (`Candidate.TotalsLe`): the two
candidates have the same spend counts, and each input total of `c'` is at least the input total of
`c` in the same input class. The theorems about `c'` have three more hypotheses, each theorem those
that it needs. The spend counts and the input totals of `c` agree.

The spend counts and the input totals of `c'` agree, so `c'` has the input total 0 in each input
class with the spend count 0. The sum of the input totals of `c'` is at most `MAX_MONEY`.

The properties of `c'` alone do not exclude a candidate `c` with a spend of the value 0, so the
agreement of `c` is a separate hypothesis. If `c` is sufficient, then `c'` is sufficient
(`sufficient_of_totals_le`). Candidates with the same spend counts have the same layout, so `c'` is
within the limits exactly when `c` is (`sufficient_and_withinLimits_iff_of_totals_le`).

With a positive input total in a value pool that is not a source value pool, rule V2 can fail when
that input total grows. An admissible `c` need not have an admissible `c'`: under `reject`, with
more value, the surplus 0, which the wallet admits with a change memo, can become a surplus that is
positive and less than the policy dust threshold. Without a change memo, an admissible `c` in a
change mode with a change output has an admissible `c'` (`admissible_of_totals_le`).

### Note

A note of a value pool, with its value in zatoshis and its position in the note commitment tree of
the value pool (`Note`). A note does not hold its value pool. Equality of two values of `Note`
compares both fields. Within the list of one value pool, the position determines the note: the
eligible notes of one value pool have distinct positions, so two values of `Note` with one position
and two values are never both eligible notes of that value pool. Notes of different value pools can
have the same position. The total value of a list of notes is `Note.valueSum`.

### Eligible note

A note of an attempt that the wallet can select: a note in a source value pool of the attempt that
the wallet can spend in the attempt, and that is worth more than the floor (`EligibleNotes`). The
structure `EligibleNotes` holds the eligible notes of each value pool as a list without two notes at
the same position. A value pool that is not a source value pool of the attempt has no eligible note.

The structure also permits a source value pool of the attempt without an eligible note; the wallet
makes no such attempt. Every theorem of the model holds for each order of the lists. The structure
also holds the transparent outputs that every candidate of the attempt spends
(`EligibleNotes.outputs`). The total value of the eligible notes and of these outputs is
`EligibleNotes.totalValue`.

### Selection

A set of distinct eligible notes for each value pool (`Selection`). The model holds the set as a
list of eligible notes without two notes at the same position. Every set of distinct eligible notes
has such a list, in each order of its notes. Two selections with the same notes have the same
candidate (`Selection.candidate_eq_of_mem_iff`).

The structure also permits a selection without a note in a source value pool of the attempt; the
wallet generates no candidate from such a selection. A selection with a note in each source value
pool of the attempt has a candidate whose source value pools are those of the attempt
(`Selection.sources_candidate_eq_of_ne_nil`).

### Candidate of a selection

The candidate with the number of selected notes of each value pool as its spend count there, and
their total value as its input total there (`Selection.candidate`, `Candidate.ofNotes`). In each
transparent input class, it has the number and the total value of the transparent outputs that every
candidate of the attempt spends. Its spend counts and input totals agree, because each eligible note
and each transparent output is worth more than 0. Its input totals sum to at most the total value of
the eligible notes and of these outputs.

With one more note at the end of the list of one value pool, the candidate of the notes is the
candidate with one more note in that value pool (`Candidate.addsNote_ofNotes_update_append`, and
`Candidate.addsNote_ofNotes_update_take_succ` for the first `k + 1` notes of a list against its
first `k` notes).

### All-notes candidate

The candidate of the selection of all eligible notes of an attempt (`EligibleNotes.allNotes`).

### Most valuable first

A list of notes is ordered most valuable first when each note of the list is worth at least every
note after it (`MostValuableFirst`). Such a list can hold notes of equal value in either order.

### Arrangement ordered most valuable first

For each value pool, a permutation of the eligible notes of the value pool that is ordered most
valuable first (`MostValuableArrangement`). Among the notes of one lock class, storage lists notes
of equal value by position (`Note.mostValuableBefore`, `EligibleNotes.byValue`). In a list by value
of both lock classes, a note of the preferred lock class comes before a note of the other lock class
of equal value (`NoteOrder.mergeLists`).

The theorems on the most valuable notes and their dominance hold for every arrangement ordered most
valuable first. For a value pool with queries, the lists of a search are in the order of storage
when they agree with the view of the wallet (`SearchLists.AgreesWith`). The theorems that transfer
the order of the view to the lists of a search have that agreement as a hypothesis.

### Most valuable notes

For note counts `n` and an arrangement ordered most valuable first, the first `n x` notes of the
arrangement in each value pool `x` (`MostValuableArrangement.mostValuable`). In each value pool `x`,
their number is the lesser of `n x` and the number of eligible notes of `x`
(`MostValuableArrangement.counts_mostValuable`). They are a selection with the note counts `n` when
no value pool has fewer than `n x` eligible notes.

A selection with the note counts `n` exists exactly then
(`EligibleNotes.exists_selection_counts_iff`). In one value pool, for a count `k` at most the number
of eligible notes, the first `k` notes of an arrangement ordered most valuable first have the
greatest total value among all sets of `k` distinct eligible notes of that value pool
(`MostValuableFirst.valueSum_le_valueSum_take`).

The theorem requires distinct notes: in a list that holds one note twice, two copies of that note
are not a set of two distinct notes. For the candidate `c` of a selection `s`, the candidate `c'` of
the most valuable notes with the note counts of `s` satisfies `c.TotalsLe c'`
(`MostValuableArrangement.totalsLe_mostValuable`). With notes of equal value, several sets of notes
are most valuable notes, and all of them have the same candidate
(`MostValuableArrangement.candidate_mostValuable_eq`). The all-notes candidate is the candidate of
the most valuable notes for its own note counts.

### Dominance of the most valuable notes

Let the total value of the eligible notes and of the transparent outputs that every candidate of the
attempt spends (`EligibleNotes.totalValue`) be at most `MAX_MONEY`. Let the candidate of a selection
be sufficient in a change mode. Then the candidate of the most valuable notes with the note counts
of the selection is sufficient in that change mode.

The layout of either candidate is within the limits exactly when the layout of the other is
(`MostValuableArrangement.dominance`). If some selection with the note counts `n` is sufficient in
`m` and within the limits, then the candidate of the most valuable notes for `n` is sufficient in
`m` and within the limits (`MostValuableArrangement.sufficient_and_withinLimits_of_exists`).

When no value pool `x` has fewer than `n x` eligible notes, some selection with the note counts `n`
is sufficient in `m` exactly when the candidate of the most valuable notes for `n` is
(`MostValuableArrangement.exists_sufficient_iff`). Without that bound the converse direction is
false, because the most valuable notes for `n` then hold fewer notes.

The dominance can fail for an admissible candidate that is not sufficient, and when the eligible
notes and these outputs are worth more than `MAX_MONEY` in all. It need not fail there: when only
one selection has the note counts `n`, the candidate of the most valuable notes is the candidate of
that selection.

### One more note

For a candidate `c`, a value pool `x` that is a source value pool of `c`, and a value `v`: a
candidate `c'` with the spend counts `c.counts.addOne (.notes x)`, the input total
`c.totals (.notes x) + v` in the notes of `x`, and the input totals of `c` in every other input
class (`c.AddsInput c' (.notes x) v`, `Candidate.AddsInput`).

Under a fee rule, a sufficient candidate stays sufficient with one more note
(`sufficient_of_addNote`), when the spend counts and the input totals of `c` agree, `v` is at least
the floor, and the sum of the input totals of the larger candidate is at most `MAX_MONEY`. With `v`
equal to the floor, the surplus does not fall; with `v` greater than the floor, the surplus grows.

## Least counts and families

### Least count

For a predicate on the natural numbers and a range `lo … hi`, the least count of the range at which
the predicate holds. `LeastCount.least p lo hi` is a binary search for it (`LeastCount.search`). The
function returns a count of the range at which `p` holds, or `none`. Its twin `LeastCount.run`
follows the same recursion and records the counts at which it evaluates `p` (`LeastCount.probes`).
Their number is at most `k` when the range has fewer than `2 ^ k` counts, so at most 9 for a range
of at most 300 counts. Two predicates that agree on the range have the same result and the same
evaluations.

### Kept upward

A predicate is kept upward on a range when, for every count `k` with `lo ≤ k < hi`, the predicate
holds at `k + 1` whenever it holds at `k` (`LeastCount.KeptUpward`). For such a predicate,
`LeastCount.least` returns the least count, and `none` exactly when no count of the range satisfies
the predicate. For another predicate, the function can return a count that is not the least, or
`none` although some count satisfies the predicate.

### Last value pool and earlier value pools

The source value pools of an attempt are in the pool order (`PoolSet.members`). The last of them is
the last value pool of the attempt (`Attempt.lastPool?`), and the others are the earlier value pools
(`Attempt.earlierPools`). The last value pool is also a field of a family (`Family.last`).

### Family

For an attempt with several source value pools: fixed notes of the earlier value pools as a
selection (`Family.earlier`), the last value pool, and a list of distinct eligible notes of the last
value pool (`Family.order`). The member with the count `a` (`Family.member`) holds the notes of the
selection outside the last value pool, and the first `a` notes of the list in the last value pool.

Every candidate also spends the transparent outputs of the attempt (`EligibleNotes.outputs`). The
family consists of the members with the counts from 1 to the length of the list. The member with the
count `a + 1` is the member with the count `a` with one more note in the last value pool
(`Family.addsNote_member_succ`).

For each choice of the earlier counts, the wallet uses up to two families, as its policy for the
selection of notes says, both with the most valuable notes of the earlier value pools: the family of
the most valuable notes, and the family with every eligible note of the last value pool in the order
by age: by position within each lock class, the eligible notes of the preferred lock class first.

The structure also permits any list of distinct eligible notes of the last value pool, such as the
first notes of a longer list, and other earlier notes. The statements within a family hold for every
such list. The transfer from an arbitrary selection to the least sufficient count holds for the
family of the most valuable notes, and for a family whose list is the first notes of its list, up to
their number.

### Family of the most valuable notes

For an arrangement ordered most valuable first and note counts `n`, the family with the most
valuable notes for `n` as the notes of the earlier value pools and the arrangement of the last value
pool `x` as the list (`MostValuableArrangement.family`). Its member with the count `b` has the
candidate of the most valuable notes for `n` with `b` in place of `n x`.

### Evaluation and probe

For a candidate, a layout context, a fee rule, a context and a change mode, the evaluation of the
candidate (`Candidate.evaluate`) is `balanceInModeUnder` on the inputs of the candidate
(`Candidate.inputs?`), and its probe (`Candidate.probe`) is the result of the evaluation and the
test of the change threshold (`Candidate.meetsThreshold`).

For a family, the evaluation of a member (`Family.evaluate`) is the evaluation of its candidate, on
the inputs of the member (`Family.memberInputs?`). Its value is `none` when the input totals of the
member cannot be represented as amounts, an error of `balanceInModeUnder`, or a balance. The probe
of a family (`Family.probe`) is, for a change mode with a change output, the predicate on counts
that the wallet evaluates in the binary search for a sufficient member: the probe of the candidate
of the member, which is `true` when the evaluation returns a balance and the surplus is at least the
change threshold (`Family.meetsThreshold`).

Under a fee rule that the context has as its mode fee, the probe returns `true` exactly when the
candidate is sufficient (`Candidate.probe_eq_true_iff`, `Family.probe_eq_true_iff`). A probe whose
balance returns an error has the value `false`; the wallet ends its search with the error of the fee
rule instead. For a change mode without a change output, no candidate is sufficient, so the probe is
`false`, and the wallet evaluates another predicate (see
"[Step of a binary search with errors](#step-of-a-binary-search-with-errors)").

For one change mode, under four conditions, the checked mode fee of every member with a positive
count is present, so no probe of the family has that error (`Family.modeFeeUnder?_isSome_member`):
the context has the mode fee under the fee rule, the floor of the eligible notes is the floor of the
fee rule, the eligible notes and the transparent outputs of the attempt are worth at most
`MAX_MONEY` in all, and some member with a positive count is sufficient in it.

### Least sufficient count of a family

The least count from 1 to `hi` whose member is sufficient in a change mode (`Family.leastCount`:
`LeastCount.least` with the probe). Under a fee rule, with eligible notes over the floor of that
rule and worth at most `MAX_MONEY` in all, the probe is kept upward, so the function returns the
least sufficient count, or `none` when no member of the range is sufficient.

With a size estimate that does not fall when the numbers of a layout grow, the member with that
count is within the limits whenever some member of the range is sufficient and within the limits.
When the member with the least sufficient count is not within the limits, no member of the family is
both.

### Witness of the transfer

Let the context have the mode fee under the fee rule, and let the floor of the eligible notes be the
floor of that rule. Let the eligible notes and the transparent outputs of the attempt be worth at
most `MAX_MONEY` in all. Let the size estimate not fall when the numbers of a layout grow. For the
family of the most valuable notes, the member with the least sufficient count is within the limits
whenever a witness exists (`MostValuableArrangement.leastCount_family`).

The witness is a selection of the same eligible notes that is sufficient in the same change mode,
and whose layout in that change mode is within the limits. It has the earlier counts of the family,
a count from 1 to `hi` in the last value pool, and the count 0 in every other value pool.

A selection with a greater count in the last value pool is no witness: the search over `1 … 1` can
return `none` while a sufficient selection with two notes of the last value pool is within the
limits. For a valid size estimate (`LayoutContext.ValidEstimate`), and with `hi` the lesser of the
cap and the number of eligible notes of the last value pool, every selection within the limits has a
count of at most `hi` there (`MostValuableArrangement.leastCount_family_cap`). For a family in
another order, the member with the least sufficient count can be outside the limits while a witness
exists.

### Step of a binary search with errors

For a candidate and a change mode, the call of the balance function without a limit test
(`Candidate.searchStep`): the error that ends the search, or `.ok b`. For a change mode with a
change output, `b` is the probe of the candidate, so the step returns `.ok true` exactly when the
candidate is sufficient in the change mode. For a change mode without a change output, `b` is the
test of rule V0 (`Candidate.covers`), also when the call returns the failed test of another rule.
So, for a candidate whose input totals sum to at most `MAX_MONEY`, the step returns `.ok true`
exactly when rule V0 holds (`Candidate.okTrue_searchStep_iff_ruleV0`).

### Least covering count

For a family from the note lists of an attempt and a change mode, the least count, from 1 to the
length of the list of the last value pool, whose member covers
(`SearchContext.IsLeastCoveringCount`). A member covers when rule V0 holds for its candidate: the
inputs are worth at least the payouts and the mode fee. The wallet searches for this count for a
change mode without a change output, in which no candidate is sufficient. Every greater count covers
too (`Family.ruleV0_member_of_le`). The wallet can refuse the member with the least covering count,
by another rule or by a limit.

### Counts in increasing order and each once

For the results of searches for least counts over the counts from 1 to `hi`: each count from 1 to
`hi` that some search returned, in increasing order (`LeastCount.ascending`).

### Search within a family

The binary search with errors for the least count of the family for each searched change mode, in
the order of the strategy (`SearchContext.familyLeastCounts`). The first error ends the search
within the attempt, before the wallet evaluates a member of the family. Otherwise, the run over the
members with the counts that the searches returned, in increasing order and each once
(`SearchContext.familyCandidates`, `SearchContext.familySearch`).

## Lists from storage

### Lock class

The class of a spendable note or of a spendable transparent output under the policy of the wallet
for locked notes (`LockClass`). The rules for an output are those for a note. A note is unlocked
when it carries no lock, or when the expiry height of its lock is below the target height. A note is
admitted-locked when it carries a lock that has not expired and the wallet admits the owner of the
lock under that policy.

No note has both lock classes. A spendable note whose lock has not expired and belongs to an owner
that the wallet does not admit has no lock class. A note whose lock has expired is unlocked, whoever
owns the lock. In the model, the lock class of each note and of each output is given.

### Spendable note

In a call, a note of a value pool that the account received there, that is unspent, whose nullifier
and position storage knows, for which storage can produce a witness at the anchor height, and that
satisfies the confirmations rule. The lock class and the bounds on the value belong to the query. In
the model, the spendable notes that have a lock class are given: the structure `SpendableNotes`
holds, for one value pool in one view of the wallet, the list of the spendable notes of each lock
class.

A spendable note whose lock has not expired and belongs to an owner that the wallet does not admit
is in neither list. No two notes of the two lists have the same position. A spendable note can have
the value 0. The notes of a wallet are worth at most `MAX_MONEY` each; the model does not assume
this bound, and no theorem of the model has it as a hypothesis.

### Order of a note list

One of three orders (`NoteOrder`). Oldest first is the increasing order of position. Most valuable
first is the decreasing order of value, and the increasing order of position among notes of equal
value (`Note.mostValuableBefore`). Least valuable first is the increasing order of value, and the
increasing order of position among notes of equal value.

A list is in an order when the comparison of the order (`NoteOrder.before`) is `true` for every note
and every note after it (`NoteOrder.Ordered`). On notes with distinct positions, each order is
total: two lists in one order that are permutations of each other are equal
(`NoteOrder.eq_of_perm_of_ordered`).

### Query

A request for one note list of one value pool (`NoteListQuery`): its lock classes, one lock class or
both with the preferred one named (`AttemptLocks`), an order, the bound `minValue`, the optional
bound `maxValue`, and the greatest length `maxNotes` of the list. The argument of the storage API is
a positive `maxNotes`, and the wallet makes no query with the bound 0. In the model, the bound 0
gives an empty result. The value pool is not a field, because the model covers one value pool.

### Qualifying set

The spendable notes of the lock classes of a query that are worth more than `minValue`, and at most
`maxValue` if the query has one (`SpendableNotes.qualifying`). Every qualifying note is worth more
than 0. For one lock class, the sorted qualifying set (`SpendableNotes.sorted`) is the qualifying
set in the order of the query. For both lock classes, it is the merge of the sorted qualifying sets
of the two lock classes (`SpendableNotes.sorted_of_both`).

In the merge for oldest first, every note of the preferred lock class comes before every note of the
other lock class. In the merge for an order by value, the preferred lock class comes first among
notes of equal value. For one lock class, the qualifying set and the order determine the sorted
qualifying set. For both lock classes, the sorted qualifying set depends also on the lock class of
each note and on the preferred lock class. The sorted qualifying set and the bound `maxNotes`
determine the result.

### Result of a query

The note list that storage returns for a query (`SpendableNotes.answer`, `NoteList`): the first
`maxNotes` notes of the sorted qualifying set, and the remainder. For a query for both lock classes,
the result is defined as the function `NoteList.mergeLockClasses` of the results for each lock
class: the first `maxNotes` notes of the merge of the two results, and the remainder from the two
remainders and the notes that the bound cuts off.

In the merge for oldest first, every note of the preferred lock class comes before every note of the
other lock class. In the merge for an order by value, the preferred lock class comes first among
notes of equal value. A backend can call this function, and a test can compare a backend with it.

### Remainder

The number of the qualifying notes of a query that are not in its result, and their total value as
an optional amount (`Remainder`). The total value is absent exactly when the total value of those
notes exceeds `MAX_MONEY`. The notes of the remainder are `SpendableNotes.remainderNotes`. The
length of the result plus the count of the remainder is the number of qualifying notes, and the
total value of the result plus the total value of the notes of the remainder is the total value of
the qualifying notes; when the total value of the remainder is present, it is the total value of
those notes, and the sum can still exceed `MAX_MONEY`.

The remainder is empty, with the count 0 and the total value `some 0`, exactly when the qualifying
set has at most `maxNotes` notes. Two queries that differ only in the order have the same qualifying
set, so the wallet must not add their remainders. The qualifying set of a query for one lock class
is part of that of the query for both, so the wallet does not add those two remainders either.

### Checked total of a note list

The total value of the notes of a note list plus the value of the total value of its remainder, when
that total value is present, and `none` when it is absent (`NoteList.qualifyingTotal?`). For a
result, a present checked total is the total value of the qualifying set. It is a natural number,
and can itself exceed `MAX_MONEY`, so the wallet compares the sum of the checked totals of its lists
with `MAX_MONEY` in its test of the range.

### Call

One request of the wallet to storage (`SpendableNotes.noteLists`): a list of excluded positions and
a list of queries. Storage answers every query of the call from one view of the wallet, without the
notes at the excluded positions (`SpendableNotes.excluding`), and returns one note list for each
query, in the order of the queries. Within one value pool and one view, no two notes have the same
position. The call of a search has no excluded position.

### Eligible notes of a lock class

The spendable notes of a lock class that are worth more than the floor (`SpendableNotes.eligible`).
They are the eligible notes of a value pool for an attempt with that lock class alone
(`EligibleNotes`).

### Dust note

A spendable note worth more than 0 and at most the floor (`SpendableNotes.dust`). A note worth 0 is
neither an eligible note nor a dust note. The search selects no dust note. The wallet takes the dust
notes of a value pool from its most-valuable list for the lock classes of the attempt of the result,
in the order of the list (`SearchLists.dustNotes`, `SearchContext.dustIn`). With both lock classes,
the list holds a dust note only when the two lock classes together have fewer eligible notes than
the cap.

### Queries of a search

For the lock classes of an attempt, a floor and a cap, two queries with `maxNotes` equal to the cap
and no `maxValue`: the oldest-first query with `minValue` equal to the floor
(`NoteListQuery.oldestFirstQuery`), and the most-valuable query with `minValue` equal to 0
(`NoteListQuery.mostValuableQuery`). The qualifying set of the oldest-first query is the list of the
eligible notes of the lock classes.

The number of eligible notes is the length of its result plus the count of its remainder, and their
total value is the total value of its result plus the total value of its remainder, when that total
value is present. The wallet makes no query for a value pool with the cap 0. The qualifying set of
the most-valuable query holds the eligible notes and the dust notes. In its result every eligible
note comes before every dust note, its eligible notes are the result of the same query with
`minValue` equal to the floor, and it holds a dust note exactly when the lock classes together have
fewer eligible notes than the cap and have a dust note.

### View of the wallet

The spendable notes of each value pool and the spendable transparent outputs that have a lock class,
in one view of the wallet (`WalletView`). Storage answers every query of one call from one view.
Within one value pool and one view, no two notes have the same position. In one view, no two
transparent outputs have the same outpoint (`WalletView.outpoints_nodup`).

### Preferred lock class

The lock class of the attempts that the wallet makes first (`AttemptLocks.preferred`). Under the
policy for locked notes `preferLocked`, it is the admitted-locked class; under `preferUnlocked` and
under `exclude`, it is the unlocked class (`LockedInputPolicy.preferred`). Under `exclude`, the
wallet admits no lock owner, so no spendable note and no spendable transparent output is
admitted-locked. The preference of the policy is the order of the two groups of attempts: the
attempts with the preferred lock class alone come first.

### Lock classes of an attempt

The preferred lock class alone, or both lock classes with the preferred lock class first
(`AttemptLocks`, `AttemptLocks.classes`). The wallet makes the attempts with the preferred lock
class alone first, and then the attempts with both lock classes, except under `exclude`
(`LockedInputPolicy.attemptLocks`, `LockedInputPolicy.admitsLocked`).

Each source value pool of an attempt has an eligible note in the lock classes of the attempt, so the
second group need not have the same attempts as the first. With two such value pools, one attempt
has the first of them alone as its source. The lock classes of the policy are both lock classes, and
the unlocked class alone under `exclude` (`LockedInputPolicy.largestLocks`).

### Eligible notes of an attempt

In each source value pool of the attempt, the eligible notes of the preferred lock class, followed
by those of the other lock class when the attempt has both (`SpendableNotes.eligibleFor`,
`WalletView.attemptEligible`). They are the union of the qualifying sets of the oldest-first queries
of a search for the source value pools and the lock classes of the attempt.

### Order by age

Of the eligible notes of an attempt in one value pool: the eligible notes of the preferred lock
class by position, followed by those of the other lock class by position
(`WalletView.attemptByAge`). With both lock classes, this order is not the order by position: a
younger note of the preferred lock class comes before an older note of the other lock class.

### Order by value

Of the eligible notes of an attempt in one value pool: by value from the greatest, among notes of
equal value the notes of the preferred lock class first, and within one lock class by position
(`WalletView.attemptByValue`, `WalletView.attemptOrder`). Its first notes can include notes of the
other lock class: a note of the other lock class that is worth more comes first. The order is the
only order of the eligible notes with these properties
(`WalletView.eq_attemptOrder_of_perm_of_pairwise`).

### Parameters of a search

The floor, the cap of each value pool, the value pools for which the wallet makes queries, the
policy for locked notes, and the source classes with the floor and the cap of each transparent input
class (`SearchParams`). In the wallet, the cap of a value pool is `Limits.cap`, and the wallet makes
no query for a value pool with the cap 0.

Each property of these values that a proof uses is a hypothesis of its theorem. The parameters of
the call of a search are `SearchContext.params`: the floor of the fee rule, the cap `Limits.cap` for
the limits, the layout context and the closure states of the fixed context, the value pools with
queries, the policy of the fixed context, the source classes `SearchContext.isSourceClass`, the
floors `LayoutContext.classFloor` and the caps `Limits.transparentCap`.

### Lists of outputs of a search

For the lock classes of each attempt and each transparent input class, the most valuable spendable
outputs of the class, with the cap of the class as the bound (`SearchLists.outputs`). Among outputs
of equal value, those of the preferred lock class come first, and then the outpoint decides
(`WalletView.outputsFor`). A query for outputs has the least value 0, so a list can hold an output
that is not worth more than the floor of its class.

For each class, the wallet also has the total value of all eligible outputs in the lock classes of
its policy (`SearchLists.outputTotal?`), which is absent when it is more than `MAX_MONEY`, and their
number (`SearchLists.outputCount`).

### Lists of a search

For each value pool and the lock classes of each attempt, the result of the oldest-first query and
the result of the most-valuable query of a search, with the cap of the value pool as the bound; and
the lists of outputs of the search with the total values and the numbers of the eligible outputs
(`SearchLists`, `WalletView.searchLists`).

The call of a search excludes no position. The wallet holds the lists of the value pools with
queries for the lock classes of the attempts of its policy (`LockedInputPolicy.attemptLocks`): the
preferred lock class alone, and both lock classes unless the policy for locked notes is
`LockedInputPolicy.exclude`. It reads no other entry.

Two values of the lists agree on value pools and lock classes when they hold the same note lists
there (`SearchLists.AgreeOn`). With its other arguments fixed, every function of the note lists has
the same value for two values that agree on the value pools and the lock classes that it covers (the
congruence theorems `SearchLists.eligibleByValue_congr`, `SearchLists.passesRange_congr`,
`SearchLists.valueLeastCount_congr` and the others of the same form), so the main theorems hold for
every value that agrees with the view where the wallet made queries, for the value pools and for the
source classes (`SearchLists.AgreesWith`, module `AgreeingLists`). The same agreement for given lock
classes, whether or not they are those of the attempts, is `SearchLists.AgreesFor`.

The counts, the totals, the all-notes candidate and the test of the range for the notes depend on no
other note list than the oldest-first lists (`SearchLists.OldestFirstAgreeOn` and the congruence
theorems `SearchLists.eligibleCount_congr_oldestFirst`,
`SearchLists.eligibleTotal?_congr_oldestFirst`, `SearchLists.allNotesCandidate?_congr_oldestFirst`
and `SearchLists.passesRange_congr_oldestFirst`).

### Note list of an attempt

A list of an attempt in a value pool that the wallet reads from the lists of a search, for the lock
classes of the attempt. The list by value (`SearchLists.eligibleByValue`) is the eligible notes of
the most-valuable list. The list by age (`SearchLists.eligibleByAge`) is the oldest-first list. In a
source value pool, each note list of the attempt is the first notes, up to the cap, of the eligible
notes of the attempt in its order (`WalletView.eligibleByValue_searchLists`,
`WalletView.eligibleByAge_searchLists`).

With both lock classes, they are the lists that a merge of the answers for each lock class gives
(`WalletView.eligibleByValue_searchLists_eq_mergeLockClasses`,
`WalletView.eligibleByAge_searchLists_eq_mergeLockClasses`). No dust note enters a note list of the
attempt, and when the attempt has at most as many eligible notes in the value pool as the cap, a
note list of the attempt is a permutation of all of them. The most-valuable list with its dust notes
(`SearchLists.byValueWithDust`) has the list by value as its eligible notes.

### Counts and totals from the lists

For each value pool and the lock classes of an attempt, the number of eligible notes is the length
of the oldest-first list plus the count of its remainder, and their total value is the checked total
of the list when present (`SearchLists.eligibleCount`, `SearchLists.eligibleTotal?`). The numbers of
the all-notes candidate of an attempt are these counts and totals, and the number and the total
value of the transparent outputs that every candidate of the attempt spends in each transparent
input class (`SearchLists.allNotesCandidate?`), so the wallet has them without the notes beyond the
cap.

### Test of the range for the notes

For each set of lock classes of the attempts of its policy, the wallet adds the checked totals of
the oldest-first lists of every value pool for which it makes queries, one list for each value pool,
of the query for that set (`SearchLists.rangeTotal?`). The test of one set passes when every checked
total is present and the sum is at most `MAX_MONEY` (`SearchLists.rangeWithin`), and the test of the
range passes when the test of every set passes (`SearchLists.passesRange`).

For an attempt, the wallet computes the numbers of the notes of the all-notes candidate from the
oldest-first lists and their remainders for the set of lock classes of the attempt. The wallet makes
the test for each set of lock classes of the attempts of its policy, each test independent of the
other tests. So the tests cover every oldest-first list and remainder from which the wallet computes
the numbers of the notes of an all-notes candidate, also for lists that are not the lists of one
view (`SearchLists.allNotesCandidate?_isSome_of_passesRange`).

In the test, the wallet reads no most-valuable list, so the test does not bound the notes of a
most-valuable list that is not the list of a view. For the lists of a view, the test of the range
passes exactly when the test for the lock classes of the policy passes
(`WalletView.passesRange_eq_rangeWithin_largestLocks`). The test passes exactly when the eligible
notes of the value pools with queries in the lock classes of the policy are worth at most
`MAX_MONEY` in all (`WalletView.passesRange_iff`).

A remainder without a total value fails the test. The wallet makes the test also when the search has
no attempt. When the test passes, the eligible notes of every attempt of the policy whose source
value pools have queries are worth at most `MAX_MONEY` in all
(`WalletView.totalValue_le_of_passesRange`). The result of the test does not depend on a value pool
without queries: its notes do not enter the sum. The test depends on no most-valuable list
(`SearchLists.passesRange_congr_oldestFirst`).

### Test of the range

For each set of lock classes of the attempts of its policy, the wallet adds the sum of the test for
the notes (`SearchLists.rangeTotal?`) and the total value of the eligible transparent outputs of the
source classes (`SearchContext.outputsTotal?`). The second total covers all lock classes of the
policy. The test passes when each total is present and each sum is at most `MAX_MONEY`
(`SearchContext.passesRange`).

For lists that agree with the view, the test passes exactly when the eligible notes and the eligible
outputs of the source classes, in the lock classes of the policy, are worth at most `MAX_MONEY`
together (`SearchContext.passesRange_iff_of_agreesWith`). The eligible notes of an attempt and a set
of transparent outputs of its group are then worth at most `MAX_MONEY` together
(`SearchContext.totalValue_le_of_passesRange`). For a request without a source class, the test is
the test for the notes (`SearchContext.passesRange_of_no_sources`).

### Families from the lists

For an attempt, earlier counts and a last value pool: the most valuable notes of the earlier value
pools from their lists by value (`SearchLists.earlierNotes`), and the first notes of the list by
value or by age of the last value pool (`FamilyOrder`, `SearchLists.familyList`,
`SearchLists.memberNotes`). The wallet computes the members, the probes and the least sufficient
counts from the lists, the parameters and the transparent outputs that every candidate of the
attempt spends (`SearchLists.valueMember`, `SearchLists.valueProbe`, `SearchLists.valueLeastCount`,
and the same by age).

As families of the eligible notes of the attempt they are `WalletView.valueListFamily` and
`WalletView.ageListFamily`. When each earlier count is at most the cap of its value pool, these
families have the members of the families of all eligible notes (`MostValuableArrangement.family`
for `WalletView.attemptByValue`, and `WalletView.ageFamily`) for every count up to the cap of the
last value pool, so the same probes, least sufficient counts and evaluations there. The next
statements are for the caps `Limits.cap` and a valid size estimate (`LayoutContext.ValidEstimate`).
The first is also for the floor of the fee rule, and for a context that has the mode fee under that
rule. In the first, the eligible notes and the transparent outputs of the attempt are worth at most
`MAX_MONEY` in all.

For the family by value, the least sufficient count that the wallet computes from the lists, over
the counts from 1 to the length of the note list of the attempt, is within the limits whenever a
selection with the same earlier counts and a count of the last value pool from 1 to that length is
sufficient and within the limits (`WalletView.valueLeastCount_searchLists_cap`).

For the family by age, the statement is for a member of that family: a member of a family of all
eligible notes that is within the limits is the member from the lists with the same count
(`WalletView.valueMember_of_withinLimits`, `WalletView.ageMember_of_withinLimits`).

## Transparent inputs and outputs

### Input class

A set of inputs of a transaction (`InputClass`). The layout of a transaction depends on its inputs
only through the number of inputs in each input class. An input class is the notes of one value pool
(`InputClass.notes`), or a transparent input class (`InputClass.transparent`). The value pool of an
input class is `InputClass.pool?`, and `none` for a transparent input class. The function on the
input classes with the value `f x` at the notes of each value pool `x` and the value `g t` at each
transparent input class `t` is `InputClass.ofParts`. With one given value at every transparent input
class, it is `InputClass.ofPools`.

### Transparent input class

The transparent outputs of one kind, one size slot and one coinbase status (`TransparentClass`). The
kind is legacy (an output to a P2PKH or a P2SH address) or post-quantum (an output to a post-quantum
P2SH receiver of ZIP 273) (`TransparentKind`). A size slot stands for one serialized input size
(`SizeSlot`). For one transaction version, the wallet assigns each input size of a kind to one size
slot of that kind.

All outputs of one kind and one input size are in that slot, for both coinbase statuses, and two
different input sizes of one kind are in two different slots. The wallet builds no candidate with an
input in a transparent input class of a size slot to which it assigns no output. The model has two
size slots for each kind; each size slot has one transparent input class for each coinbase status
(`sizeSlotCount`).

No theorem depends on that number. The coinbase status is the status that storage records: `true`
for the outputs that storage classifies as outputs of a coinbase transaction, and `false` for every
other output, also for an output whose coinbase status storage does not know. The layout holds the
number of inputs of each transparent input class.

Under a ZIP 317 rule, the wallet computes the mode fee `LayoutContext.modeFeeUnder` from the layout,
these numbers included; under the fixed rule, the mode fee is one constant. In its search, the
wallet builds candidates of notes and of the outputs of a set of transparent outputs. For a request
without a transparent source class, the spend count and the input total are 0 at every transparent
input class.

### Address of a transparent output

The receiver that the output pays, as the wallet knows it (`OutputAddress`): the kind of its
outputs, the size slot of an input that spends one of them, and a number that tells apart the
addresses of one kind and one size slot. Two outputs at one address have the same kind and the same
input size. They can differ in the coinbase status and in the lock class. The wallet must make sure
that one receiver has one `OutputAddress`, in every list, in every lock class and for both coinbase
statuses, and that two receivers have two.

### Spendable transparent output

A transparent output that the wallet can spend (`SpendableOutput`): its address, its coinbase
status, its value, which is positive, and the place of its outpoint in the order of the outpoints.
Its transparent input class has the kind and the size slot of the address, and the coinbase status
(`SpendableOutput.cls`). An outpoint is the transaction identifier and the index of an output. The
view of the wallet holds the fact that two different outputs have different places. For a list of
these outputs, the number of outputs of a class is `SpendableOutput.countIn`, and their total value
is `SpendableOutput.valueIn`.

### Transparent change output

A transparent output of the wallet for the change: its serialized size, and the kind and the size
slot of an input that spends it (`TransparentChange`). It is not a coinbase output, so the input
class of that input has the coinbase status `false` (`TransparentChange.inputClass`).

### Post-quantum change output

A transparent change output of the kind `postQuantum` (`TransparentChange.IsPostQuantum`). The
structure `PostQuantumChange` holds its size and the size slot of an input that spends it, and
`PostQuantumChange.toTransparentChange` is the transparent change output.

### Relay dust threshold

For the serialized size of a transparent output, a value in zatoshis: nodes do not relay a
transaction with a transparent output that is worth less (`relayDustThreshold`). It is a policy of
the nodes and not a consensus rule. It is always positive, and it is neither the policy dust
threshold nor the floor of an input class.

### Byte budget

The greatest transparent input bytes of a transaction (`Limits.transparentInputBudget`, the limit
`Limit.transparentInputBytes`). The transparent input bytes of a layout are the sum over the
transparent input classes of the number of inputs times the size of an input of the class, without a
weight of a fee rule (`TransparentLayout.totalInputBytes`).

The limits of the model (`Limits`) have none on the number of transparent inputs. Only a coinbase
shielding has a limit on that number: the count of the caller (`PathBound.coinbaseInputs`). The
effective value of the byte budget is the lesser of the configured byte budget and the effective
size bound; the consensus rules have no byte budget of their own.

### Cap of a transparent input class

For a transparent input class, the lesser of the byte budget and the size bound, each divided by the
size of an input of the class and rounded down (`Limits.transparentCap`). For a class of the size 0
the cap is 0. For a class with a positive size and a size estimate that covers the transparent
inputs, the spend count of the class in every layout within the limits is at most the cap
(`Limits.counts_le_transparentCap`), and a class whose cap is 0 has no input
(`Limits.counts_eq_zero_of_transparentCap_eq_zero`). The cap need not be reached.

### Order of the transparent input classes

The order in which the wallet goes through classes (`SearchContext.orderedClasses`): first the
classes of the kinds that it spends before notes, and then those of the other kinds. Within one
part, the class with the smaller input comes first; for equal sizes, the class without coinbase
outputs (`SearchContext.classBefore`). The source classes of the request in this order are
`SearchContext.orderedSourceClasses`.

### Eligible transparent output

An output of a source class in a list of the search that is worth more than the floor of its class
(`LayoutContext.classFloor`). Those of one class and one list are `SearchContext.eligibleOutputsIn`.
The wallet goes through the eligible outputs of the kinds that it spends before notes, and then
separately through those of the other kinds. So an output of the other kinds never comes before the
first sets, whatever its value. Both times, the order is that of `SearchContext.eligibleOutputs`:
the most valuable first; among outputs of equal value, those with the smaller input first; for equal
sizes, those that are not coinbase outputs first (`SearchContext.classBefore`); for the same
coinbase status, by the order of the classes in `TransparentClass.all`; and within one class, in the
order of the list.

### Set of transparent outputs

For the lock classes of a group, the wallet goes through the eligible outputs of the kinds that it
spends before notes, and adds each output with which the input bytes of the set are within the byte
budget. It passes over every other output (`SpendableOutput.growingSets`). The set after each added
output is a first set (`SearchContext.firstSets`). The last of them, or the empty set, is
`SearchContext.lastFirstSet`. From it, the wallet goes on in the same way through the eligible
outputs of the other kinds (`SearchContext.laterSets`). For lists that agree with the view, no
outpoint occurs twice in a set (`SearchContext.IsOutputSet.outpoints_nodup`).

### Value pools of a group

For the lock classes of a group, the value pools with queries that have an eligible note in those
lock classes. The wallet computes them from the oldest-first lists: the count of eligible notes is
positive (`SearchContext.eligiblePools`). The same value pools from the view are
`SearchContext.viewPools`. For lists that agree with the view, the two are equal for every group of
the policy (`SearchContext.eligiblePools_eq_viewPools`).

### Round

The lock classes of a group, a set of transparent outputs that every candidate of the round spends,
and whether the wallet searches the notes in the round (`Round`). The attempts of a round
(`SearchContext.roundAttempts`) are the attempt with the outputs alone, when the set is not empty,
and then the attempts with notes. The first of these is the attempt in the value pool of the
payments, if the set is empty and the group has one.

The attempts with the kind `general` follow, with the first one, the first two, and so on, of the
value pools of the group as their source value pools. The wallet leaves out every attempt for which
the change strategy lists no change mode, and makes the other attempts of the round.

### Rounds of a request

The rounds that the wallet makes, in their order (`SearchContext.rounds`): the groups of lock
classes of the policy in the order of `LockedInputPolicy.attemptLocks`, and in each group its sets
of transparent outputs (`SearchContext.groupRounds`). For each first set but the last, the round has
no notes. The round with the last first set, or with the empty set when there is none, and the round
of each later set have notes. The sets of a group grow strictly
(`SearchContext.rounds_pairwise_grow`). For a request without a transparent source class, each group
has one round, with the empty set and with notes (`SearchContext.rounds_of_no_sources`).

### Transparent sources of a request

What the request names as transparent sources, in the field `SearchContext.transparentSources`
(`TransparentSources`): the transparent input classes that the spend policy of the caller permits,
the number of distinct ephemeral receivers, the number of distinct other transparent receivers, and
the classes whose input size is known without an output. A permitted class need not hold a spendable
output.

### Ephemeral receiver

A transparent receiver that the wallet made for the ephemeral output of a ZIP 320 payment. A request
that names an ephemeral receiver spends from that receiver alone. The rule has two parts. The
request has no value pool as a source, whatever the spend policy permits
(`SearchContext.requestPools`), and a permitted value pool is no error. The other part is a
condition on storage: the lists hold only outputs at the receivers that the request names.

The model has the two numbers of the receivers and the permitted transparent input classes. It does
not connect the address of an output with a receiver that the request names. A request that names an
ephemeral receiver and another transparent receiver fails the check of the ephemeral receivers
(`SearchContext.EphemeralAlone`). The error of the request is
`RequestError.ephemeralWithOtherReceiver`, unless an earlier check fails too: the error is then that
of the earlier check. For an all-funds request, the wallet makes the check before it calls a
function of the model.

### Transparent source class of a request

A permitted transparent input class. When the payouts have a transparent output, or the policy of a
payment is `requireTransparentChange` (`SearchContext.requiresTransparentChange`), a class with
coinbase outputs is not one (`SearchContext.isSourceClass`): by a consensus rule, a transaction that
spends a coinbase output has no transparent output. An all-funds request does not depend on that
policy (`AllFundsRequest.contextWith_requiresTransparentChange`).

## The search

### Change strategy of the wallet

In the model, a change strategy of the wallet is the settings on which its list of change modes for
a payment depends (`ChangeStrategy` of the model, not the trait of that name in
`zcash_client_backend`). The change strategies of that crate also have a fee rule, a dust policy and
a change memo. The structure of the model has none of them: they are values of the fixed context.

The structure has the policy for transparent change (`TransparentChangePolicy`, with the values
`shieldChange`, `transparentChangeAllowed` and `requireTransparentChange`), the fallback value pool,
and two transparent change outputs. The first is the post-quantum change output of a transaction
with a source class with post-quantum outputs (`PostQuantumChange`). The second is that of every
other transaction, of the kind of the change receiver of the account.

A transparent change output is absent when the account has no receiver for it, and when the wallet
does not know the size of an input that spends it. The two outputs are inputs of the model: the
wallet sets them from the receivers of the account and from the input sizes that it knows. The model
has no relation between them: the second can have any kind, also the kind `postQuantum`, when the
first is absent.

### List of a change strategy

The list of change modes of a change strategy of the wallet for a payment, when it is asked for one
change output (`ChangeStrategy.modes`). It is a function of the change strategy, whether the list
starts with a change mode without a change output (`startsWithoutChange`), whether the caller gave a
change memo, the closure states, the value pools in which the account can receive change, the kind
of the attempt and the source summary.

The list has one change mode for each of its change outputs. A change mode without a change output
comes before them exactly when `startsWithoutChange` is `true`. The list is then not empty
(`ChangeStrategy.modes_of_startsWithoutChange`), and it is this one change mode when it has no
change output. When `startsWithoutChange` is `false`, the list is empty when it has no change
output. In a fixed context with the lists of a change strategy, `startsWithoutChange` is `true`
exactly when the caller gave no change memo. The list depends on no value of an input or of a
payout, and not on the dust action.

### Change outputs of the list of a change strategy

For the arguments of the list of a change strategy, the change outputs of the list, most preferred
first (`ChangeStrategy.changeOutputs`). They are shielded change outputs or the transparent change
output. The shielded ones are one change output in each of the value pools of the shielded change
(`ChangeStrategy.shieldedChange`).

The policy of the change strategy says which change outputs the list has. With `shieldChange`, they
are those of `ChangeStrategy.shieldedChange` (`ChangeStrategy.changeOutputs_of_shieldChange`). With
`transparentChangeAllowed`, they are the same, and the transparent change output when
`ChangeStrategy.shieldedChange` is empty
(`ChangeStrategy.changeOutputs_of_transparentChangeAllowed`).

With `requireTransparentChange`, they are the transparent change output, also when
`ChangeStrategy.shieldedChange` is not empty
(`ChangeStrategy.changeOutputs_of_requireTransparentChange`). No payment with this policy has a
source class with coinbase outputs
(`SearchContext.isSourceClass_eq_false_of_requireTransparentChange`), so without a change memo the
list of every attempt has the transparent change output that the account has
(`SearchContext.transparent_mem_listedModes_of_requireTransparentChange`). There is no transparent
change output with a change memo or with a source class with coinbase outputs
(`ChangeStrategy.transparentChange`). There is none either when the account has no receiver for it,
or when the wallet does not know the size of an input that spends it
(`ChangeStrategy.transparentChange?`).

Whether `ChangeStrategy.shieldedChange` is empty is a fact of one transaction, because a value pool
in the first stage of closure takes change only when its notes are the only source class. This holds
for both kinds of attempt. For the kind `general`, `ChangeStrategy.shieldedChange_eq_nil_iff` says
when `ChangeStrategy.shieldedChange` is empty. Each change output occurs once, and a transparent one
is the only one (`ChangeStrategy.changeOutputs_nodup`). With a source class with post-quantum
outputs, a transparent change output is a post-quantum change output
(`ChangeStrategy.isPostQuantum_of_mem_modes`).

### Fixed context with the lists of a change strategy

For a fixed context and a change strategy of the wallet, the fixed context whose change modes are
the lists of the change strategy (`SearchContext.withStrategy`). These lists start with a change
mode without a change output exactly when the caller gave no change memo. The fixed context also
holds whether the policy is `requireTransparentChange` (`SearchContext.requiresTransparentChange`).
It has the guarantees for every change strategy, when the closure states, the payouts, the usable
value pools and the value pools in which the account can receive change satisfy the four guarantees
that are not about a list (`SearchContext.guarantees_withStrategy`).

### Value pools of the shielded change

For a change strategy of the wallet, the value pools in which it can list shielded change, most
preferred first (`ChangeStrategy.changePools`). They do not depend on the policy. With the policy
`requireTransparentChange`, the list has no shielded change in any of them. For the kind `general`,
they are the open value pools in which the account can receive change, the last value pool of the
pool order first.

If there is none, they are the value pool in the first stage of closure whose notes are the only
source class, if there is one and the account can receive change in it
(`ChangeStrategy.generalPools`). For the kind `paymentPool`, they are the source value pools in
which the account can receive change, except a value pool in the first stage of closure whose notes
are not the only source class (`ChangeStrategy.sourcePools`). If there is none, they are those for
the kind `general`. Without a source value pool, they are those of `ChangeStrategy.generalPools`,
and the fallback value pool comes first when it is one of them.

### List without splits

The list of change modes that the change strategy returns when it is asked for one change output
(`BaseList`): it has no split, and the successor of each change mode without a change output is the
change mode directly after it, or none for the last change mode of the list (`SuccessorsFollow`).
For given change modes with one change output, `baseListOf` is the list of them, with or without a
change mode without a change output before them, and it is a list without splits
(`baseList_baseListOf`).

A list without splits that has no change mode with a change output (`ListsChangeOutput`) is empty,
or it is one change mode without a change output and without a successor
(`SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput`).

### Attempt

One try of the wallet during input selection (`Attempt`). Each attempt has a set of source value
pools (`Attempt.sources`, and `EligibleNotes.attemptSources` for its eligible notes), lock classes
(`AttemptLocks`), a kind (`AttemptKind`), and a list of transparent outputs that every candidate of
the attempt spends (`Attempt.outputs`). The change mode is not part of an attempt. Two attempts can
have the same source value pools and lock classes and differ in their kind. The wallet makes each of
them for which the change strategy lists a change mode.

### First value pools of a set

For a set of value pools `s` and a number `k`, the set of the first `k` value pools of `s` in the
pool order (`PoolSet.firstPools`). The value pools of a set in the pool order are `PoolSet.members`,
and their number is `PoolSet.card`. When `s` has at most `k` value pools, the first `k` value pools
of `s` are the value pools of `s`.

### Payouts in one value pool

Every payout of a request is a payment in the value pool `x` (`Payouts.InOnePool`) when the request
has a payment in `x`, no payment in another value pool, no transparent payment and no ephemeral
output of ZIP 320. A payment of the value zero counts as a payment, in `x` and among the transparent
payments. The ZIP 233 amount is not a payout, and does not enter the condition. A request with no
payment has its payouts in no value pool. `Payouts.onePool?` returns the value pool `x`.

### Kind of an attempt

The attempt in the value pool of the payments, or every other attempt (`AttemptKind`, with the
values `paymentPool` and `general`). The change strategy of the wallet lists change modes for the
kind of an attempt and a source summary (`SearchContext.listedModes`). The list for the notes of the
source value pools alone is `SearchContext.changeModes`. For an attempt, the wallet takes the list
for the source summary of its candidates (`Attempt.sourceSummary`, `Attempt.sourceSummary_ofNotes`).

### Attempt in the value pool of the payments

The attempt whose only source value pool is the value pool `x` that holds every payment of the
request (the kind `paymentPool`). A group has this attempt when every payout is a payment in `x`,
`x` has queries, `x` has an eligible note in the lock classes of the group, the change strategy
lists a change mode for it, and the group has a round with the empty set of outputs.

A group with a set of legacy outputs has no such round. Under the guarantees of the fixed context,
all listed shielded change goes to `x` when the account can receive change in `x`
(`SearchContext.changePool_of_mem_attempts_of_paymentPool`). When the account cannot, the attempt
has the change modes of the attempt of the kind `general` with the only source value pool `x`. Its
shielded change then goes to another value pool
(`SearchContext.changeModes_of_mem_attempts_of_paymentPool`), and the attempt can also have
transparent change.

With a change strategy whose policy is `requireTransparentChange`, the attempt has no shielded
change in either case. The guarantees allow transparent change and a change mode without a change
output in every list. The list of a change strategy starts with a change mode without a change
output exactly when the caller gave no change memo.

Under the guarantees, `x` is open, and rule V2 holds for every candidate with the source value pool
of the attempt, in every change mode for which rule V3 holds
(`SearchContext.ruleV2_of_mem_attempts_of_paymentPool`).

### Permitted value pool

A value pool that the spend policy of the caller permits as a source (`SearchContext.permitted`). A
value pool is a source value pool of an attempt only if it is usable and is a value pool of the
request.

### Value pools of the request

The value pools that a request can have as sources, whether or not they are usable
(`SearchContext.requestPools`). When the request names no ephemeral receiver, they are the permitted
value pools (`SearchContext.requestPools_of_no_ephemeral`). A request that names an ephemeral
receiver has no value pool, whatever the spend policy permits
(`SearchContext.requestPools_eq_true_iff`). Such a request can still have a payment in a value pool,
and shielded change.

Take two requests that name an ephemeral receiver and differ in the permitted value pools alone.
With the same other arguments, such as the lists, the change strategy, the reports of storage and
the sweep plan, they have the same parameters of the call to storage, the same error of the first
check that fails, and the same outcomes of the functions of a payment
(`SearchContext.functions_withPermitted`) and of an all-funds request
(`AllFundsRequest.functions_withPermitted`, `AllFundsRequest.finalFunctions_withPermitted`).

For lists that agree with the view, no proposal of a payment that names an ephemeral receiver has a
note (`SearchContext.proposeRequest_notes_eq_nil`). Under the assumptions of
`AllFundsRequest.Assumptions`, no proposal of an all-funds request that names one has a note
(`AllFundsRequest.maxSpendableFinal_notes_eq_nil`, `AllFundsRequest.everythingFinal_notes_eq_nil`).

### Fixed context

The inputs of a search that the search does not change, for all its attempts (`SearchContext`): the
closure states, the payouts, the settings of rule V1, the usable value pools, the value pools in
which the account can receive change, the permitted value pools, the transparent sources that the
request names, the policy for locked notes, the note selection of the spend policy, the layout
context, the fee rule, the limits, the change modes that the change strategy lists when it is asked
for one change output (the split policy `SplitPolicy::single_output()` of
`zcash_client_backend::fees`), for each kind of attempt and each source summary, and whether the
policy of the change strategy of a payment is `requireTransparentChange`
(`SearchContext.requiresTransparentChange`).

### Note selection

A setting of the spend policy of the caller, under which the wallet generates the candidates of an
attempt (`NoteSelection`). The value `accumulate` is the value `Accumulate` of the type
`NoteSelection` of `zcash_client_backend`. The value `preferFewest` has no counterpart in that type.
The source value pools of an attempt are in the pool order, and the last of them is the last value
pool.

Under `accumulate`, the wallet first generates the candidates whose notes in the last value pool are
the first notes of its list by age. It then generates the candidates whose notes there are the first
notes of its list by value. Under `preferFewest`, the wallet generates only the candidates of the
second kind.

### Rule context of an attempt

The context of rules V0 to V3 for the attempts of one kind (`SearchContext.ruleContext`, and
`SearchContext.attemptContext` for an attempt): the values of the fixed context, the change modes
for that kind, and the mode fee under the fee rule of the fixed context (`RuleContext.withModeFee`).
It is a context of the rules, so every theorem about a context of the rules holds for it.

### Value pools with queries

The usable value pools of the request with a cap of at least 1 (`SearchContext.queried`). The cap is
`Limits.cap` for the limits, the layout context and the closure states of the fixed context
(`SearchContext.cap`). The wallet makes the queries of a search for these value pools only.

### Guarantees of the fixed context

The facts about the fixed context that the wallet guarantees before a search
(`SearchContext.Guarantees`): the rule context of each kind of attempt has the guarantees of a
context of the rules; each list that the change strategy returns when it is asked for one change
output is a list without splits, with its successors (`BaseList`); and, for the attempt in the value
pool `x` of the payments, all listed shielded change goes to `x` when the account can receive change
in `x`, and the list is that of the attempt of the kind `general` with the only source value pool
`x` when the account cannot.

Rule V3 for a change mode that is not a split, and a candidate with the source summary of an
attempt, holds exactly when the change strategy lists that change mode for the attempt
(`SearchContext.ruleV3_attemptContext_iff_mem`).

### Attempts of a search

The attempts of the rounds of the request, in their order (`SearchContext.attempts`), computed from
the lists and the fixed context alone. The list has no two equal attempts. Every attempt has a
source value pool, or a transparent output that every candidate of the attempt spends. For a request
without a transparent source class, the attempts are those of
`SearchContext.attempts_of_no_sources`, and their candidates spend no transparent output
(`SearchContext.outputs_eq_nil_of_no_sources`).

### Conditions for an attempt

The conditions under which the wallet makes an attempt, for a list of rounds and the value pools of
each group (`SearchContext.AttemptOf`): the attempt with the outputs of a round alone, the attempt
of a round in the value pool of the payments under its conditions, or an attempt of a round with the
kind `general` whose source value pools are the first `k` value pools of its group, for some `k`
from 1 to their number; in each case with the lock classes and the outputs of the round, and with a
change mode that the change strategy lists.

An attempt is in the list of a search exactly when it satisfies the conditions for the rounds of the
request and the value pools from the lists (`SearchContext.mem_attempts_iff`), and, for lists that
agree with the view, for the value pools from the view
(`SearchContext.mem_attempts_iff_of_agreesWith`).

### Error that ends a search

An error with which the wallet ends a search (`SearchError`): the fee rule returned an error
(`feeUnavailable`), the sum of the input totals of a candidate exceeds `MAX_MONEY`
(`inputTotalOutOfRange`), or an input total of a candidate exceeds `MAX_MONEY`, so the inputs of
`balanceInMode` cannot be formed (`poolTotalOutOfRange`). The last two are impossible for a
candidate whose input totals sum to at most `MAX_MONEY`. The model holds no payload of an error of
the fee rule.

### Failed test

An error of `balanceInMode` that does not end a search: `changeModeNotPermitted`, `valueTooLow`,
`closedPoolDeposit` or `changeBelowThreshold` (`ModeError.searchError?` is `none`). After a failed
test, the wallet goes on with the next change mode. For a listed change mode that is not a split,
and a candidate with the source summary of the attempt, the failed test is never
`changeModeNotPermitted` (`SearchContext.balanceCall_ne_changeModeNotPermitted`). Under the
guarantees of the fixed context, no change mode that the change strategy lists is a split.

### Call of the balance function

The result of `balanceInModeUnder` for a candidate, with the errors that end a search apart from the
failed tests (`BalanceCall`, `Candidate.balanceCall`): a balance, a failed test, or an error that
ends the search. A call returns a balance exactly when the candidate is admissible.

### Limit test

For a candidate of an attempt and a change mode: the layout of the change mode and the spend counts
of the candidate is within the limits (`SearchContext.PassesLimitTest`).

### Balance test

For a candidate of an attempt and a change mode: the call of the balance function for the layout
context and the fee rule of the fixed context and the rule context of the attempt
(`SearchContext.balanceCall`). The change mode passes the balance test when the call returns a
balance.

### Evaluation of a candidate

The work of the wallet for one candidate of an attempt (`SearchContext.evaluate`): the wallet goes
through the change modes that the change strategy lists for the attempt, most preferred first. For
each change mode, the wallet applies the limit test, and calls the balance function only when the
change mode passes the limit test.

The wallet stops at the first change mode that passes both tests, and at the first call that ends
the search. The outcome (`EvaluationOutcome`) is the change mode and the balance at which the
candidate passes, no change mode, or the error that ends the search. The calls of an evaluation are
the change modes for which the wallet calls the balance function (`SearchContext.calls`).

### Change mode that the wallet reaches

In an evaluation, a change mode such that every change mode before it in the list fails the limit
test, or passes it and fails the balance test without an error that ends the search
(`SearchContext.FailsTests`).

### Kind of record

`RecordKind.withChange` for a change mode with a change output, and `RecordKind.withoutChange` for a
change mode without a change output (`RecordKind`, `ChangeMode.recordKind`). The records of the two
kinds are a pair of optional records (`Records`).

### Record of a candidate that fails rule V1

The candidate, a change mode in which the candidate passes the limit test and fails the balance test
with `changeBelowThreshold`, and the surplus (`SurplusRecord`). The wallet has at most one such
record of each kind of record: the record of the first change mode of that kind that the wallet
reaches and in which the candidate passes the limit test and fails the balance test with that error.

At the end of an evaluation, the wallet drops the record of a change mode without a change output
when a change mode after it in the list fails the limit test for the candidate
(`SearchContext.keptRecords`). So a candidate for which a later change output in the list breaks a
limit has no such record. The wallet sets no record of a kind of which it already has one, and never
replaces a record: `(sc.evaluate a c r).records = r.or (sc.evaluate a c .empty).records`
(`SearchContext.evaluate_records_eq_or`).

The outcome of an evaluation does not depend on the records before it
(`SearchContext.evaluate_outcome_eq`). The wallet can set a record in an evaluation that then passes
with a later change mode. A step of a binary search sets no record. A second evaluation of a
candidate, with the records that the first returns, has the value of the first
(`SearchContext.evaluate_evaluate_records`).

### Binary search with errors

The binary search over a step that can return an error (`LeastCount.leastErr`). The search evaluates
the step at the counts at which the binary search without errors evaluates the predicate "the step
returns `.ok true`" (`LeastCount.okTrue`), up to the first count at which the step returns an error,
and then returns that error. Without such an error, the result is `.ok` of the least count of the
binary search without errors. For the families from the note lists of the attempt, the searches are
`SearchLists.valueLeastCountErr` and `SearchLists.ageLeastCountErr`.

### Outcome of a search within an attempt

A result, no result, or an error that ends the search (`AttemptOutcome`). A result holds the notes
of a candidate in each value pool, and the change mode and the balance of its passing evaluation.
The search returns the outcome together with the records after it (`AttemptRun`).

### Run over a list of candidates

The work of the wallet for a list of candidates of an attempt, in the order of the search
(`SearchContext.runCandidates`). The wallet evaluates the candidates in order, each with the records
after the evaluation before it. It stops at the first candidate that passes the evaluation, with a
result, and at the first evaluation that ends with an error.

When no change mode passes for any candidate, the outcome is "no result". The candidates that the
wallet evaluates are `SearchContext.runEvaluated`. The record of a kind after the run is the record
of that kind that the run is given, if any, and otherwise the record of that kind of the first
evaluated candidate that sets one (`SearchContext.runCandidates_record`). The outcome does not
depend on the records before the run.

### Candidate of the first notes of a list

For a list of notes, a value pool `x` and a count `k`: the candidate with the first `k` notes of the
list in `x` and no note elsewhere (`Note.prefixIn`). The sequence of a list up to a bound holds
these candidates for `k = 1, 2, …` up to the bound (`Note.prefixesIn`).

### Bound on the size

For an attempt, a value pool `x` and the length of a note list of the attempt: the least count `k`
from 1 to the length at which every listed change mode breaks the limits with `k` spends in `x`
(`SearchContext.BreaksAll`, the test `SearchContext.BreaksAllAt` for the spend counts with `k` in
`x`, 0 in every other value pool, and the transparent outputs of the attempt in the transparent
input classes), or the length when no count does (`SearchContext.sizeBound`).

Under `LayoutContext.EstimateMonotone`, every greater count up to the length breaks the limits in
every listed change mode too. The bounds of the two sequences use the lengths of the two note lists
of the attempt (`SearchContext.ageBound`, `SearchContext.valueBound`).

### Sequence by age and sequence by value

For an attempt with the only source value pool `x`: the candidates of the first notes of the list by
age of `x` up to the bound by age (`SearchContext.ageSequence`), and the candidates of the first
notes of the list by value up to the bound by value (`SearchContext.valueSequence`). For lists that
agree with the view, the candidates by value hold the most valuable notes. No sequence holds a
candidate twice, and the two sequences can hold candidates with the same notes.

### Candidates of an attempt with one source value pool

The sequence by age followed by the sequence by value under the note selection `accumulate`, and the
sequence by value under `preferFewest` (`SearchContext.oneSourceCandidates`). Each candidate also
spends the transparent outputs of the attempt (`Attempt.outputs`).

### Search within an attempt with one source value pool

For an attempt and its only source value pool, the run over the candidates of the attempt, with the
records before the search (`SearchContext.oneSourceSearch`).

### A search followed by a further search

For the value of a search and a further search: the value of the further search, with the records
after the first, when the first has no result; and the value of the first otherwise
(`AttemptRun.andThen`). The run over two lists is the run over the first followed by the run over
the second (`SearchContext.runCandidates_append`). A search that ends with an error and keeps the
records is `AttemptRun.ofError`.

### Sound proposal

For a fixed context, a view, an attempt, a list of change modes, notes, a change mode and a balance:
a selection of the eligible notes of the attempt holds the notes, their candidate has the source
value pools of the attempt, the change mode is in the list, the candidate passes the limit test and
is admissible in the change mode, the call of the balance function returns the balance, the value is
conserved, and rule V2 holds for the change (`SearchContext.ProposalSound`).

### Sound result

A sound proposal for the list of change modes that the change strategy lists for the attempt
(`SearchContext.ResultSound`).

### Choice of earlier counts

For an attempt: note counts with a count from 1 to the length of the list by value in each earlier
value pool, and 0 in every other value pool (`SearchContext.earlierChoices`). For lists that agree
with the view, the length is the lesser of the cap and the number of eligible notes. The wallet goes
through the choices from the greatest down: the counts of the first earlier value pool downward, and
for each of them the choices of the other earlier value pools in the same order
(`CountChoices.choicesFrom`, `CountChoices.GreaterFirst`).

### Test that leaves out a choice

The wallet leaves out a choice of earlier counts when every listed change mode breaks the limits
with the earlier counts of the choice, one note of the last value pool and the transparent outputs
of the attempt (`SearchContext.ChoiceLeftOut`). The kept choices are the other choices, in the same
order (`SearchContext.keptChoices`). Under `LayoutContext.EstimateMonotone`, no spend counts with
the earlier counts of a choice that the wallet leaves out, at least one note of the last value pool
and at least the transparent outputs of the attempt are within the limits in a listed change mode.

### Family by age and family by value

For a choice of earlier counts and the last value pool: the members with the first notes of the
lists by value of the earlier value pools, as many as the choice gives, and the first notes of the
list by age, or by value, of the last value pool (`FamilyOrder`, `SearchLists.memberNotes`). The
notes of the earlier value pools are the same in both families. Every candidate also spends the
transparent outputs of the attempt (`Attempt.outputs`).

### Searched change modes

The change modes for which the wallet makes a binary search for a family, when it reaches the family
in the search within an attempt with several source value pools, in the order of the strategy
(`SearchContext.searchedModes`). Membership does not say that the wallet reaches a family, and an
attempt with one source value pool or with none has no binary search. They are the listed change
modes without a change output, and the listed change modes whose change threshold is an amount.

For a change mode without a change output, the search finds the least covering count, and for a
change mode with a change output the least sufficient count. A surplus of a candidate that passes
the test of the range is at most `MAX_MONEY`, so no candidate reaches a change threshold above
`MAX_MONEY`. The wallet makes no binary search for a change mode with such a change threshold.

The evaluation of a candidate keeps the whole list of the strategy, and stops at the first change
mode that passes, or at an error that ends the search. The searches for the change modes of a family
come before its evaluations. A search for a change mode without a change output can end with the
error of the fee rule, and the model does not prove that such a search adds no error to those of the
other searches.

### Step of a search within an attempt

An error of a search for a least count, or a list of candidates to evaluate in order
(`AttemptStep`). The run of a step ends the search with the error and keeps the records, or runs
over the candidates (`SearchContext.runStep`).

### Sequence of searches

For a list of searches, each a function of the records before it: the wallet runs each search with
the records after the searches before it, and stops at the first search with a result or an error
(`AttemptRun.seq`). A search without a result that keeps the records is `AttemptRun.start`.

### Search within an attempt with several source value pools

For an attempt and its last value pool: the sequence of the searches within the families of each
kept choice, in the order of the choices, followed by the evaluation of the all-notes candidate when
every source value pool has at most as many eligible notes as its cap
(`SearchContext.severalSourceSearch`). The candidates of the search are the members of these
families and the all-notes candidate, up to the first error of a search for a least count
(`SearchContext.severalSourceCandidates`).

### Search within an attempt

For an attempt with the last value pool `x` and no earlier value pool, the search within an attempt
with one source value pool `x`; for an attempt with earlier value pools, the search within an
attempt with several source value pools for its last value pool; for an attempt without a source
value pool, the evaluation of the transparent outputs that every candidate of the attempt spends,
without a note, and no result when the attempt has no such output (`SearchContext.attemptSearch`,
`Attempt.candidatesWithoutNotes`). Its steps (`SearchContext.attemptSteps`) are the form in which
the theorems describe it: the search is the sequence of the runs of its steps
(`SearchContext.attemptSearch_eq_seq`). The wallet computes each step only when the steps before it
have no result.

### Pairs of a choice and a family

For an attempt with several source value pools: each kept choice of earlier counts with each order
of its families, in the order of the search (`SearchContext.familyPairs`). The steps of the families
are the steps of these pairs; the pairs identify the family that returned an error
(`SearchContext.severalSourceSearch_error_cases`).

### Search over a list of attempts

The wallet goes through the attempts in order, runs the search within each attempt with no record
given, and stops at the first attempt whose search returns a result or ends with an error
(`SearchContext.searchFrom`). The attempts that the wallet searches are
`SearchContext.searchedFrom`. The value is the value of the sequence of the searches within the
attempts with the records carried through, without the attempts
(`SearchContext.seq_map_attemptSearch`).

### Outcome of the search over the attempts

A result with its attempt, no result, or an error that ends the search (`SearchOutcome`). The search
returns the outcome together with its records (`SearchRun`).

### Record of the search over a list of attempts

For each kind of record, the first record in the order of the search, together with the attempt
whose search set it (`AttemptRecord`): the record of the first searched attempt whose search, with
no record given, ends with a record of that kind (`SearchContext.searchFrom_record`).

### Search of a request

The search over the list of the attempts of the request, in their order (`SearchContext.search`):
the attempts of its rounds, round after round. The wallet stops at the first attempt whose search
returns a result or ends with an error. The wallet keeps the first record of each kind of the whole
search. The attempt of a record can have any set of transparent outputs of any group, and the last
set of its group need not be that set.

## The request and its report

### Potential attempt

A kind of attempt with a set of source value pools and a list of transparent source classes, without
lock classes and without regard to eligible notes and outputs (`PotentialAttempt`). The potential
attempts of a request are the kind `general` with every set of value pools with queries and every
set of source classes, not both empty, and the kind `paymentPool` with the value pool of the
payments alone, when the payouts are payments in one value pool and that value pool has queries
(`SearchContext.potentialAttempts`).

The wallet knows them from the fixed context alone. Every attempt of the list has its kind, its
source value pools and the classes of its outputs among them. For a request without a source class,
no potential attempt has a transparent class (`SearchContext.potentialAttempts_of_no_sources`).

### Checks of a request

The facts about the fixed context that the wallet checks before the search, after it routes each
payment to a value pool or to a transparent output, in order: no value pool in the first or the
second stage of closure holds a payment, also none of the value zero
(`SearchContext.NoClosedPoolPayment`); every value pool that holds a payment is usable
(`SearchContext.PaymentPoolsUsable`); every value pool whose bundle the padding of the caller
requires is usable (`SearchContext.RequiredBundlesUsable`); each transparent output that the request
fixes is worth at least its relay dust threshold (`SearchContext.PayoutsAboveRelayDust`); coinbase
outputs are not the only sources of a request with a transparent output among its payouts or with
the policy `requireTransparentChange` (`SearchContext.NotOnlyCoinbase`); a request that names an
ephemeral receiver names no other transparent receiver (`SearchContext.EphemeralAlone`); and the
change strategy lists a change mode for some potential attempt
(`SearchContext.HasPotentialChangeMode`).

The error of the first check that fails is `SearchContext.checkError?`. The check of the required
bundles depends on the padding of a value pool only when a builder takes a padding argument for the
style of its bundle. The guarantees and the attempts do not imply this check, nor the three checks
after it. The three checks do not depend on the notes or on the transparent outputs that the wallet
holds. The last check depends on no cap of a transparent input class.

A request without a value pool and without a transparent source class has no potential attempt, so
it fails the last check (`SearchContext.not_hasPotentialChangeMode_of_no_source`). For the lists of
a change strategy and a request without a change memo, no list is empty, so the last check passes
exactly when the request has a potential attempt
(`SearchContext.hasPotentialChangeMode_withStrategy_iff`).

The model has the first transaction of a ZIP 320 payment alone, and no transaction version. The
first two checks are facts of the guarantees of the rule context of each kind of attempt. These two
checks pass for the payments that the wallet routed: the wallet routes a payment only to a
transparent output, or to a value pool that is usable and in neither the first nor the second stage
of closure.

The model has no routing and takes the payouts as given. The definitions of the checks apply to
every fixed context, also to one that the routing does not produce, for which the first two checks
can fail.

### Error of a request

A failed check of a request, a failed test of the range, or a selection of an all-funds request that
is too large (`RequestError`). The last one holds a number and the work limit of the wallet
(`RequestError.selectionTooLarge`), and a payment never has it. Three errors hold a value pool, the
first in the pool order that fails the check: a value pool in the first or the second stage of
closure that holds a payment (`RequestError.closedPoolPayment`), a value pool that holds a payment
and is not usable (`RequestError.paymentPoolNotUsable`), and a value pool whose bundle the padding
of the caller requires and that is not usable (`RequestError.requiredBundleNotUsable`).

A payment of the value zero counts as a payment. The first two of these errors do not occur for the
payments that the wallet routed (see "[Checks of a request](#checks-of-a-request)"). When the wallet
cannot route a payment, the request fails with an error of the routing. An error of the routing can
hold the position of the payment in the request.

The model has no error of the routing and no position of a payment, so no error of the model holds
such a position. The other errors of a request hold no value, among them those of the three checks
about transparent outputs and transparent sources (`RequestError.payoutBelowRelayDust`,
`RequestError.onlyCoinbaseSources`, `RequestError.ephemeralWithOtherReceiver`). An error of a
request is not an error that ends a search.

### Error of a change memo

A change memo needs a shielded change output. For a request with a change strategy, the check of the
change modes can fail with the change memo and pass without it. That check is the last one, and the
wallet makes it only when every earlier check passes. When it fails with the change memo and passes
without it, the error of the request is `RequestError.noChangeOutputForMemo` in place of
`RequestError.noPotentialChangeMode` (`SearchContext.strategyError`,
`SearchContext.checkErrorFor?`).

No change mode that the change strategy lists without the change memo for a potential attempt of the
request then has a shielded change output
(`SearchContext.changePool_eq_none_of_noChangeOutputForMemo`). The function for a request with a
change strategy, its report and its proposal return this error (`SearchContext.runRequestFor`,
`SearchContext.runRequestReportFor`, `SearchContext.proposeRequestFor`).

For a fixed context with any lists of change modes, `SearchContext.checkError?` never returns
`RequestError.noChangeOutputForMemo`. Without the change memo, the check of the change modes passes
exactly when the request with the change strategy has a potential attempt
(`SearchContext.hasPotentialChangeMode_withStrategy_iff`). With the change memo and the policy
`requireTransparentChange`, that check always fails
(`SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange`). So a request with a change
strategy has the error `RequestError.noPotentialChangeMode` only when it has no potential attempt
(`SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`).

### Function for a request

The checks of a request in order, then the test of the range, then the search over the attempts
(`SearchContext.runRequest`). Its value is the error of the first failed check or test, or the value
of the search.

### Call that returns the error of the fee rule

In the search within an attempt: an evaluation of a candidate that the wallet evaluated, in a listed
change mode that passes the limit test, or, in an attempt with two or more source value pools, a
step of a search for a least count, for a searched change mode, at a count at which the wallet
evaluates the step (`SearchContext.FeeErrorCall`).

For lists that agree with the view, after the checks and the test of the range, every error of the
search over the attempts is the error of the fee rule from such a call
(`SearchContext.runRequest_error`). Conversely, such a call ends the search within its attempt with
that error (`SearchContext.feeErrorCall_iff`).

### Checked mode fee at the caps

For every attempt of the list and every listed change mode, the checked mode fee is present for
these spend counts (`SearchContext.capCounts`, `SearchContext.FeeAtCaps`). They are the cap in the
notes of each source value pool of the attempt, and 0 in the notes of every other value pool. In
each transparent input class, they are the number of the transparent outputs that every candidate of
the attempt spends.

The wallet can check this condition. The mode fee does not fall when the counts grow and the source
classes stay the same, and every candidate of an attempt has the source classes of these spend
counts. So, for lists that agree with the view and a valid size estimate
(`LayoutContext.ValidEstimate`), no evaluation and no step of a search for a least count within the
attempts then returns the error of the fee rule (`SearchContext.not_feeErrorCall`). The condition
gives no guarantee for a call that the wallet makes for a report with more spends in a source value
pool than the cap of that value pool.

### Attempts of the report

The attempts of the last round of each group, in the order of the search
(`SearchContext.reportAttempts`). The last round of a group is the one with its last set of
transparent outputs (`SearchContext.lastRounds`). When that round has no attempt, the report has no
attempt of the group. The wallet makes the all-notes calls for these attempts, after a search
without a result and without a record of any attempt. For a request without a transparent source
class, each group has one round, so they are all the attempts of the list
(`SearchContext.reportAttempts_of_no_sources`).

### Pair of an all-notes call

An attempt of the report with a change mode that the change strategy lists for its kind and its
source summary and that is not a split (`SearchContext.allNotesPairs`). The pairs come in the order
of the attempts, and for one attempt in the order of the change strategy.

### All-notes call

For a pair: the call of the balance function for the all-notes candidate of the attempt in the
change mode of the pair, in the rule context of the attempt, without a limit test
(`SearchContext.allNotesCall`). The wallet takes the numbers of the notes from the oldest-first
lists and their remainders, and those of the transparent inputs from the transparent outputs that
every candidate of the attempt spends. When a remainder has no total value, the call ends with the
error `SearchError.poolTotalOutOfRange`.

### Entry of an all-notes call

The attempt, the change mode, the all-notes candidate and the result of a call that does not end the
search: a balance or an error of the balance function (`AllNotesEntry`). The wallet makes the calls
in the order of the pairs, and stops at the first call that ends the search
(`SearchContext.allNotesCalls`).

### Covers the payouts

An entry covers the payouts when its result is a balance or the error `changeBelowThreshold`
(`AllNotesEntry.CoversPayouts`).

### Reason of a failure

Why the search over the attempts of a request has no result (`FailureReason`): change would be dust,
with the surplus of the record and the change threshold of its change mode; the surplus has no
destination, with the surplus of the record or, without a record and without an entry that covers
the payouts and breaks a limit, of the first entry with the error `changeBelowThreshold`, and with
whether the change strategy lists a change mode with a change output for the attempt of that record
or entry (for an entry, the model reports `true`, which is right under the guarantees, for lists
that agree with the view and a valid size estimate:
`SearchContext.runRequestReport_surplusHasNoDestination_facts`); limit exceeded, with the first
limit that the layout of the first entry that covers the payouts and breaks a limit breaks; closed
value pool, with a value pool; or insufficient funds.

With entries, insufficient funds holds the sum of the input totals of one entry and its required
amount. Without a pair, it holds the sum 0 and the least value over the potential attempts, which
need not exceed 0.

### Rank of an entry

For an entry with the error `valueTooLow` and a sum of the input totals of at most `MAX_MONEY`: the
excess of the required amount over that sum, and `MAX_MONEY + 1` when the required amount is absent
(`AllNotesEntry.rank`). For the reason "insufficient funds", the wallet reads the first entry of the
least rank.

### Required amount without a pair

The least value, over the potential attempts and their listed change modes that are not splits, of
the payouts with the ZIP 233 amount plus the mode fee for one spend in each source class of the
potential attempt, when that least value is at most `MAX_MONEY` (`SearchContext.noPairRequired?`). A
change mode whose checked mode fee is absent has no value, and so has a potential attempt with a
transparent class whose input size the wallet does not know (`SearchContext.potentialValues`,
`SearchContext.knowsSize`). The wallet knows the size of an input of the P2PKH classes without an
output (`TransparentSources.sizeKnown`), and that of another class when a list of the class has an
output.

### Choice of the reason

For the entries of the all-notes calls: the first reason that applies, in the order "limit
exceeded", "the surplus has no destination", "closed value pool" and "insufficient funds", or no
reason (`SearchContext.chooseReason`).

### Report of a search without a result

With a record of the kind `RecordKind.withChange`, the reason "change would be dust". Otherwise,
with a record of the kind `RecordKind.withoutChange`, the reason "the surplus has no destination"
(`SearchContext.surplusReason`), whose second value is about the list of the attempt of the record,
and not about the request or the account. Without a record, the error of the all-notes calls, or the
choice of the reason from their entries (`SearchContext.failureReport`).

### Function for a request with its report

The function for a request, with the report of a search without a result in place of "no result"
(`SearchContext.runRequestReport`). Its outcome is a result as a proposal, a failure with its reason
or with no reason, or an error that ends the search (`RequestOutcome`, which is `ProposalOutcome`
for the reasons `FailureReason`).

### Fixed context with another dust action

For a fixed context `sc` and a dust action `action`, the fixed context `sc.withDustAction action`:
it agrees with `sc` in every field but the dust action, which is `action`. Its rule context of each
kind is the rule context of `sc` with that dust action, and its list of the attempts is the list of
`sc`.

### Exactness of the reason "insufficient funds"

For every attempt of the report and every listed change mode that is not a split, no selection of
eligible notes of the attempt with a note in each source value pool passes rule V0, in that change
mode or in a split in its value pool.

## The proposal

### Transparent outputs of a proposal

The transparent outputs that the request fixes, and the transparent change output of the proposal
(`SearchContext.proposalTransparentOutputs`). The facts about proposals in this entry are for lists
that agree with the view, and those about coinbase outputs are for the lists of a change strategy.
Each output is worth at least its relay dust threshold
(`SearchContext.proposeRequest_transparentOutputs`).

A transaction that spends a coinbase output has no transparent output, when the class of the
coinbase output is a source class of the request and rule V3 holds for the list of a change strategy
(`SearchContext.outputSizes_eq_nil_of_coinbase`). The search forms a candidate with a coinbase
output only when its class is a source class, so a proposal that spends an output that the wallet
has as a coinbase output has no transparent output
(`SearchContext.proposeRequest_outputSizes_of_coinbase`). With the policy
`requireTransparentChange`, no proposal spends such an output
(`SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange`).

### List with splits

For the list of change modes that the change strategy lists for an attempt when it is asked for one
change output: a list of change modes whose change modes that are not splits are that list, in the
same order, and in which every split is directly followed by a change mode in the same value pool
with fewer change outputs (`ListWithSplits`, `SplitsDescend`). The change strategy lists a list with
splits when it is asked for splits. A list with splits has no condition on the least values of a
split, beyond that of a split itself.

### Choice of the change mode

For a candidate of an attempt and a list of change modes: the first change mode of the list that
passes the limit test and the balance test, with the balance of its call
(`SearchContext.chooseChangeMode`). The wallet skips a split whose call ends with the error of the
fee rule (`SearchContext.SkipsSplit`). Every other call that ends the search ends the choice with
its error. The wallet goes past a change mode when the change mode fails a test without an error
that ends the search, or when the wallet skips it (`SearchContext.GoesPast`).

### Unswept proposal

For a result of the function for a request: the proposal before the wallet adds further inputs to
it. It has the attempt and the notes of the result, with the change mode and the balance of the
choice of the change mode over the list with splits that the change strategy lists for the attempt.
When storage gives no answer to the wallet, the change mode and the balance are those of the result
(`SearchContext.unsweptProposal`).

### Free input

A dust note or an uneconomic output that the wallet spends in addition to the inputs of the result,
where the mode fee with the spend is the mode fee without it. For a payment, its value goes to the
change, and the wallet adds no free input to a proposal without a change output. For an all-funds
request, its value goes to the residual output, with or without a change output.

For such a request, the lock classes are all lock classes of the policy together, and there is no
search and no attempt of a search. A free input is not an eligible note and not an eligible output.
A free transparent input is at the address of a transparent input of the proposal without its free
inputs.

### Uneconomic output

A spendable transparent output worth more than 0 and at most the floor of its class. The search
selects no uneconomic output.

### Free output of a class

An output of a transparent input class that can be a free input: an uneconomic output of the class
at the address of a transparent input of the proposal without its free inputs. The free outputs are
from the list of the class, in the order of the list (`SearchContext.freeOutputsIn`). For a payment,
the list is that for the lock classes of the attempt of the result. For an all-funds request, it is
that for all lock classes of the policy together.

### Same addresses

Two lists of transparent outputs have the same addresses when each output of either list is at the
address of an output of the other (`SpendableOutput.SameAddresses`). The transparent inputs of a
proposal with free inputs have the same addresses as those of the proposal without them
(`SearchContext.sameAddresses_of_extendsOutputs`).

### Value pool searched for free inputs

The wallet looks for free inputs in a value pool when the value pool is a source value pool of the
result, holds a payment or is the value pool of the change, when it is a value pool of the request,
and when its cap is at least 1 (`SearchContext.searchesFreeNotes`). The wallet does not look for
free inputs in a value pool whose bundle only the padding of the caller requires.

### List of the free inputs of a value pool

The dust notes of a value pool searched for free inputs, and no note for every other value pool
(`SearchContext.freeNoteLists`).

### Attempt of a proposal with further inputs

For the attempt of the result, and the source value pools and the transparent inputs of the
proposal: the attempt with those source value pools and those inputs, and with the lock classes of
the attempt of the result. Its kind is the kind of the result when the source value pools and the
transparent inputs are those of the result, and `general` otherwise (`Attempt.withSources`). In a
search, a free transparent input occurs only for a result of the kind `general`
(`SearchContext.kind_eq_general_of_furtherOutputs_ne_nil`).

### Lists of change modes for every kind

For each kind of attempt and source summary: the list with splits that the change strategy lists
when storage gives an answer to the wallet, and the list of `SearchContext.listedModes` otherwise
(`SearchContext.modesFor`). The hypothesis that each is a list with splits is
`SearchContext.SplitsFor`.

### Tests of a candidate with further inputs

The test of the range, the test that the change strategy lists the change mode for the attempt of
the proposal, the limit test, and the call of the balance function, which returns a balance
(`SearchContext.PassesFurtherTests`, `SearchContext.furtherBalance?`). A candidate that fails a test
is no error. A candidate with free inputs must also pay at most the fee of the unswept proposal
(`TransactionBalance.PaysAtMost`).

### Test of a new candidate

In the procedure with free inputs, a function from the notes and the transparent inputs of a new
candidate to the balance with which the wallet keeps the candidate, or to no balance when the wallet
does not keep it (`CandidateTest`). A new candidate of a step has the inputs of the proposal that
the wallet has kept, and first inputs of the step. The steps of the procedure are the same for every
test (`SearchContext.addInputsBy`). For a payment, the balance is that of the tests of a candidate
with further inputs, when it pays at most the fee of the unswept proposal
(`SearchContext.freeInputBalance?`).

### Inputs of one input class

Notes of one value pool, or transparent outputs of one transparent input class, in the order in
which the wallet adds them to a candidate (`ClassInputs`). A step of the procedure with free inputs
is for such inputs. The inputs of the steps are the dust notes of each value pool searched for free
inputs, in the pool order, and then the free outputs of each source class of the request, in order
(`SearchContext.stepInputs`).

### Fee test for free inputs

The condition on the mode fee of a new candidate with free inputs: the mode fee is that of the
unswept proposal, which has no free input (`AdmitsFee`). The wallet makes the test at every number
of free inputs that it tries. A mode fee that passes the test is at most that of the unswept
proposal (`AdmitsFee.le`).

### Number of further spends

For the inputs of a step and the proposal that the wallet has kept: the greatest number, up to the
number of the inputs, for which the mode fee with that many further spends in their input class
passes the fee test (`SearchContext.freeCount`, `SearchContext.sameModeFee`). A smaller number does
not always pass. The mode fee can fall with the first input from outside a value pool in the first
stage of closure, and rise again with later ones, so that 0 and 3 further spends pass, and 1 and 2
do not. The wallet makes the fee test at each number that it tries. In a class that already is a
source class, and from a number that passes on, the numbers that pass are the numbers up to that
greatest number (`SearchContext.sameModeFee_iff_le_freeCount`).

### Proposal

An attempt, the notes of a candidate in each value pool, a change mode and a balance (`Proposal`).
The result of the function for a request with its report is a proposal, and the procedure with free
inputs keeps a proposal from step to step. The candidate of a proposal is that of its notes and of
the transparent outputs that every candidate of its attempt spends (`Proposal.candidate`).

### Proposal with free inputs

For a result and its unswept proposal: the proposal after the wallet goes through the value pools
searched for free inputs, in the pool order, and then through the source classes of the request, and
keeps, for each, the greatest number of first dust notes or first free outputs, up to the number of
further spends, whose candidate passes the fee test and the tests of a candidate with further inputs
and pays at most the fee of the unswept proposal (`SearchContext.addFreeInputs`). It is the unswept
proposal when the wallet keeps no free input.

### Sound proposal with further inputs

A proposal whose notes in each value pool are the notes of a sound unswept proposal followed by
first notes of a given list, with distinct positions, worth more than 0 and in usable value pools,
and that passes the tests of a candidate with further inputs (`SearchContext.FurtherInputsSound`).
Its first transparent inputs are those of the result.

### Sound proposal with free inputs

A sound proposal with further inputs from the lists of the free inputs, with the transparent inputs
of the result followed by first free outputs of each source class of the request, the change mode of
the unswept proposal, the mode fee of the unswept proposal and a fee at most the fee of the unswept
proposal (`SearchContext.FreeInputsSound`).

### Fee saved

For a proposal with free inputs: the fee of the unswept proposal less the fee of the proposal
(`Proposal.feeSaved`). It is positive only when the unswept proposal adds its surplus to the fee and
the surplus with the free inputs is at least the policy dust threshold or above the cap.

### Total value of the further inputs

For the attempt and the notes of the result and a proposal: the sum, over the value pools, of the
total value of the further notes of the proposal in the value pool, plus the total value of its
further transparent inputs (`Proposal.freeValue`).

### Net value of a value pool

For a transaction: the value of its outputs in the value pool, payments and change, less the value
of its spends in the value pool, as an integer.

### Note-management policy

A running component of the wallet that keeps the notes of one value pool close to a target
distribution of values. In the model, the outputs of the policy are inputs.

### Managed value pool

The value pool in which a note-management policy keeps its distribution (`SweepPlan.pool`).

### Sweep

The further notes that the wallet spends in the managed value pool, in addition to the inputs of the
result, to consolidate small notes for a note-management policy.

### Sweep plan

What a note-management policy returns for a sweep: the managed value pool, the greatest number of
logical actions of its bundle, and the lists of notes of the managed value pool that the policy
admits, in its order of preference (`SweepPlan`). Without a policy, without a plan, or without an
answer to the request to storage before the choice of the change mode, the wallet has no sweep plan.

Without an answer from storage to a query of a sweep, the sweep plan has no list. With a change
strategy whose policy is `requireTransparentChange`, the wallet does not sweep, and the proposal of
a request is the same for every sweep plan as for none (`SearchContext.sweepPlan?`,
`SearchContext.proposeRequest_of_requiresTransparentChange`).

### Request to storage before the choice of the change mode

The one request with which the wallet reads what the note-management policy needs, before it chooses
the change mode of the unswept proposal.

### Lists of a sweep plan that fit the result

Every note of every list is a spendable note of the managed value pool in a view, with a lock class
of the attempt of the result, is worth more than 0, and has no position of a note of the result; the
notes of each list have distinct positions (`SweepPlan.ListsValid`).

### Conditions of a sweep plan on the layout

The bundle of the managed value pool has at most the logical actions of the plan, every other bundle
has the spends and the real outputs of the unswept proposal, and the transparent part is that of the
unswept proposal (`SweepPlan.LayoutHolds`).

### Amount above the mode fee

For a transaction: the fee that it pays less the mode fee of its change mode for its spend counts,
as an integer.

### Conditions on the fee of a sweep

Two conditions on the transaction of a candidate of a sweep. The transaction pays at most as much
above its mode fee as the transaction of the unswept proposal pays above its own mode fee
(`TransactionBalance.ExcessAtMost`). The transaction pays at most the fee that the transaction of
the unswept proposal pays plus the total value of the notes of the sweep
(`TransactionBalance.PaysAtMost`).

### Number of change outputs in a value pool

For a change destination and a value pool: the number of shielded change outputs when the change
goes to the value pool, and 0 otherwise (`changeCountIn`).

### Proposal of a sweep

For a result, its unswept proposal and a sweep plan: the proposal with the first notes of the first
list of the plan for which the wallet keeps a count, with the greatest such count; the unswept
proposal when the wallet keeps none (`SearchContext.sweep`). The wallet keeps a count only when the
change mode of its candidate has a change output, so a proposal of a sweep with further notes has
one (`SearchContext.sweep_hasChangeOutput`).

### Further notes of a proposal

For the notes of the result, a proposal and a value pool: the notes of the proposal in the value
pool after the notes of the result (`Proposal.furtherNotes`).

### Further transparent inputs of a proposal

For the attempt of the result and a proposal: the transparent outputs that the proposal spends after
those that every candidate of the attempt spends (`Proposal.furtherOutputs`). The further inputs of
a proposal are its further notes and these transparent inputs. A proposal without a further input
spends the inputs of the result alone (`Proposal.SameInputs`). The proposal of a sweep has no
further transparent input.

### Proposal of a request

The outcome of the function for a request with its report, with the proposal of the result in place
of the result: the unswept proposal, then the proposal of a sweep when the wallet sweeps, and the
proposal with free inputs otherwise (`SearchContext.proposeRequest`).

## All-funds requests

### All-funds request

A request to spend all funds in the input classes that it names (`AllFundsRequest`): a send-max, a
shielding or a coinbase shielding. In a send-max, the residual output is the payment to the
recipient, and for a recipient of ZIP 320 the ephemeral output. In a shielding, the sources are
transparent outputs alone, and the residual output is shielded change: one change output at the
start, which the wallet can split.

In a coinbase shielding, the sources are coinbase outputs alone, at most as many as the count of the
caller, and the residual output is a shielded payment to a given address. An all-funds request has
the other payouts and the ZIP 233 amount in its fixed context, a residual output, a least value of
that output and a bound on the spend counts. It does not depend on the policy of a change strategy
for transparent change (`AllFundsRequest.contextWith_requiresTransparentChange`). The other requests
of the model are payments, whose payouts are fixed.

### Residual output

The output of an all-funds request that has what the inputs leave after the other payouts, the ZIP
233 amount and the mode fee (`ResidualOutput`): a payment in a value pool, a transparent output of a
given size, or the shielded change outputs of the transaction: one change output, or a split. A
shielding starts with one shielded change output, and the wallet can split it after the first
proposal. The change mode of the transaction follows from it (`ResidualOutput.changeMode`). With a
payment or a transparent output, the transaction has no change output, and the change mode has no
successor.

### Fixed context with the residual output at a value

For an all-funds request, its fixed context with the change mode of the request, without its split,
as the one listed change mode. For a payment in a value pool and for a transparent output, the
payouts have the residual output at that value. For a shielding, the payouts are the other payouts
alone, and the wallet delivers the residual as change (`AllFundsRequest.contextWith`,
`AllFundsRequest.rules`). The layout and the mode fee do not depend on the value
(`AllFundsRequest.layoutOf`, `AllFundsRequest.modeFee`).

### Bound of a request on the spend counts

A condition on the spend counts of all input classes together that still holds when a count falls
(`PathBound`). A send-max and a shielding have none (`PathBound.unbounded`). In a coinbase
shielding, the inputs with coinbase outputs are at most the count of the caller, over all their
classes together (`PathBound.coinbaseInputs`).

### Within the limits of an all-funds request

Spend counts are within the limits of the request when the layout is within the limits and the spend
counts satisfy the bound of the request (`AllFundsRequest.withinLimits`).

### Residual

For an all-funds request and a candidate: the sum of the input totals, less the other payouts with
the ZIP 233 amount, less the mode fee (`AllFundsRequest.residualOf`). It is an integer, and can be
less than 0. The surplus of a payment is a natural number.

### Least residual

The least residual with which the wallet can answer an all-funds request
(`AllFundsRequest.leastResidual`). For a payment in a value pool it is the least value of the
request. For a transparent output it is the greater of that value and the relay dust threshold. For
a split of the change it is the greater of that value and the sum of the least values of the
outputs.

For one shielded change output it is the greater of that value and the cutoff from which the output
has a positive surplus whole (`ChangeSettings.wholeSurplusThreshold`): the policy dust threshold
under `reject`, 0 under `allowDustChange`, and under `addDustToFee` the lesser of the policy dust
threshold and `maxSurplusToFee + 1`.

### Candidate that is admissible at a residual

For an all-funds request: a candidate within the limits of the request for which the balance call
succeeds with the residual output at that value, with the whole residual in the residual output and
exactly the mode fee. The value is at least the least value of the path and at least the relay dust
threshold of a transparent residual output (`AllFundsRequest.AdmissibleAt`). The value is then the
residual of the candidate (`AllFundsRequest.AdmissibleAt.residualOf_eq`).

Under the preconditions of the request, a candidate with inputs from usable value pools and input
totals within the range of amounts is admissible at a value exactly when it is within the limits,
the value is its residual, and the value is at least the least residual
(`AllFundsRequest.admissibleAt_iff`).

### Balance of a candidate at its residual

For an all-funds request and a candidate: the balance of the balance call with the residual output
at the residual of the candidate, when the input totals are in the range, the spend counts are
within the limits of the request, the residual is at least the least residual, and the call returns
a balance (`AllFundsRequest.deliver?`). Otherwise there is no balance, also when the fee rule
returns an error. There is a balance exactly when the candidate is admissible at its residual
(`AllFundsRequest.deliver?_eq_some_iff`).

### Proposal that delivers a residual

For an all-funds request: a proposal with the change mode of the request, a candidate that is
admissible at the residual, and the balance of the balance call there
(`AllFundsRequest.ProposalDelivers`). A proposal that answers the request delivers its residual
(`AllFundsRequest.IsAnswer`).

### Request with a split

For an all-funds request with shielded change and a split in the same value pool: the request with
that split as its change outputs (`AllFundsRequest.splitRequest?`). It has the fixed contexts and
the preconditions of the request without the split. Its layout, its mode fee and its least residual
are those with the split, and the wallet tests that layout against the same limits.

### First proposal of an all-funds request

The proposal that the function for the request returns: `AllFundsRequest.maxSpendable`, or
`AllFundsRequest.everything` for a request for everything. Under the assumptions of
`AllFundsRequest.Assumptions`, the proposal answers the request (`AllFundsRequest.IsAnswer`) in the
change mode of the request.

### Unswept proposal of an all-funds request

The proposal after the choice of a split and before the wallet adds further inputs. The wallet makes
no sweep for an all-funds request. For the choice, the wallet goes through the list of change modes
for the request, in order, up to the change mode of the request (`AllFundsRequest.unswept`,
`AllFundsRequest.modesBefore`). The wallet skips a change mode that is no split in the value pool of
the change, and a split with which the candidate has no balance at its residual.

The unswept proposal has the inputs of the first proposal, with the first split that the wallet does
not skip. When it skips every change mode, and without a list, it is the first proposal. The
residual plus the mode fee is the same for both proposals.

### Free inputs of an all-funds request

The dust notes and the uneconomic outputs that the wallet adds to the unswept proposal, by the
procedure of a payment (`AllFundsRequest.withFreeInputs`, `SearchContext.addInputsBy`). The wallet
looks for them in the named input classes alone, and in the lists from storage, behind the eligible
inputs. A value pool with a cap of at least 1 takes part when it is a source value pool, or holds
the residual output or another payout.

Every named transparent input class takes part. The wallet takes only its uneconomic outputs at the
address of a transparent input of the unswept proposal. The test of a new candidate is
`AllFundsRequest.deliver?` for the request of the unswept proposal. So the value of a free input
goes to the residual output, and the residual is computed again for each new candidate. A new
candidate of a step that passes the fee test never fails by its value
(`AllFundsRequest.deliver?_isSome_iff_of_step`).

### Final proposal of an all-funds request

The first proposal after the choice of a split and the step with free inputs
(`AllFundsRequest.finalProposal`). The functions for a whole request return it in the place of the
first proposal (`AllFundsRequest.maxSpendableFinal`, `AllFundsRequest.everythingFinal`). The next
facts hold under the assumptions of `AllFundsRequest.Assumptions`. The first inputs of the final
proposal are those of the first proposal.

The free inputs of the final proposal are of named input classes, worth more than 0 and at most the
floors of their classes. Its transaction pays exactly its mode fee, and its residual is that of the
unswept proposal plus the value of the free inputs. The claim of the greatest residual is about the
first proposal, and not about the final one. For a request for everything, the final proposal spends
every eligible input.

### Preconditions of an all-funds request

The guarantees of the context of the rules for the request (`AllFundsRequest.MeetsPreconditions`).
In particular, the residual output is in no value pool in the first or the second stage of closure.
The model has them as a hypothesis of theorems, and no function that returns an error for a request
that does not meet them. They are weaker than the test of a request before the selection: the wallet
checks more, for example that the spend policy of a send-max to a transparent recipient does not
permit coinbase outputs alone.

### Choice of counts

In the selection of an all-funds request: for each named input class, a number from 0 to the length
of its list, and not 0 for all. Its sources are the classes with a positive number.

### Set of sources

In the selection of an all-funds request: a non-empty set of the input classes with a non-empty
list. The wallet goes through all of them. Of two sets, the one that has the first class at which
they differ comes first, so a set comes before each of its subsets (`CountChoices.sourceSets`).

### Taken choice

A choice of counts that the wallet takes from a set of sources (`CountChoices.takenFrom`). When the
choice with every input of the lists of the set is within the limits, the wallet takes it alone.
Otherwise the wallet goes through the choices of positive counts of all classes of the set but the
last, and takes for each the choice with the greatest count of the last class that is within the
limits, if there is one.

Every choice within the limits has a taken choice with the same sources and at least as many inputs
of each class (`CountChoices.exists_mem_taken`). The model has the greatest count of the last class
as the result of a search from the greatest number downward (`CountChoices.lastCount`). It states
this result and the order of the taken choices, and neither the steps of a binary search nor their
number.

### Order of the choices

The order in which the wallet goes through choices of counts (`CountChoices.Precedes`), for the
named input classes in their order. The sources come first: when the sources of two choices differ,
the choice with an input of the first class at which they differ comes before the other. When the
sources are the same, the choice with the greater count of the first class at which the counts
differ comes before the other.

The comparison of the sources is over all classes, the notes and the transparent input classes,
before any comparison of counts. So one input of each of two classes comes before two inputs of the
first class alone. Of two different choices, exactly one comes before the other. The taken choices
are in this order (`CountChoices.pairwise_taken`).

### Useful length

For an input class of a set of sources, and the lists of an all-funds request: the greatest count of
the class, up to the length of its list, with which the choice with that count and one input of each
other class of the set is within the limits. It is 0 when there is none
(`CountChoices.usefulLength`). With a size estimate that does not fall as a layout grows, no choice
within the limits with inputs of exactly the classes of the set has more inputs of the class
(`CountChoices.le_usefulLength`).

### Work of a set of sources

It is 0 when the choice with every input of the lists of the set is within the limits. Otherwise it
is the product of the useful lengths of all classes of the set but the last
(`CountChoices.setWork`): the number of the choices of counts of these classes, each count up to its
useful length (`CountChoices.setWork_eq_length_choicesFrom`). For a set of one class, that product
is 1.

### Named input class

For an all-funds request: the notes of a usable value pool of the request, also with the cap 0
(`AllFundsRequest.namedPool`), or a source class of the request (`AllFundsRequest.classes`). Beside
a transparent residual output, a class with coinbase outputs is no source class. The notes of a
value pool of the request that is not usable are no named input class
(`AllFundsRequest.requestPoolNotUsable`).

### List from storage

For an input class, an all-funds request and all lock classes of the policy together: the inputs of
the class that storage returns, most valuable first, and at most as many as the cap of the class.
The eligible inputs come first. When the cap leaves room, the uneconomic inputs come behind them:
dust notes, or uneconomic outputs. The argument `lists` of a function for an all-funds request holds
these lists.

### List of a named input class

The eligible inputs of the class, at the front of its list from storage. The selection reads this
list, and the wallet takes no choice with another input. So a class with uneconomic inputs alone has
an empty list, and is no source. The uneconomic inputs behind it are no part of it, and the wallet
looks for free inputs among them. An all-funds request has no attempts and no groups of lock
classes. The values of the inputs of the list are `AllFundsRequest.values`.

### Price of a choice

For a choice of counts in an all-funds request: the choice with the residual of its candidate, or an
error, when the mode fee or the sum of the input totals exceeds `MAX_MONEY`
(`AllFundsRequest.price`).

### Kept choice

In the selection of an all-funds request, the first of the taken choices with the greatest residual
(`AllFundsRequest.select`, `AllFundsRequest.select_eq_some`). The first is that in the order of the
choices, and it can have fewer inputs than another choice with the same residual. When the selection
keeps a choice, that choice is also the first one with the greatest residual of all choices within
the limits (`AllFundsRequest.kept_eq_some_iff_isFirstGreatest`).

Several choices can have the greatest residual, and at most one of them is the first
(`AllFundsRequest.IsFirstGreatest.unique`). The selection ends without an error and keeps no choice
exactly when no choice is within the limits
(`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`). The first error of a price
ends the selection instead, also when the wallet has kept a choice before.

### Test of the range of an all-funds request

One test for the request, before the selection: the total values of the eligible inputs of all named
input classes, also of a class with the cap 0, are present and sum to at most `MAX_MONEY`
(`AllFundsRequest.passesRange`).

### Selection of eligible inputs for an all-funds request

Distinct eligible notes and outputs of the view in the named input classes, in all lock classes of
the policy (`AllFundsRequest.EligibleSelection`). The wallet need not have its inputs in a list.

### Proposal with the greatest residual

The proposal that the wallet makes for an all-funds request from the kept choice
(`AllFundsRequest.greatestProposal`). Its inputs are the first inputs of the lists, as many as the
choice has. The value of the residual output is the residual of its candidate
(`AllFundsRequest.residualOf`), and a proposal has no field for it. Under the assumptions of
`AllFundsRequest.Assumptions`, it is at least the residual of every selection of eligible inputs of
the view with at least one input with which the wallet can answer the request
(`AllFundsRequest.IsGreatest`). When the function returns `none` under the same assumptions, no such
selection is admissible (`AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none`).

### Number of eligible inputs of a named input class

For an all-funds request: the number of the inputs of the class worth more than its floor, in all
lock classes of the policy together (`AllFundsRequest.eligibleCounts`). The wallet has it from
storage, also for a class with the cap 0. The list of the class can have fewer inputs, because of
the cap.

### Function for the inputs that one transaction can spend

The function of the wallet for an all-funds request that asks for the greatest residual
(`AllFundsRequest.maxSpendable`). The wallet makes the test of the range, then the selection. A
failed test is an error of the request. After the test, under the assumptions of
`AllFundsRequest.Assumptions`, the outcome is the proposal with the greatest residual, a failure
with one reason, or the error of the fee rule (`AllFundsRequest.maxSpendable_cases`).

The wallet makes the checks of the request before the call. Its proposal is the first proposal of
the request. The function for the whole request is `AllFundsRequest.maxSpendableFinal`. Both
functions are without a work limit, and a wallet returns the outcome with the limit
(`AllFundsRequest.withWorkLimit`).

### Work of a request

For an all-funds request and its lists: the number of the sets of sources, plus the works of these
sets (`AllFundsRequest.selectionWork`). It is 0 when no named class has a non-empty list. When all
inputs of each set of sources fit one transaction, the work is the number of the sets, for lists of
any length (`AllFundsRequest.selectionWork_eq_length_of_withinLimits`). With a size estimate that
does not fall as a layout grows, the wallet takes at most as many choices of counts as the work
(`AllFundsRequest.length_takenChoices_le_selectionWork`). The work does not count the tests with
which the wallet finds the useful lengths.

### Work limit

A number that is a setting of the wallet, for the work of an all-funds request that makes a
selection. The model has it as an argument, and has no value for it. After the test of the range and
before the selection, the wallet returns the error `RequestError.selectionTooLarge` when the work is
more than the limit (`AllFundsRequest.withWorkLimit`). The error has the number of the sets of
sources when that number alone is more than the limit, and otherwise the work
(`AllFundsRequest.workError?`). The error does not say whether a choice is within the limits. A
request for everything has no work limit.

### Reason of an all-funds request without a proposal

One of these (`AllFundsReason`): inputs do not qualify, for a request for everything alone; there is
no eligible input; the spend counts do not satisfy the bound of the request; the layout breaks a
limit; or a value is missing. For the inputs that one transaction can spend, with an eligible input
and without a choice within the limits, the reason is about choices of one input
(`AllFundsRequest.noChoiceReason?`): for no class with an eligible input does one input satisfy the
bound, or the layout of one input of the first class that does breaks the limit of the reason.

For a request for everything, the bound and the limits are about all eligible inputs. The reasons of
a payment are another type (`FailureReason`), because they are about the attempts of a search.

### Missing value

For an all-funds request and a priced choice with a residual less than the least residual: the least
residual less the residual, as integers (`AllFundsRequest.valueReason?`). Under the assumptions of
`AllFundsRequest.Assumptions`, for the kept choice, it is the least value that is missing for a
selection of eligible inputs with at least one input within the limits
(`AllFundsRequest.of_maxSpendable_eq_valueMissing`). It does not say how much a further input must
be worth.

### Request for everything

An all-funds request that asks for every unspent input that the spend policy permits and that is
worth more than the floor of its class (`AllFundsRequest.everything`). A request that names an
ephemeral receiver asks for no note. A request that names all receivers of the account does not ask
for an output at an ephemeral receiver that is in no report of storage (`EverythingReports`).

The request fails when a report of storage has an input worth more than the floor of its class, in a
named input class or outside the named input classes. The outcome is a proposal only when no report
has such an input (`AllFundsRequest.EveryInputQualifies`) and there is an eligible input
(`AllFundsRequest.exists_everything_eq_result_iff`).

The wallet makes no selection. After the test of the range, under the assumptions of
`AllFundsRequest.Assumptions`, the outcome is a proposal that spends every eligible input, a failure
with one reason, or the error of the fee rule (`AllFundsRequest.everything_cases`). The outcome
depends on the reports only through the four lists of the reason
`AllFundsReason.inputsDoNotQualify`: the classes and the value pools with a reported input worth
more than the floor of its class, each with its numbers
(`AllFundsRequest.everything_congr_reports`).

Within the limits, the lists hold every eligible input
(`AllFundsRequest.mem_first_of_withinLimits`). Its proposal is the first proposal of the request.
The function for the whole request is `AllFundsRequest.everythingFinal`.

### Reports of storage for a request for everything

Four reports on the unspent inputs that the request cannot spend, from the view of the lists
(`EverythingReports`). The first has, for each named input class, a count, a total value and a
greatest value of the inputs at the receivers of the request that qualify in no lock class of the
policy, without the outputs at ephemeral receivers when the request names all receivers of the
account. The second is empty for a request that does not name all receivers of the account.

For a request that names all of them, it has the same three numbers for unspent outputs at the
ephemeral receivers of the account, for each transparent input class that the spend policy permits,
also a class that the transaction excludes. Such an output is in the report when the transaction
that created it has no input of the wallet, or when storage has seen the output unspent at a height
above the expiry height of that transaction.

The lock class, the confirmations and the maturity of the output do not matter for the report. For
such a request, every other unspent output at an ephemeral receiver is in no report. Such a request
does not ask for that output, and can have a proposal without it. The third has, for each class that
the spend policy permits and the transaction excludes, the count and the total value of the outputs
at the receivers of the request worth more than the floor, also locked and immature ones, without
the outputs at ephemeral receivers when the request names all receivers of the account.

The fourth has, for each value pool that the spend policy permits and that is not usable, the same
three numbers as the first for the unspent notes of the account in it, whatever their lock class and
their confirmations. The wallet does not read the fourth report for a request that names an
ephemeral receiver, so storage need not compute it. The first, the second and the fourth report have
no floor, so their numbers can have inputs worth at most the floor. Storage must keep each unspent
note or output in at most one report, and in no list when it is in a report. The model takes this
contract as given, and has no theorem about it.

### Class that the transaction excludes

For an all-funds request: a transparent input class that the spend policy permits and that is no
source class, because it has coinbase outputs and the transaction has a transparent payout, such as
a transparent residual output (`AllFundsRequest.excludedClass`).

### Inputs that do not qualify

The reason of a request for everything when some reported input is worth more than the floor of its
class (`AllFundsReason.inputsDoNotQualify`). It has the numbers that storage reports for each such
class, and in a list of its own those for each value pool of the request that is not usable and that
has a reported note worth more than the floor of its class (`AllFundsRequest.notUsableNotes`). It is
the first of the reasons, before "no eligible input", the bound of the request, the limits and the
missing value (`AllFundsRequest.EverythingStates`).

## Amounts and general lemmas

### Sum over the input classes

The sum of a function over all input classes (`sumClasses`), and over all input classes except one
(`sumClassesExcept`). The sum of the input totals is a sum over the input classes.
