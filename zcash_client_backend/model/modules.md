# Modules of the Lean model

This document describes each Lean file of the model: the root module, the model modules in
`InputSelection/` and the example modules in `InputSelection/Examples/`. It also describes the
modules of the program `selection-cases` in `SelectionCases/`. The description of a file names the
declarations of the file, and says what each is about. The Lean file has the full statement of each
theorem, with every hypothesis. A description can leave out the hypotheses that
many theorems have. The [README](README.md#hypotheses-that-many-theorems-share) lists these standing
hypotheses.

The sections are the parts of the model, with the same names as in the README and in [the
glossary](glossary.md). Within a part, a file comes in most cases after the files that it builds on.
The imports at the head of a Lean file name those files. The section
[The program `selection-cases`](#the-program-selection-cases) is about the program, which is not a
part of the model. The section [Examples](#examples) comes last. The section lists the fixture
modules first, and then the other example modules by the part that they give examples for.

Contents:

- [The root module](#the-root-module)
- [Rules of a transaction](#rules-of-a-transaction)
- [Layout, limits and fees](#layout-limits-and-fees)
- [Lower-bound modes and the most valuable notes](#lower-bound-modes-and-the-most-valuable-notes)
- [Least counts and families](#least-counts-and-families)
- [Lists from storage](#lists-from-storage)
- [Transparent inputs and outputs](#transparent-inputs-and-outputs)
- [The search](#the-search)
- [The request and its report](#the-request-and-its-report)
- [The proposal](#the-proposal)
- [All-funds requests](#all-funds-requests)
- [Amounts and general lemmas](#amounts-and-general-lemmas)
- [The program `selection-cases`](#the-program-selection-cases)
- [Examples](#examples)
  - [Examples: Fixture modules](#examples-fixture-modules)
  - [Examples: Rules of a transaction](#examples-rules-of-a-transaction)
  - [Examples: Layout, limits and fees](#examples-layout-limits-and-fees)
  - [Examples: Lower-bound modes and the most
    valuable notes](#examples-lower-bound-modes-and-the-most-valuable-notes)
  - [Examples: Least counts and families](#examples-least-counts-and-families)
  - [Examples: Lists from storage](#examples-lists-from-storage)
  - [Examples: Transparent inputs and outputs](#examples-transparent-inputs-and-outputs)
  - [Examples: The search](#examples-the-search)
  - [Examples: The request and its report](#examples-the-request-and-its-report)
  - [Examples: The proposal](#examples-the-proposal)
  - [Examples: All-funds requests](#examples-all-funds-requests)
  - [Examples: Amounts and general lemmas](#examples-amounts-and-general-lemmas)

## The root module

### [`InputSelection.lean`](InputSelection.lean)

The root module, which imports the model modules:

<details>
<summary>The imported modules, in the order of the imports</summary>

`Basic`, `InputClass`, `TransparentChange`, `CeilDiv`, `TransparentLayout`, `Amounts`, `Sums`,
`SpendableOutput`, `GrowingSets`, `Closure`, `Payouts`, `PayoutsRange`, `RuleV2`, `ListNat`,
`ListSum`, `ListPrefix`, `ListExcept`, `ListMinOn`, `ListPerm`, `ListSublists`, `InsertionSort`,
`FunctionUpdate`, `SameSources`, `CountChoices`, `ChangeOutputs`, `RuleV1`, `RuleV1Facts`,
`TransparentRuleV1`, `ChangeThreshold`, `Candidate`, `SourceSummary`, `Records`, `Mode`, `BaseList`,
`NoChangeRuleV1`, `ModeRuleV1`, `RuleContext`, `Surplus`, `Admissible`, `AdmissibleFacts`,
`Balance`, `BalanceTheorems`, `BalanceErrors`, `BundlePadding`, `BundleStyle`, `BundleLayout`,
`BundleGrowth`, `Layout`, `LayoutGrowth`, `LayoutClosure`, `LayoutOutputs`, `LayoutSpend`,
`PaddingFacts`, `SizeEstimate`, `Limits`, `Cap`, `FeeRule`, `ModeFee`, `ClassFloor`,
`DefaultThresholds`, `ModeFeeContext`, `ModeFeeBalance`, `LowerBound`, `NoChangeFacts`,
`LowerBoundFacts`, `Notes`, `Selection`, `MostValuable`, `LeastCount`, `Family`, `FamilyLeastCount`,
`NoteOrder`, `LockClasses`, `NoteListRemainder`, `NoteLists`, `NoteListAnswerFacts`,
`NoteListRelations`, `SearchLists`, `MostValuableQuery`, `AttemptNotes`, `AttemptLists`,
`AttemptListNotes`, `ListTotals`, `RangeTest`, `ListMembers`, `ListFamilies`, `ListFamilyFacts`,
`AgreeingLists`, `TransparentSources`, `SearchContext`, `ClassOrder`, `OutputSets`, `OutputRange`,
`ChangeStrategy`, `ChangePoolFacts`, `ChangeStrategyFacts`, `Attempts`, `Rounds`, `RoundOrder`,
`AttemptFacts`, `FreeOutputs`, `AttemptOutputs`, `LeastCountErr`, `BalanceCall`, `BalanceCallFacts`,
`SearchStep`, `ListLeastCountErr`, `SurplusRecord`, `Evaluation`, `EvaluationTheorems`,
`EvaluationRecord`, `CandidateRun`, `CandidateOutcomes`, `RunResults`, `ProposalFacts`,
`OneSourceAttempt`, `OneSourceSound`, `OneSourceComplete`, `EarlierChoices`, `AttemptSequence`,
`AttemptSteps`, `FamilySearch`, `CoveringCount`, `SeveralSourceAttempt`, `SeveralSourceSound`,
`SeveralSourceComplete`, `PotentialAttempts`, `TransparentChecks`, `RequestChecks`,
`RequestCheckOrder`, `AttemptsSearch`, `RequestSearch`, `SearchRecord`, `Request`, `RequestSound`,
`RequestErrors`, `RequestComplete`, `ReportPairs`, `ReportCalls`, `FailureReasons`, `FailureValues`,
`ReasonChoice`, `Proposal`, `ProposalOutcome`, `FailureReport`, `ReportEntries`, `ReportLimit`,
`ReportReasons`, `ReportFunds`, `ReportClosed`, `RecordFacts`, `ReportDust`, `ListWithSplits`,
`ChangeChoice`, `UnsweptProposal`, `ProposalSound`, `DownwardSearch`, `DustNotes`, `FurtherInputs`,
`ClassInputs`, `FurtherTests`, `FurtherSound`, `FreeInputCount`, `FreeInputStep`, `FreeInputs`,
`FreeInputSound`, `FreeInputFee`, `FreeInputValue`, `SweepPlan`, `SweepStep`, `SweepSound`,
`SweepFacts`, `RequestProposal`, `StrategyRequest`, `ProposalTests`, `TransparentProposal`,
`TransparentOutputs`, `NoChangeProposal`, `StrategyReport`, `WholeSurplus`, `ResidualOutput`,
`AllFundsRequest`, `AllFundsPaths`, `AllFundsAdmissible`, `AllFundsDelivery`, `TakenChoices`,
`ChoiceOrder`, `ChoiceWork`, `AllFundsLists`, `AllFundsSelection`, `AllFundsFirstGreatest`,
`AllFundsView`, `AllFundsRange`, `AllFundsProposal`, `AllFundsGreatest`, `AllFundsNumbers`,
`EverythingReports`, `AllFundsReasons`, `AllFundsMaxSpendable`, `AllFundsEverything`,
`AllFundsEverythingFacts`, `AllFundsSplit`, `AllFundsFreeInputs`, `AllFundsFinal`,
`EphemeralRequest` and `AllFundsWork`.

</details>

## Rules of a transaction

### [`InputSelection/Basic.lean`](InputSelection/Basic.lean)

- The value pools (`Pool`).
- The position of a value pool in the pool order (`Pool.index`).
- The first value pool that satisfies a predicate (`Pool.first?`).
- The first value pool at which a proposition does not hold (`Pool.firstFailing?`).
- The decidable equality of functions on the value pools (`Pool.decEqFun`).
- Sets of value pools (`PoolSet`) with their enumeration (`PoolSet.ofBools`, `PoolSet.forall_iff`)
  and the list of the eight sets of value pools (`PoolSet.all`, `PoolSet.mem_all`).
- The set of the value pools of a list (`PoolSet.ofList`, `PoolSet.single`, with
  `PoolSet.single_eq_false_iff`).
- The value pools of a set in the pool order and their number (`PoolSet.members`, `PoolSet.card`),
  each once (`PoolSet.nodup_members`), with the set whose only value pool in the pool order is `x`
  (`PoolSet.eq_single_of_members_eq`).
- The first value pools of a set in the pool order (`PoolSet.firstPools`, with
  `PoolSet.members_firstPools`, `PoolSet.card_firstPools` and `PoolSet.eq_true_of_firstPools`).
- No other model module names a particular value pool in code.

### [`InputSelection/Closure.lean`](InputSelection/Closure.lean)

The closure states and their order (`Closure`), what a transaction does in one value pool
(`PoolUsage`), the rule of each closure state (`Closure.Rule`), assignments of closure states
(`PoolClosures`), and the value pools of a set in one closure state, in the reverse of the pool
order (`PoolClosures.poolsIn`, `PoolClosures.mem_poolsIn_iff`).

### [`InputSelection/Payouts.lean`](InputSelection/Payouts.lean)

- A transparent output with its value and its size (`TransparentOutput`).
- The transparent outputs that a request fixes (`Payouts.transparentOutputs`).
- The size of the ephemeral output of ZIP 320 (`Payouts.ephemeralOutputSize`) and the sizes of the
  transparent outputs of the payouts (`Payouts.transparentOutputSizes`).
- Payouts (`Payouts`) with the total value outside the payments in the value pools
  (`Payouts.outsideValuePools`).
- Payouts that are all payments in one value pool (`Payouts.InOnePool`, `Payouts.onePool?`, with
  `Payouts.InOnePool.eq` and `Payouts.onePool?_eq_some_iff`).
- The shielded change and the change destination (`ShieldedChange`, `ChangeDestination`,
  `changePool`).
- The outputs in a value pool (`Payouts.outputCountIn`, `Payouts.outputValueIn`) with the value of
  the outputs with more change (`Payouts.outputValueIn_add_change`).
- The number of shielded change outputs in a value pool (`changeCountIn`, `changeCountIn_of_eq`,
  `changeCountIn_of_ne`, `changeCountIn_pos_iff`).
- The outputs in a value pool as the payments plus the change outputs there
  (`Payouts.outputCountIn_eq_add_changeCountIn`).

### [`InputSelection/PayoutsRange.lean`](InputSelection/PayoutsRange.lean)

The range lemmas for the values in rule V2: each value is at most `MAX_MONEY` when the sum of the
input totals is at most `MAX_MONEY` and the balance equation holds.

### [`InputSelection/RuleV2.lean`](InputSelection/RuleV2.lean)

- Rule V2 (`RuleV2.usageIn`, `RuleV2At`, `RuleV2`).
- The failure of rule V2 for an output in a value pool in the first stage of closure beside an input
  from outside that value pool (`not_ruleV2At_of_outputCountIn_pos`), and no such input when rule V2
  holds for the value pool of the change (`sumClassesExcept_counts_eq_zero_of_ruleV2At`).
- The two forms of rule V2 (`ruleV2At_form1_iff`, `ruleV2At_form2_iff`, `RuleV2Forms`,
  `ruleV2_iff_forms`), and form 2 at the natural-number surplus (`ruleV2At_form2_sub_iff`).
- The other theorems about rule V2.

### [`InputSelection/ChangeOutputs.lean`](InputSelection/ChangeOutputs.lean)

Splits with their checked construction (`Split`, `Split.ofList?`), each with positive least values,
the shielded change outputs of a change mode (`ChangeOutputs`), their number (`ChangeOutputs.count`)
and their shielded change (`ChangeOutputs.toShieldedChange`), and the division of an amount among
the outputs of a split (`SplitDivision`, `SplitDivision.divide`), each of them worth more than 0
(`SplitDivision.pos_of_mem_divide`).

### [`InputSelection/RuleV1.lean`](InputSelection/RuleV1.lean)

- The settings of rule V1 (`DustAction`, `DustOutputPolicy`, `ChangeSettings`).
- The settings with another dust action (`ChangeSettings.withDustAction`) and with or without a
  change memo (`ChangeSettings.withMemo`).
- The condition on the value of a change output (`ChangeSettings.AllowsChangeValue`).
- Rule V1 with a change memo (`ruleV1WithMemo`, `RuleV1Result`) and rule V1 (`ruleV1`,
  `RuleV1Admits`).
- The theorems about rule V1:
  - Its agreement with `ruleV1WithMemo` (`ruleV1_of_hasMemo`, `ruleV1_split_eq`).
  - The values of the change outputs (`ruleV1_allowsChangeValue`).
  - The table for one change output (`ruleV1_one_eq`).

### [`InputSelection/RuleV1Facts.lean`](InputSelection/RuleV1Facts.lean)

- The facts about the results of rule V1.
- For a split, the change values are the least values with the surplus beyond them divided by the
  division of the settings (`ruleV1_split_changeValues`).
- For every result: the number, the sum and the bound of the change values, the fee that the
  transaction pays against the fee argument, rule V2 for the change values, and the range lemmas.

### [`InputSelection/ChangeThreshold.lean`](InputSelection/ChangeThreshold.lean)

The change threshold (`changeThreshold`, `changeThreshold?`), the condition for listing a change
mode (`ChangeOutputs.Listable`), and their theorems, among them `ruleV1Admits_iff_changeThreshold`
and, without a change memo, `ruleV1Admits_iff_of_not_hasMemo`.

### [`InputSelection/Candidate.lean`](InputSelection/Candidate.lean)

- Candidates (`Candidate`) and the candidate without an input (`Candidate.empty`).
- The source value pools of a candidate and the agreement of its spend counts and input totals
  (`Candidate.sources`, `Candidate.CountsAgree`).
- Candidates of notes (`Candidate.NotesOnly`), with the source value pools of two candidates with
  the same spend counts (`Candidate.sources_eq_of_counts_eq`).
- The comparison of two candidates with the same spend counts (`Candidate.TotalsLe`).
- A candidate with one more input (`Candidate.AddsInput`) with its input totals, their sum, its
  agreement of the counts and the totals, and the change with one more input and the same fee
  (`Candidate.change_eq_of_addsInput`).

### [`InputSelection/SourceSummary.lean`](InputSelection/SourceSummary.lean)

- The source summary of a transaction (`SourceSummary`):
  - The source value pools, whether a source class is a transparent input class, and whether a
    source class holds coinbase outputs and post-quantum outputs; with the decidability of a
    predicate for every source summary (`SourceSummary.decForall`).
  - The agreement of the facts about the transparent source classes (`SourceSummary.FactsAgree`,
    `SourceSummary.factsAgree_of_any`), which holds for every candidate
    (`Candidate.factsAgree_sourceSummary`).
  - The notes of a value pool as the only source class (`SourceSummary.OnlySource`, with
    `SourceSummary.OnlySource.pools_eq_true` and `SourceSummary.onlySource_ofPools_single`), in
    terms of the spend counts of a candidate (`Candidate.onlySource_iff`), and with no input from
    outside the value pool (`Candidate.sumClassesExcept_counts_eq_zero_of_onlySource`).
  - The source summary of the notes of a set of value pools (`SourceSummary.ofPools`), and that of a
    candidate (`Candidate.sourceSummary`, `Candidate.pools_sourceSummary`).
- Candidates with the same source classes, with the same spend counts, and with one more spend in a
  source class have the same source summary (`Candidate.sourceSummary_eq_of_sameSources`,
  `Candidate.sourceSummary_eq_of_counts_eq`, `Candidate.sourceSummary_eq_of_counts_eq_addOne`).
- The source summary of a candidate of notes is that of the notes of its source value pools
  (`Candidate.NotesOnly.sourceSummary_eq`), and a source summary of a candidate has no transparent
  source class exactly for a candidate of notes
  (`Candidate.transparent_sourceSummary_eq_false_iff`).

### [`InputSelection/Mode.lean`](InputSelection/Mode.lean)

- Change modes (`ChangeMode`): shielded change, transparent change, and a change mode without a
  change output, with their change destination and their number of change outputs
  (`ChangeMode.outputCount`), and three predicates: a change output (`ChangeMode.HasChangeOutput`),
  a split (`ChangeMode.IsSplit`) and one shielded change output (`ChangeMode.IsOneShieldedOutput`).
- The split of a change mode (`ChangeMode.split?`, `ChangeMode.split?_eq_some_iff`).
- The change mode without a split (`ChangeMode.withoutSplit`, `ChangeMode.withoutSplit_eq_self`,
  `ChangeMode.not_isSplit_withoutSplit`).
- The sizes of the transparent change outputs of a change mode (`ChangeMode.transparentOutputSizes`,
  `ChangeMode.transparentOutputSizes_cases`, `ChangeMode.transparentOutputSizes_withoutSplit`).
- The kind of the record that the wallet sets for a change mode (`ChangeMode.recordKind`,
  `ChangeMode.recordKind_eq_withoutChange_iff`).
- The successor of a change mode without a change output (`Successor`, `Successor.toMode`,
  `ChangeMode.successor?`).
- The change mode of a successor is not a split and has a change output
  (`Successor.not_isSplit_toMode`, `Successor.hasChangeOutput_toMode`), and its change goes to a
  value pool exactly when the successor is one shielded change output there
  (`Successor.changePool_destination_toMode_iff`). It is the change mode with a transparent change
  output exactly when the successor is that output (`Successor.toMode_eq_transparent_iff`).

### [`InputSelection/ModeRuleV1.lean`](InputSelection/ModeRuleV1.lean)

- Rule V1 for a change mode (`ChangeMode.RuleV1Admits`, `ChangeMode.applyRuleV1`) with the sums,
  ranges and number of its values, change threshold (`ChangeMode.changeThreshold`) and its form as
  an amount (`ChangeMode.changeThreshold?`), with the condition that a surplus is at least the
  change threshold (`ChangeMode.MeetsThreshold`), which implies rule V1
  (`ChangeMode.MeetsThreshold.ruleV1Admits`).
- No change value is 0 without a change memo (`ChangeMode.applyRuleV1_allowsChangeValue`).
- The module also holds the conditions under which the fee of a result of rule V1 for a change mode
  exceeds the fee argument, the fee of such a result
  (`ChangeMode.applyRuleV1_feePaid_eq_of_fee_lt`), and the bound on the excess
  (`ChangeMode.applyRuleV1_fee_lt_feePaid_iff`, `ChangeMode.applyRuleV1_feePaid_sub_fee_le`).
- For transparent change, the wallet admits no surplus below the relay dust threshold and never the
  surplus 0, and the transaction pays exactly the fee argument
  (`ChangeMode.relayDustThreshold_le_of_ruleV1Admits`,
  `ChangeMode.not_ruleV1Admits_transparent_zero`, `ChangeMode.applyRuleV1_transparent`).
- Rule V1 of the change mode of a successor holds for every surplus that is at least its dust
  cutoff, when the surplus is positive or the caller gave a change memo
  (`Successor.ruleV1Admits_of_dustCutoff_le`).

### [`InputSelection/NoChangeRuleV1.lean`](InputSelection/NoChangeRuleV1.lean)

Rule V1 without a change output: the dust cutoff of a successor (`DustOutputPolicy.dustCutoff`), the
condition under which the wallet adds a positive surplus to the fee (`SurplusToFee`,
`surplusToFee_iff`), and the result of the rule (`noChangeRuleV1`, `noChangeRuleV1_eq_some_iff`,
`eq_of_noChangeRuleV1_eq_some`, `noChangeRuleV1_isSome_iff`).

### [`InputSelection/RuleContext.lean`](InputSelection/RuleContext.lean)

- The context of rules V0 to V3 (`RuleContext`).
- The auxiliary fee (`RuleContext.auxiliaryFee?`).
- The context with or without a change memo (`RuleContext.withMemo`).
- The facts about the context that the wallet guarantees (`RuleContext.Guarantees`), which do not
  depend on the dust action (`RuleContext.Guarantees.withDustAction`).
- The payments and the outputs in a closed value pool when no closed value pool holds a payment
  (`RuleContext.NoClosedPoolPayment.paymentValue_eq_zero`,
  `RuleContext.NoClosedPoolPayment.outputCountIn_eq`).
- A value pool that holds a payment as an open value pool
  (`RuleContext.Guarantees.closures_eq_notClosed`).
- Usable sources (`RuleContext.SourcesUsable`).

### [`InputSelection/Surplus.lean`](InputSelection/Surplus.lean)

- Rule V3 (`RuleV3`).
- Rule V0 (`RuleV0`).
- The surplus of a candidate and its checked form (`RuleContext.surplus`, `RuleContext.surplus?`).
- The surplus for a given fee (`RuleContext.surplusWith`), and their theorems, among them the
  balance equation under rule V0 (`ruleV0_balance`) and the surplus and rule V0 for larger input
  totals with the same spend counts (`RuleContext.surplus_le_of_totals_le`, `ruleV0_of_totals_le`).
- Rule V0 as an inequality (`ruleV0_iff`).
- Rule V3 for a change mode that is not a split is membership in the list (`ruleV3_iff_mem`), and
  for a list without a split it holds exactly when some listed change mode is the same without a
  split (`ruleV3_iff_exists_withoutSplit_eq`).

### [`InputSelection/Admissible.lean`](InputSelection/Admissible.lean)

- Rule V2 at the surplus (`RuleContext.RuleV2Holds`).
- Rule V1 at the surplus (`RuleContext.RuleV1Holds`) with its result (`RuleContext.ruleV1Result?`,
  `RuleContext.ruleV1Result?_eq`).
- The first value pool at which rule V2 fails (`RuleContext.firstRuleV2Failure?`), admissible and
  sufficient candidates (`Admissible`, `Sufficient`).
- Rule V2 by its forms, under the guarantees of the context and for a candidate whose spend counts
  and input totals agree, whose source value pools are all usable, and that passes rules V3 and V0
  (`ruleV2_iff_forms_of_ruleV3`, with the lemmas before it), and, under the guarantees of the
  context, the first stage of closure as the only closure state at which rule V2 fails for a
  candidate whose source value pools are all usable and that passes rule V3
  (`closures_eq_firstStage_of_not_ruleV2At`).
- Under the guarantees of the context and for such a candidate, rule V2 at a value pool to which the
  change does not go (`ruleV2At_of_changePool_ne`), and rule V2 when the change goes to no value
  pool in the first stage of closure (`ruleV2_of_changePool_ne_firstStage`).
- Under the guarantees of the context, for such a candidate whose spend counts and input totals
  agree and that passes rule V0, the condition for rule V2 when the change goes to a value pool in
  the first stage of closure (`ruleV2Holds_iff_of_changePool_firstStage`), whose notes are then the
  only source class of the candidate (`ruleV3_firstStage_onlySource`).

### [`InputSelection/AdmissibleFacts.lean`](InputSelection/AdmissibleFacts.lean)

- Facts about admissible and sufficient candidates:
  - Rule V1 as the last rule, also with the dust action `allowDustChange` (`admissible_iff_ruleV1`,
    `admissible_withDustAction_allowDustChange`, `sufficient_withDustAction_allowDustChange`,
    `admissible_transparent_allowDustChange_iff`).
  - Sufficient candidates for one shielded change output, for a split and for transparent change
    (`sufficient_admissible` and the theorems after it).
  - A change threshold that is an amount for a change mode with a sufficient candidate
    (`changeThreshold?_isSome_of_sufficient`).
  - Rule V1 for an admissible candidate (`admissible_ruleV1Result?_isSome`), and where an admissible
    candidate has outputs and spends (`admissible_changePool`, `admissible_outputCountIn_eq_zero`,
    `admissible_counts_eq_zero_of_notActive`).

### [`InputSelection/Balance.lean`](InputSelection/Balance.lean)

- Decidable equality of `Except`, scoped to the namespace `InputSelection`.
- The inputs, the errors and the result of the function (`BalanceInputs`, `ModeError`,
  `TransactionBalance`).
- The comparison of the fee that a transaction pays with an amount
  (`TransactionBalance.PaysAtMost`).
- The conversion of a result of rule V1 to amounts (`RuleV1Result.toBalance`).
- The conversion of a result of rule V1 for a change mode (`ChangeMode.applyRuleV1_toBalance`).
- The agreement of the fee argument (`RuleContext.FeeAgrees`).
- The function `balanceInMode`, and its value in each case.

### [`InputSelection/BalanceTheorems.lean`](InputSelection/BalanceTheorems.lean)

- The theorems about the results of `balanceInMode`:
  - Under the agreement of the fee argument and of the auxiliary fee, the function returns a result
    exactly when the fee argument holds a fee and the candidate is admissible
    (`balanceInMode_isOk_iff`).
  - The values of the result, conservation, rule V2 for the change, the number of change values, and
    the change threshold.

### [`InputSelection/BalanceErrors.lean`](InputSelection/BalanceErrors.lean)

The theorems about the errors of `balanceInMode`: each error exactly in its case, the amounts that
the errors carry, the consequences of the order of the tests, and, under the guarantees of the
context and when every source value pool of the candidate is usable, the value pool of the change as
the value pool of the error `closedPoolDeposit` (`balanceInMode_closedPoolDeposit_changePool`).

### [`InputSelection/NoChangeFacts.lean`](InputSelection/NoChangeFacts.lean)

- Candidates in a change mode without a change output:
  - Rule V1 at the surplus (`ruleV1Holds_noChangeOutput_iff`,
    `ruleV1Holds_noChangeOutput_of_surplus_eq_zero`,
    `ruleV1Holds_noChangeOutput_iff_of_auxiliaryFee?_eq_none`,
    `ruleV1Holds_noChangeOutput_some_iff`).
  - The cases in which rule V1 does not depend on the auxiliary fee
    (`ChangeMode.ruleV1Admits_iff_of_auxiliaryFee`).
  - No sufficient candidate (`not_sufficient_of_not_hasChangeOutput`).
  - A surplus that the wallet does not admit, compared with the successor
    (`ruleV1Holds_successor_of_not_ruleV1Holds`), with the conditions under which the wallet admits
    it with the successor, and in neither change mode (`ruleV0_and_ruleV1Holds_toMode_iff`,
    `not_ruleV1Holds_noChangeOutput_and_successor_iff`).

### [`InputSelection/WholeSurplus.lean`](InputSelection/WholeSurplus.lean)

The cutoff for a positive surplus that one shielded change output has whole under rule V1
(`ChangeSettings.wholeSurplusThreshold`, `ruleV1_one_eq_whole_iff`).

## Layout, limits and fees

### [`InputSelection/BundlePadding.lean`](InputSelection/BundlePadding.lean)

The default padding minimum of a builder (`defaultPaddingMinimum`), the padding that a caller passes
for an action bundle (`BundlePadding`) with the default padding (`BundlePadding.default`), and the
number of actions of an action bundle for a padding (`BundlePadding.actions`) with its equations.

### [`InputSelection/BundleStyle.lean`](InputSelection/BundleStyle.lean)

- The styles of a bundle (`BundleStyle`) and its forms (`BundleForm`).
- The form for a style, a closure state and the number of inputs from outside the value pool
  (`BundleStyle.form`), with its values for an action bundle, for an open value pool, and in the
  first stage of closure without an input from outside (`BundleStyle.form_of_action`,
  `BundleStyle.form_notClosed`, `BundleStyle.form_firstStage_zero`). It depends on that number only
  through whether it is positive (`BundleStyle.form_congr`), and more inputs from outside add no
  dummy output (`BundleStyle.form_eq_padded_of_le`).
- Whether a builder pads the outputs of a bundle in a form (`BundleStyle.padsOutputs`), and in every
  transaction (`BundleStyle.alwaysPadsOutputs`, `BundleStyle.alwaysPadsOutputs_eq_true_iff`).
- Whether a builder must build a bundle with its outputs enabled (`outputsEnabled`).
- Whether a builder takes a padding argument for a style (`BundleStyle.takesPadding`).
- Whether a padding requires a bundle of a style (`BundleStyle.requiresBundle`).
- The minimum to which a builder pads a bundle of a style (`BundleStyle.paddingMinimum`).

### [`InputSelection/BundleLayout.lean`](InputSelection/BundleLayout.lean)

The layout of one bundle (`BundleLayout`) as a function of its form, its counts and its padding
(`BundleLayout.ofCounts`), the numbers of each style with the empty bundle that a padding requires
(`BundleLayout.ofCounts_zero_zero_of_required`), and the logical actions as the larger of the spends
and the outputs with padding (`BundleLayout.logicalActions_ofCounts`).

### [`InputSelection/BundleGrowth.lean`](InputSelection/BundleGrowth.lean)

- The comparison of the numbers of two bundle layouts (`BundleLayout.NumbersLe`).
- The theorem that the numbers of a bundle do not fall when its counts grow
  (`BundleLayout.numbersLe_ofCounts`), and that the numbers without dummy outputs are at most those
  with them, for the same counts (`BundleLayout.numbersLe_realOutputsOnly_padded`).
- The change of the numbers with one more spend (`BundleLayout.logicalActions_ofCounts_succ_le` and
  the lemmas after it).
- The logical actions that the first spend adds to a bundle without spends and real outputs
  (`BundleLayout.firstSpendActions`) with the bound on one more spend for every padding
  (`BundleLayout.logicalActions_ofCounts_succ_le_firstSpend`).
- The least logical actions of a non-empty bundle in the form `BundleForm.padded`
  (`BundleLayout.padding_le_logicalActions_ofCounts`).
- One more spend in a non-empty bundle adds no logical action or one
  (`BundleLayout.logicalActions_ofCounts_succ_eq_or`), and the condition under which it adds one for
  each style (`BundleLayout.logicalActions_succ_sharedActions_iff`,
  `BundleLayout.logicalActions_succ_separateActions_iff`,
  `BundleLayout.logicalActions_succ_spendsAndOutputs_iff`).
- In a bundle with separate spends and outputs, it adds one to the ZIP 218 number
  (`BundleLayout.zip218Count_succ_spendsAndOutputs`).

### [`InputSelection/Layout.lean`](InputSelection/Layout.lean)

- The layout of a transaction (`TransactionLayout`, `TransactionLayout.ofCounts`) with its shielded
  logical actions, its transparent part (`TransactionLayout.transparent`), its total logical actions
  under a fee rule (`TransactionLayout.totalLogicalActions`) and the sum of its ZIP 218 numbers, the
  comparison of the numbers of two layouts (`TransactionLayout.NumbersLe`) and of their shielded
  bundles alone (`TransactionLayout.ShieldedNumbersLe`).
- The layout context (`LayoutContext`) with the padding of each value pool (`LayoutContext.padding`)
  and the size of a transparent input of each kind and size slot (`LayoutContext.inputSize`,
  `LayoutContext.classSize`).
- The form of the bundle of each value pool for the spend counts (`LayoutContext.form`), which is
  the same for two spend counts with the same source classes
  (`LayoutContext.form_eq_of_sameSources`) and is `BundleForm.padded` for fewer inputs when it is
  for more (`LayoutContext.form_eq_padded_of_counts_le`).
- The layout function (`LayoutContext.layout`) with its transparent part
  (`LayoutContext.transparentPart`) and the projections of the transparent part
  (`LayoutContext.layout_transparent_inputs`, `LayoutContext.layout_transparent_inputSize`,
  `LayoutContext.layout_transparent_outputSizes`).
- The theorems that the layout is a function of the change mode and the spend counts.
- The transparent input bytes are 0 for spend counts without a transparent input
  (`LayoutContext.layout_totalInputBytes_eq_zero`).
- For spend counts with the same source classes, the bundle of a value pool is a function of its
  spends and its real outputs (`LayoutContext.layout_shielded_eq_of_spends_eq`), and two bundles of
  a value pool have the same real outputs exactly when the two change modes have the same number of
  change outputs there (`LayoutContext.realOutputs_eq_iff_changeCountIn_eq`).

### [`InputSelection/LayoutGrowth.lean`](InputSelection/LayoutGrowth.lean)

- The theorems that the numbers of the layout do not fall when the counts grow and the source
  classes stay the same (`LayoutContext.layout_numbersLe`,
  `LayoutContext.layout_numbersLe_of_counts_le`).
- The transparent input bytes do not fall when the counts grow
  (`LayoutContext.totalInputBytes_layout_le`).
- The numbers of the layout in the change mode without a split are at most those in the change mode
  (`LayoutContext.layout_withoutSplit_numbersLe`), and without a change output they are at most
  those in every change mode (`LayoutContext.layout_numbersLe_of_not_hasChangeOutput`).

### [`InputSelection/LayoutClosure.lean`](InputSelection/LayoutClosure.lean)

- The theorems about the layout that use the rules and the guarantees of the context:
  - The condition that no bundle with separate actions holds a payment
    (`LayoutContext.NoPaymentInSeparateActions`).
  - The form under rule V2: a bundle in the form `BundleForm.realOutputsOnly` has no output
    (`LayoutContext.outputCountIn_eq_zero_of_realOutputsOnly`,
    `LayoutContext.layout_of_realOutputsOnly`), and the bundle of a shielded change has the form
    `BundleForm.padded` (`LayoutContext.form_eq_padded_of_changePool`).
  - The layout of value pools in the second stage of closure, not usable and not active, the last
    two for a padding that does not require the bundle (`LayoutContext.layout_notUsable`,
    `LayoutContext.layout_notActive`).

### [`InputSelection/LayoutOutputs.lean`](InputSelection/LayoutOutputs.lean)

- The number of spends and of outputs, real and dummy, of the bundle of a value pool, by its style,
  its padding and the closure state of the value pool, for every candidate
  (`LayoutContext.layout_outputs`).
- The same for a bundle with separate spends and outputs and a candidate for which rule V2 holds
  (`LayoutContext.layout_outputs_of_ruleV2`).

### [`InputSelection/LayoutSpend.lean`](InputSelection/LayoutSpend.lean)

- With one more input of a class, the numbers of the bundles of the other value pools do not rise
  (`LayoutContext.layout_addOne_numbersLe`), and the bundles stay the same when the forms do
  (`LayoutContext.layout_addOne_of_ne`), as for a source class (`LayoutContext.form_addOne_of_pos`).
- The change of the numbers of a transaction with one more spend in one value pool
  (`LayoutContext.logicalActions_layout_addOne`, when the forms stay the same, and the upper bounds
  `LayoutContext.logicalActions_layout_addOne_add_le` and
  `LayoutContext.zip218Total_layout_addOne_add_le`, with the lemmas after them), with the
  transparent part unchanged (`LayoutContext.layout_transparent_addOne_notes`).
- The least shielded logical actions of a transaction with shielded change in a bundle in the form
  `BundleForm.padded` (`LayoutContext.padding_le_logicalActions_layout`).
- The logical actions that the first spend adds to the bundle of a value pool
  (`LayoutContext.firstSpendActions`) with the bound on one more spend for every padding
  (`LayoutContext.logicalActions_layout_addOne_le_firstSpend`,
  `LayoutContext.totalLogicalActions_layout_addOne_le_firstSpend`).
- The change of the total logical actions with one more spend
  (`LayoutContext.totalLogicalActions_layout_addOne_le`,
  `LayoutContext.totalLogicalActions_layout_addOne_le_padding`).

### [`InputSelection/PaddingFacts.lean`](InputSelection/PaddingFacts.lean)

- The layout of one bundle with the default padding (`BundleLayout.ofCounts_default`).
- The logical actions that the first spend adds for each padding
  (`BundleLayout.firstSpendActions_of_not_required`,
  `BundleLayout.firstSpendActions_of_action_of_not_required`,
  `BundleLayout.firstSpendActions_of_required` and the lemmas after them), and at most
  `defaultPaddingMinimum` with the default padding (`BundleLayout.firstSpendActions_default_le`,
  `LayoutContext.firstSpendActions_le_of_default`).
- The bundle that a padding requires in a value pool where the transaction has no spend and no real
  output (`LayoutContext.layout_of_required`), with its actions in the logical actions and in the
  sum of the ZIP 218 numbers of the transaction (`LayoutContext.logicalActions_layout_of_required`,
  `LayoutContext.zip218Total_layout_of_required`).
- The first spend of such a bundle, which changes neither the logical actions nor the mode fee when
  the forms of the bundles stay the same, and raises neither in any case
  (`LayoutContext.logicalActions_layout_addOne_of_required`,
  `LayoutContext.modeFeeUnder_addOne_of_required`).

### [`InputSelection/SizeEstimate.lean`](InputSelection/SizeEstimate.lean)

- The properties of the size estimate (`LayoutContext.EstimateMonotone`,
  `LayoutContext.EstimateCoversSpends`, `LayoutContext.ValidEstimate`,
  `LayoutContext.EstimateCoversTransparentInputs`).
- The bound of the estimate by the spends of a value pool
  (`LayoutContext.counts_mul_le_sizeEstimate`) and by the inputs of a transparent input class
  (`LayoutContext.counts_mul_classSize_le_sizeEstimate`).
- The size estimate as the counts grow and the source classes stay the same
  (`LayoutContext.EstimateMonotone.ofCounts`, `LayoutContext.sizeEstimate_layout_le`,
  `LayoutContext.sizeEstimate_layout_le_of_counts_le`,
  `LayoutContext.sizeEstimate_layout_le_of_count_le`).

### [`InputSelection/Limits.lean`](InputSelection/Limits.lean)

- The limits (`Limits`, `Limit`) with the byte budget of the transparent inputs
  (`Limits.transparentInputBudget`, `Limit.transparentInputBytes`) and the order in which the wallet
  tests them (`Limit.order`).
- The test of one limit and of all limits (`Limits.Respects`, `Limits.WithinLimits`,
  `Limits.withinLimits_iff`).
- The first limit that a layout breaks (`Limits.firstBreak?`).
- A limit that a layout with smaller numbers respects (`Limits.respects_of_shieldedNumbersLe`,
  `Limits.respects_transparentInputBytes_of_le`, `Limits.respects_of_numbersLe`).
- Spend counts without a transparent input within the byte budget
  (`Limits.respects_transparentInputBytes_of_notes`,
  `Limits.firstBreak?_ne_transparentInputBytes_of_notes`).
- The breach of a limit as the spend counts grow and the source classes stay the same
  (`Limits.not_respects_of_counts_le`).
- Let the size estimate not fall when the numbers of a layout grow
  (`LayoutContext.EstimateMonotone`).
- If the layout in a change mode is within the limits, then the layout in the change mode without a
  split is within the limits (`Limits.withinLimits_withoutSplit`).

### [`InputSelection/Cap.lean`](InputSelection/Cap.lean)

- The cap (`Limits.bundleCap`, `Limits.sizeCap`, `Limits.cap`) with the theorem that the cap bounds
  the spend count (`Limits.counts_le_cap`) and the theorem that the cap does not depend on the
  paddings (`Limits.cap_withPadding`).
- The cap of a transparent input class (`Limits.transparentCap`) with the theorem that it bounds the
  spend count of the class (`Limits.counts_le_transparentCap`) and its case 0
  (`Limits.counts_eq_zero_of_transparentCap_eq_zero`).

### [`InputSelection/FeeRule.lean`](InputSelection/FeeRule.lean)

- The rates of the transparent part of a ZIP 317 rule (`TransparentRates`, with the standard rates
  before NU8 and from NU8, `TransparentRates.standardBeforeNU8`, `TransparentRates.standardFromNU8`)
  and the logical actions of the transparent part (`TransparentRates.actions`,
  `FeeRule.transparentActions`, `FeeRule.transparentActions_zip317`,
  `FeeRule.transparentActions_le_of_numbersLe`) with one more input of a transparent input class
  (`TransparentRates.actions_addOne_le`, `TransparentRates.actions_addOne_eq`).
- The floor of a transparent input class under a rule (`FeeRule.transparentInputFloor`).
- The fee rules (`FeeRule`: the ZIP 317 rule and the fixed rule).
- The standard ZIP 317 rule (`FeeRule.standard`).
- The fee for a number of logical actions (`FeeRule.fee`).
- The floor (`FeeRule.floor`).
- The minimum fee (`FeeRule.minimumFee`).
- The cap on a surplus that the wallet adds to the fee (`FeeRule.maxSurplusToFee`), and their
  theorems:
  - The fee does not fall when the logical actions grow (`FeeRule.fee_le_fee`).
  - The fee for one more logical action is at most the fee before plus the floor
    (`FeeRule.fee_succ_le`), it is exactly that sum for some number of logical actions
    (`FeeRule.exists_fee_succ_eq`).
  - No smaller number bounds that difference (`FeeRule.floor_le_of_fee_succ_le`).
- Under the ZIP 317 rule with a positive marginal fee, the fee stays the same exactly when the
  logical actions stay the same or stay within the grace actions (`FeeRule.fee_zip317_eq_iff`).

### [`InputSelection/ModeFee.lean`](InputSelection/ModeFee.lean)

- The mode fee under a fee rule (`LayoutContext.modeFeeUnder`) and its checked form
  (`LayoutContext.modeFeeUnder?`).
- The laws of the mode fee:
  - It does not depend on the input totals (`LayoutContext.modeFeeUnder_eq_of_counts_eq`), it does
    not fall when a spend count grows and the source classes stay the same, or when the number of
    change outputs grows (`LayoutContext.modeFeeUnder_le_of_counts_le`,
    `LayoutContext.modeFeeUnder_le_of_count_le`).
  - One more spend in a source value pool costs at most the floor
    (`LayoutContext.modeFeeUnder_addOne_le_of_pos`).
- It also holds the mode fee with the first spend of an empty bundle for every padding
  (`LayoutContext.modeFeeUnder_addOne_le_firstSpend`), and the grace actions and the padding
  (`LayoutContext.modeFeeUnder_zip317_of_graceActions_le`).
- The mode fee of the change mode without a split is at most the mode fee of the change mode
  (`LayoutContext.modeFeeUnder_withoutSplit_le`).
- The mode fee without a change output is at most the mode fee of every change mode, in particular
  that of its successor (`LayoutContext.modeFeeUnder_le_of_not_hasChangeOutput`).
- Under the ZIP 317 rule with a positive marginal fee, the mode fee stays the same when the counts
  grow exactly when the total logical actions stay the same or stay within the grace actions
  (`LayoutContext.modeFeeUnder_zip317_eq_iff`).

### [`InputSelection/ClassFloor.lean`](InputSelection/ClassFloor.lean)

- The layout with one more input of a transparent input class
  (`LayoutContext.layout_shielded_addOne_transparent`, when the forms of the bundles stay the same,
  `LayoutContext.logicalActions_layout_addOne_transparent_le`,
  `LayoutContext.layout_transparent_addOne`) and its transparent input bytes
  (`LayoutContext.layout_totalInputBytes_addOne`).
- The mode fee with it under the ZIP 317 rule
  (`LayoutContext.modeFeeUnder_addOne_transparent_zip317`).
- The floor of an input class (`LayoutContext.classFloor`, `LayoutContext.classFloor_notes`,
  `LayoutContext.classFloor_transparent`), which is 0 under a fixed rule
  (`LayoutContext.classFloor_fixed`).
- One more input of a transparent input class, also the first of the class, costs at most the floor
  of the class (`LayoutContext.modeFeeUnder_addOne_transparent_le`), and so does one more input of a
  transparent input class or one more note of a source value pool
  (`LayoutContext.modeFeeUnder_addOne_le_classFloor`).
- The floor of a transparent input class is attained and is the least bound
  (`LayoutContext.exists_modeFeeUnder_addOne_eq_classFloor`,
  `LayoutContext.classFloor_le_of_forall`).

### [`InputSelection/DefaultThresholds.lean`](InputSelection/DefaultThresholds.lean)

The dust output policy with the default thresholds of the wallet (`DustOutputPolicy.withDefaults`),
which are floors of input classes under every fee rule
(`DustOutputPolicy.withDefaults_dustThreshold`,
`DustOutputPolicy.withDefaults_transparentDustThreshold`).

### [`InputSelection/ModeFeeContext.lean`](InputSelection/ModeFeeContext.lean)

- The condition that a context of the rules has the mode fee under a fee rule
  (`RuleContext.HasModeFee`) with the mode fee of one more spend
  (`RuleContext.HasModeFee.modeFee_le_addOne`).
- The context with that mode fee (`RuleContext.withModeFee`) and its lemmas, the condition that the
  cap of rule V1 comes from the standard rule (`RuleContext.MaxSurplusToFeeStandard`).
- The checked mode fee of an admissible candidate (`admissible_modeFeeUnder?_isSome`).
- The surplus and the checked mode fee after one more input, a note of a source value pool or any
  transparent input (`sumClasses_add_modeFeeUnder_add_le_of_addInput`, `surplus_lt_of_addInput`,
  `modeFeeUnder?_isSome_of_addInput`), and, for a context that has the mode fee under a fee rule,
  rule V0 in the change mode without a split when rule V0 holds in the change mode
  (`ruleV0_withoutSplit`).
- For such a context, the surplus in a change mode is at most the surplus in the change mode without
  a split (`RuleContext.surplus_le_surplus_withoutSplit`).

### [`InputSelection/ModeFeeBalance.lean`](InputSelection/ModeFeeBalance.lean)

- The agreement of the checked mode fee with a context that has the mode fee under the rule
  (`RuleContext.feeAgrees_of_hasModeFee`), the balance of a candidate under a fee rule
  (`balanceInModeUnder`: `balanceInMode` with the checked mode fee as its fee argument and the
  auxiliary fee under the rule), and its two equivalences (`balanceInModeUnder_isOk_iff`,
  `balanceInModeUnder_eq_feeUnavailable_iff`).
- The surplus for the mode fee under a fee rule (`RuleContext.surplusWith_modeFeeUnder`).
- The evaluation of a candidate in a binary search: its inputs (`Candidate.inputs?`), its evaluation
  with `balanceInModeUnder` (`Candidate.evaluate`), the test of the change threshold
  (`Candidate.meetsThreshold`), and the probe as their composition (`Candidate.probe`), with its
  equivalence with "sufficient" (`Candidate.probe_eq_true_iff`).
- The test of rule V0 alone, for a change mode without a change output (`Candidate.covers`,
  `Candidate.covers_eq_true_iff`).
- The values of the inputs and of the evaluation (`Candidate.inputs?_eq_none_iff`,
  `Candidate.evaluate_eq_none_iff`, `Candidate.evaluate_eq_some_iff`).

## Lower-bound modes and the most valuable notes

### [`InputSelection/LowerBound.lean`](InputSelection/LowerBound.lean)

- The theorems about a candidate with more value, each with those hypotheses of the glossary entry
  "Candidate with more value" that it needs:
  - Rule V3 (`ruleV3_iff_of_sourceSummary_eq`, `ruleV3_iff_of_counts_eq`).
  - Rule V1 above the change threshold (`ruleV1Holds_of_totals_le`).
  - Forms 1 and 2 of rule V2 (`ruleV2At_form1_of_totals_le`, `ruleV2At_form2_of_totals_le`).
  - Rule V2 for a value pool that is not in the first stage of closure
    (`ruleV2At_of_ne_firstStage`).
  - Rule V2 in every change mode, when rule V2 holds for the candidate with less value
    (`ruleV2Holds_of_totals_le`).
  - A sufficient candidate that stays sufficient with more value (`sufficient_of_totals_le`).
  - Candidates with the same spend counts are within the limits together
    (`Limits.withinLimits_layout_iff_of_counts_eq`, `sufficient_and_withinLimits_iff_of_totals_le`).
- The facts about notes that these theorems need for the most valuable notes are proved in the
  module `MostValuable`.

### [`InputSelection/LowerBoundFacts.lean`](InputSelection/LowerBoundFacts.lean)

- A sufficient candidate stays sufficient with one more note, with the hypotheses of the glossary
  entry "One more note" (`ruleV2Holds_of_addNote`, `sufficient_of_addNote`).
- Admissible candidates with more value (`admissible_of_totals_le`).

### [`InputSelection/Notes.lean`](InputSelection/Notes.lean)

- Notes (`Note`) with the total value of a list of notes (`Note.valueSum`, `Note.valueSum_append`)
  and distinct positions (`Note.DistinctPositions`), under which two notes of a list with the same
  position are the same note (`Note.DistinctPositions.eq_of_position_eq`).
- The eligible notes of an attempt and the transparent outputs that every candidate of the attempt
  spends (`EligibleNotes`, `EligibleNotes.outputs`) with their total value
  (`EligibleNotes.totalValue`).
- The note counts of a list of notes for each value pool (`NoteCounts.ofNotes`).
- The candidate of a list of notes for each value pool and a list of transparent outputs
  (`Candidate.ofNotes`, `Candidate.ofNotes_counts`, `Candidate.ofNotes_totals`).
- A candidate of notes when the list of outputs is empty (`Candidate.notesOnly_ofNotes`), whose
  input totals sum to the total values of the lists of notes and of the outputs
  (`Candidate.sumClasses_ofNotes_totals`), and whose spend counts and input totals agree when every
  note is worth more than 0 (`Candidate.countsAgree_ofNotes`).
- It also holds the candidate of a list of notes with one more note in one value pool
  (`Note.valueSum_append_singleton`, `Candidate.addsNote_ofNotes_update_append`,
  `Candidate.addsNote_ofNotes_update_take_succ`), and two lists with distinct positions and no
  position in common together (`Note.DistinctPositions.append`).

### [`InputSelection/Selection.lean`](InputSelection/Selection.lean)

- Selections of eligible notes (`Selection`) with their equality by their lists (`Selection.ext`)
  and the candidate of a selection (`Selection.candidate`), which is the same for two selections
  with the same notes in each value pool (`Selection.candidate_eq_of_mem_iff`).
- The theorems about that candidate:
  - Its spend counts and input totals agree (`Selection.countsAgree_candidate`), each spend count is
    at most the number of eligible notes of the value pool (`Selection.counts_le`).
  - A value pool that is not a source value pool of the attempt has the spend count 0
    (`Selection.counts_eq_zero_of_not_source`), its input totals sum to at most the total value of
    the eligible notes and of the transparent outputs that every candidate of the attempt spends
    (`Selection.sumClasses_totals_le`, `Selection.sumClasses_totals_le_maxMoney`).
  - The candidates of two selections have the same input total in every input class without a value
    pool (`Selection.totals_eq_of_pool?_eq_none`), and with a note in each source value pool of the
    attempt, its source value pools are those of the attempt (`Selection.counts_pos_iff_of_ne_nil`,
    `Selection.sources_candidate_eq_of_ne_nil`).
- It also defines the selection of all eligible notes (`EligibleNotes.allNotes`) with its candidate
  (`EligibleNotes.allNotes_candidate`, `EligibleNotes.sumClasses_allNotes_totals`).

### [`InputSelection/MostValuable.lean`](InputSelection/MostValuable.lean)

- Lists of notes ordered most valuable first (`MostValuableFirst`) with the maximality of their
  first notes (`MostValuableFirst.valueSum_le_valueSum_take`) and the values of two such lists that
  are permutations of each other (`MostValuableFirst.map_value_eq_of_perm`,
  `MostValuableFirst.valueSum_take_eq_of_perm`).
- Arrangements of the eligible notes ordered most valuable first (`MostValuableArrangement`).
- The most valuable notes for spend counts (`MostValuableArrangement.mostValuable`) with their spend
  counts (`MostValuableArrangement.counts_mostValuable`,
  `MostValuableArrangement.counts_mostValuable_candidate`), their input totals
  (`MostValuableArrangement.totalsLe_mostValuable`), their independence of the order of notes of
  equal value (`MostValuableArrangement.candidate_mostValuable_eq`).
- The dominance of the most valuable notes (`MostValuableArrangement.sufficient_mostValuable`,
  `MostValuableArrangement.withinLimits_mostValuable_iff`, `MostValuableArrangement.dominance`,
  `MostValuableArrangement.sufficient_and_withinLimits_of_exists`,
  `MostValuableArrangement.exists_sufficient_iff`) and the all-notes candidate
  (`MostValuableArrangement.candidate_mostValuable_allNotes`).
- The order in which storage lists the notes of one lock class most valuable first
  (`Note.mostValuableBefore`) and the arrangement in that order (`EligibleNotes.byValue`,
  `EligibleNotes.byValue_notes`), the most valuable notes of an arrangement as its first notes
  (`MostValuableArrangement.mostValuable_notes`).
- The condition under which a selection with given spend counts exists
  (`EligibleNotes.exists_selection_counts_iff`).

## Least counts and families

### [`InputSelection/LeastCount.lean`](InputSelection/LeastCount.lean)

- A binary search over a range of natural numbers for a predicate (`LeastCount.search`,
  `LeastCount.least`), its twin with the same recursion that records the counts at which it
  evaluates the predicate (`LeastCount.Run`, `LeastCount.run`, `LeastCount.probes`), the agreement
  of the two (`LeastCount.search_eq_run_result`, `LeastCount.least_eq_run_result`), predicates kept
  upward on a range (`LeastCount.KeptUpward`).
- The theorems:
  - A returned count is in the range and satisfies the predicate (`LeastCount.least_sound`).
  - For a predicate kept upward, the function returns `none` exactly when no count of the range
    satisfies the predicate (`LeastCount.least_eq_none_iff`), and a returned count is the least such
    count (`LeastCount.eq_false_of_lt_least`, `LeastCount.least_eq_some_iff`).
  - Two predicates that agree on the range have the same result and the same evaluations
    (`LeastCount.least_congr`, `LeastCount.probes_congr`).
  - The number of evaluations (`LeastCount.length_probes_le`, `LeastCount.length_probes_le_log2`,
    `LeastCount.length_probes_le_nine`).

### [`InputSelection/Family.lean`](InputSelection/Family.lean)

- Families of candidates (`Family`) and their members (`Family.member`) with their notes, spend
  counts and candidates.
- Families with the same members (`Family.member_eq_of_take_eq`,
  `Family.member_eq_of_earlier_eq_off_last`, `Family.member_eq_of_order_eq_take`).
- The step from one member to the next (`Family.addsNote_member_succ`), and the agreement of the
  counts and the totals and the range of the members (`Family.countsAgree_member`,
  `Family.sumClasses_totals_member_le_maxMoney`).
- A property of candidates that one more note of the list keeps, for the members with greater counts
  (`Family.candidate_of_le`), and a sufficient member with a count of at least 1 stays sufficient
  with a greater count when the eligible notes and the transparent outputs of the attempt are worth
  at most `MAX_MONEY` in all (`Family.sufficient_member_of_le`).
- Under `LayoutContext.EstimateMonotone`, a member within the limits stays within the limits with a
  smaller positive count (`Family.withinLimits_member_of_le`), because the two members have the same
  source classes (`Family.leSameSources_member`).
- The checked mode fee along a family with a sufficient member
  (`Family.modeFeeUnder?_isSome_member`, `Family.balanceInModeUnder_ne_feeUnavailable`).
- The inputs of a member (`Family.memberInputs?`), the evaluation of a member with
  `balanceInModeUnder` (`Family.evaluate`), the test of the change threshold
  (`Family.meetsThreshold`), the probe of the search as their composition (`Family.probe`), each the
  function of the candidate of the member, and its equivalence with "sufficient"
  (`Family.probe_eq_true_iff`, `Family.probe_eq_of_member_eq`).

### [`InputSelection/FamilyLeastCount.lean`](InputSelection/FamilyLeastCount.lean)

- The least sufficient count of a family (`Family.leastCount`) with its theorems
  (`Family.keptUpward_probe`, `Family.leastCount_sound`, `Family.leastCount_eq_none_iff`,
  `Family.not_sufficient_of_lt_leastCount`), and the same least sufficient count and evaluations of
  two families with the same members on a range (`Family.leastCount_eq_of_member_eq`,
  `Family.probes_eq_of_member_eq`).
- The least sufficient count and the limits (`Family.leastCount_of_sufficient_withinLimits`,
  `Family.not_withinLimits_of_leastCount`).
- The family of the most valuable notes (`MostValuableArrangement.family`,
  `MostValuableArrangement.member_family_candidate`) with the least count within the limits
  (`MostValuableArrangement.leastCount_family`, `MostValuableArrangement.leastCount_family_cap`).

### [`InputSelection/ListMembers.lean`](InputSelection/ListMembers.lean)

- The members, probes and least sufficient counts that the wallet computes from the lists, the
  parameters and the transparent outputs that every candidate of the attempt spends, the least
  counts over the counts from 1 to the length of the note list of the attempt
  (`SearchLists.earlierNotes`, the order of a family and its list (`FamilyOrder`,
  `SearchLists.familyList`), the notes of a member (`SearchLists.memberNotes`),
  `SearchLists.valueMember`, `SearchLists.ageMember`, `SearchLists.valueProbe`,
  `SearchLists.ageProbe`, `SearchLists.valueLeastCount`, `SearchLists.ageLeastCount`, with
  `SearchLists.earlierNotes_of_source`, `SearchLists.earlierNotes_of_not_source`), which depend only
  on the lists of the attempt (`SearchLists.earlierNotes_congr`, `SearchLists.valueMember_congr`,
  `SearchLists.ageMember_congr`, `SearchLists.valueProbe_congr`, `SearchLists.ageProbe_congr`,
  `SearchLists.valueLeastCount_congr`, `SearchLists.ageLeastCount_congr`).
- The source value pools of a member with a note in each source value pool of the attempt
  (`SearchLists.valueMember_sources_eq`, `SearchLists.ageMember_sources_eq`).

### [`InputSelection/ListFamilies.lean`](InputSelection/ListFamilies.lean)

- The members of the module `ListMembers` as families of the eligible notes of the attempt
  (`WalletView.listEarlier`, `WalletView.valueListFamily`, `WalletView.ageListFamily`, with
  `WalletView.valueListFamily_member_candidate`, `WalletView.valueListFamily_probe`,
  `WalletView.valueListFamily_leastCount` and the same by age) and the family of all eligible notes
  by age (`WalletView.ageFamily`), the families of all eligible notes by value being those of the
  arrangement `WalletView.attemptByValue`.
- The earlier notes as the most valuable notes up to the cap (`WalletView.listEarlier_notes`,
  `WalletView.listEarlier_notes_of_min_le`, `WalletView.listEarlier_notes_of_not_source`).
- The members, probes, least sufficient counts and evaluations against the families of all eligible
  notes, up to the cap (`WalletView.member_valueListFamily`, `WalletView.valueMember_searchLists`,
  `WalletView.probe_valueListFamily`, `WalletView.leastCount_valueListFamily`,
  `WalletView.valueLeastCount_searchLists`, `WalletView.probes_valueListFamily`, and the same by
  age).

### [`InputSelection/ListFamilyFacts.lean`](InputSelection/ListFamilyFacts.lean)

- The last value pool of a selection with a positive count there is a source value pool of the
  attempt (`WalletView.source_of_counts_eq_update`).
- The least count that the wallet computes from the lists within the limits
  (`WalletView.valueLeastCount_searchLists_cap`).
- A member within the limits of a family of all eligible notes as the member from the lists
  (`WalletView.member_valueListFamily_of_withinLimits`, `WalletView.valueMember_of_withinLimits`,
  and the same by age).

### [`InputSelection/LeastCountErr.lean`](InputSelection/LeastCountErr.lean)

- A binary search over a range of natural numbers for a step that returns a truth value or an error
  (`LeastCount.searchErr`, `LeastCount.leastErr`).
- The predicate of a step (`LeastCount.okTrue`, with `LeastCount.okTrue_ok`,
  `LeastCount.okTrue_error`), its twin with the same recursion that records the counts at which it
  evaluates the step (`LeastCount.RunErr`, `LeastCount.runErr`, `LeastCount.probesErr`), the
  agreement of the two (`LeastCount.searchErr_eq_runErr_result`,
  `LeastCount.leastErr_eq_runErr_result`).
- The relation to the binary search without errors (`LeastCount.runErr_cases`).
- The theorems:
  - Without an error at the evaluations of the binary search without errors, the result is `.ok` of
    its least count and the evaluations are the same (`LeastCount.runErr_eq_of_isOk`,
    `LeastCount.leastErr_eq_ok_of_isOk`, `LeastCount.probesErr_eq_of_isOk`,
    `LeastCount.leastErr_eq_ok_of_forall_isOk`).
  - An error is the error of the step at the first such evaluation with an error, and no later count
    is evaluated (`LeastCount.leastErr_eq_error`), and the search returns an error exactly in that
    case (`LeastCount.leastErr_eq_error_iff`).
  - The result is `.ok` exactly when no such evaluation has an error
    (`LeastCount.leastErr_isOk_iff`).
  - The evaluations are in the range (`LeastCount.mem_probesErr`).
  - A returned count is in the range and satisfies the predicate of the step
    (`LeastCount.leastErr_sound`).

### [`InputSelection/SearchStep.lean`](InputSelection/SearchStep.lean)

- The step of a binary search of the wallet for a candidate (`Candidate.searchStep`), with its value
  for each value of the call (`Candidate.searchStep_of_balanceCall_eq_ok`,
  `Candidate.searchStep_of_balanceCall_eq_fails`, `Candidate.searchStep_of_not_hasChangeOutput`,
  `Candidate.searchStep_of_balanceCall_eq_ends`), and the theorems:
  - The step returns an error exactly when the call ends the search
    (`Candidate.searchStep_eq_error_iff`).
  - For a change mode with a change output, its value `true` is the probe
    (`Candidate.okTrue_searchStep`, `Candidate.eq_probe_of_searchStep_eq_ok`,
    `Candidate.searchStep_eq_ok_true_iff_probe`), and, for a rule context that has the mode fee
    under the fee rule (`RuleContext.HasModeFee`), it returns `.ok true` exactly when the candidate
    is sufficient (`Candidate.searchStep_eq_ok_true_iff`).
  - For a change mode without one and such a rule context, it returns `.ok true` exactly when rule
    V0 holds, for a candidate whose input totals sum to at most `MAX_MONEY`
    (`Candidate.okTrue_searchStep_iff_ruleV0`); and it returns an error exactly when an input total
    exceeds `MAX_MONEY`, or rule V3 holds and the mode fee or the sum of the input totals exceeds
    `MAX_MONEY` (`Candidate.searchStep_error_iff`, `Candidate.searchStep_isOk_of_le`).

### [`InputSelection/ListLeastCountErr.lean`](InputSelection/ListLeastCountErr.lean)

- The steps of the binary searches for the families from the note lists of the attempt
  (`SearchLists.valueStep`, `SearchLists.ageStep`) and their least counts with errors
  (`SearchLists.valueLeastCountErr`, `SearchLists.ageLeastCountErr`), with the theorems:
  - For a change mode with a change output, the value `true` of a step is the probe
    (`SearchLists.okTrue_valueStep`, `SearchLists.okTrue_ageStep`).
  - For lists that agree with the view and an attempt of the list, the members are those of the
    families of the view (`SearchContext.valueMember_eq_valueListFamily`,
    `SearchContext.ageMember_eq_ageListFamily`), the note lists of the attempt of the source value
    pools hold a note (`SearchContext.eligibleByValue_ne_nil_of_mem_attempts`,
    `SearchContext.eligibleByAge_ne_nil_of_mem_attempts`), a member with a positive count in each
    source value pool has the source value pools of the attempt
    (`SearchContext.valueMember_sources_of_mem_attempts`,
    `SearchContext.ageMember_sources_of_mem_attempts`), its spend counts and input totals agree
    (`SearchContext.valueMember_countsAgree_of_mem_attempts`,
    `SearchContext.ageMember_countsAgree_of_mem_attempts`), and its input totals sum to at most
    `MAX_MONEY` when the lists pass the test of the range
    (`SearchContext.sumClasses_valueMember_le_of_mem_attempts`,
    `SearchContext.sumClasses_ageMember_le_of_mem_attempts`).
  - For such a change mode and without an error, the least count with errors is `.ok` of the least
    count (`SearchLists.valueLeastCountErr_eq_ok`, `SearchLists.ageLeastCountErr_eq_ok`).
  - For lists that agree with the view and pass the test of the range, an attempt of the list and a
    family with a sufficient member with a positive count in a change mode, no step for that change
    mode returns an error (`SearchContext.valueStep_isOk_of_mem_attempts`,
    `SearchContext.ageStep_isOk_of_mem_attempts`,
    `SearchContext.valueLeastCountErr_eq_ok_of_mem_attempts`,
    `SearchContext.ageLeastCountErr_eq_ok_of_mem_attempts`).
  - The least count with errors is within the limits under the hypotheses of
    `SearchContext.valueLeastCount_cap_of_mem_attempts`
    (`SearchContext.valueLeastCountErr_cap_of_mem_attempts`).

### [`InputSelection/FamilySearch.lean`](InputSelection/FamilySearch.lean)

- The binary search with errors for the least count of a family (`SearchLists.familyLeastCountErr`,
  `SearchLists.familyLeastCountErr_eq`, `SearchLists.familyLeastCountErr_sound`).
- The counts that searches return, in increasing order and each once (`LeastCount.ascending`,
  `LeastCount.mem_ascending_iff`, `LeastCount.pairwise_ascending`).
- The candidate of a member of a family (`SearchContext.memberCandidate`).
- The searched change modes of an attempt (`SearchContext.searchedModes`,
  `SearchContext.mem_searchedModes_iff`).
- The searches for the least counts of a family (`SearchContext.familyLeastCounts`).
- The members that the wallet evaluates (`SearchContext.familyCandidates`).
- The step of a family (`SearchContext.familyStep`, `SearchContext.familyStep_of_error`,
  `SearchContext.familyStep_of_ok`) and the search within a family (`SearchContext.familySearch`,
  `SearchContext.familySearch_of_error`, `SearchContext.familySearch_of_ok`).
- The counts of the members as exactly the returned counts, the result of the search of each
  searched change mode, and the first error with the mode and the count of the binary search at
  which the step returns it (`SearchContext.mem_ascending_familyLeastCounts_iff`,
  `SearchContext.exists_mem_of_familyLeastCounts_eq_ok`,
  `SearchContext.exists_of_familyLeastCounts_eq_error`,
  `SearchContext.exists_probe_of_familyLeastCounts_eq_error`).

### [`InputSelection/CoveringCount.lean`](InputSelection/CoveringCount.lean)

- The least covering count of a family, for a change mode without a change output.
- The definition is `SearchContext.IsLeastCoveringCount`.
- The theorems on families of a rule context are for a context that has the mode fee under the fee
  rule (`RuleContext.HasModeFee`) and for positive counts.
- The theorems on the search are for lists that agree with the view and an attempt of the list.
  Those on the step and on the result of a search are also for lists that pass the test of the
  range.
- The counts whose member covers are closed upward (`Family.ruleV0_member_of_le`), and no member
  before a member with the surplus 0 covers (`Family.not_ruleV0_member_of_surplus_eq_zero`).
- A candidate that covers in some change mode covers in every change mode without a change output
  (`ruleV0_of_not_hasChangeOutput`).
- The candidates of the members are those of a family of eligible notes
  (`SearchContext.exists_family_memberCandidate`).
- The step of the binary search returns `.ok true` exactly for a member that covers, and is kept
  upward (`SearchContext.okTrue_searchStep_memberCandidate_iff`,
  `SearchContext.keptUpward_searchStep_of_not_hasChangeOutput`).
- A search without an error returns exactly the least covering count
  (`SearchContext.familyLeastCountErr_eq_some_iff_isLeastCoveringCount`).
- An exact payment has the least covering count
  (`SearchContext.isLeastCoveringCount_of_surplus_eq_zero`).
- When the change strategy lists the change mode without a change output, some member covers in it,
  and all the least-count searches of the family end without an error
  (`SearchContext.familyLeastCounts`), the member with the least covering count is the first that
  the wallet evaluates (`SearchContext.head_ascending_of_isLeastCoveringCount`), and the result when
  the change mode is also the first listed one and the member is admissible in it and within the
  limits (`SearchContext.familySearch_of_isLeastCoveringCount`).

## Lists from storage

### [`InputSelection/NoteOrder.lean`](InputSelection/NoteOrder.lean)

- The orders of a note list (`NoteOrder`) with their comparisons (`NoteOrder.before`,
  `Note.leastValuableBefore`).
- Lists in an order (`NoteOrder.Ordered`).
- The uniqueness of a list in a comparison that holds both ways only at one position
  (`Note.eq_of_perm_of_pairwise`) and of a list in an order when positions are distinct
  (`NoteOrder.eq_of_perm_of_ordered`).
- A list sorted by `List.mergeSort` as the only list in its order with its notes
  (`NoteOrder.ordered_mergeSort`, `NoteOrder.mergeSort_eq_of_perm_of_ordered`) and a list in the
  order `mostValuableFirst` as a list ordered most valuable first
  (`NoteOrder.Ordered.mostValuableFirst`).
- The merge of two note lists in an order (`NoteOrder.mergeBefore`, `NoteOrder.mergeLists`): the
  first list followed by the second for `oldestFirst`, and the stable merge by value alone, the
  first list first among notes of equal value, for the two orders by value, with
  `NoteOrder.mergeLists_oldestFirst`, `NoteOrder.mergeLists_perm` and
  `NoteOrder.take_mergeLists_take`.
- The comparison of such a merge (`Note.listRank`, `Note.listRank_of_true`,
  `Note.listRank_of_false`, `NoteOrder.listsBefore`): for the two orders by value, by value, then
  the first list, then by position; for `oldestFirst`, the first list, then by position.
- The comparison is transitive, total and equal both ways only at one position
  (`NoteOrder.listsBefore_trans`, `NoteOrder.listsBefore_total`,
  `NoteOrder.position_eq_of_listsBefore_of_listsBefore`), the comparison of the order within one
  list and of the merge across the two (`NoteOrder.listsBefore_eq_before`,
  `NoteOrder.listsBefore_eq_mergeBefore`), so that a list in an order within one list and the merge
  of two lists in an order are in it (`NoteOrder.Ordered.pairwise_listsBefore`,
  `NoteOrder.pairwise_mergeLists`).

### [`InputSelection/LockClasses.lean`](InputSelection/LockClasses.lean)

- The lock classes (`LockClass`) and the other lock class (`LockClass.other`), the spendable notes
  of a value pool in one view of the wallet that have a lock class (`SpendableNotes`) with distinct
  positions in each lock class and different positions across the lock classes
  (`SpendableNotes.distinctPositions_notes`, `SpendableNotes.position_ne_of_mem_of_ne`).
- The lock classes of an attempt (`AttemptLocks`, with the extensionality lemma `AttemptLocks.ext`,
  `AttemptLocks.classes`, `AttemptLocks.classes_of_both`, `AttemptLocks.classes_of_not_both`,
  `AttemptLocks.preferred_mem_classes`, `AttemptLocks.nodup_classes`) and one lock class alone
  (`AttemptLocks.alone`).
- For the lock classes of an attempt, whether a note is a spendable note of a lock class
  (`SpendableNotes.inClass`, `SpendableNotes.inClass_eq_false_of_mem_other`).
- The spendable notes that satisfy a predicate (`SpendableNotes.notesWhere`, with
  `SpendableNotes.notesWhere_of_both`, `SpendableNotes.notesWhere_of_not_both`,
  `SpendableNotes.mem_notesWhere_iff`, `SpendableNotes.distinctPositions_notesWhere`,
  `SpendableNotes.filter_notesWhere`).
- The same notes in an order (`SpendableNotes.orderWhere`, with `SpendableNotes.orderWhere_of_both`,
  `SpendableNotes.orderWhere_of_not_both`): each lock class sorted in the order, and with both lock
  classes their merge `NoteOrder.mergeLists`, the preferred lock class first, a permutation of the
  notes, in the comparison `NoteOrder.listsBefore` and the only such list
  (`SpendableNotes.orderWhere_perm`, `SpendableNotes.pairwise_orderWhere`,
  `SpendableNotes.eq_orderWhere_of_perm_of_pairwise`).
- The notes of `SpendableNotes.notesWhere` split by a second predicate
  (`SpendableNotes.notesWhere_perm_split`).

### [`InputSelection/NoteListRemainder.lean`](InputSelection/NoteListRemainder.lean)

- The remainder of a query with its total value as an optional amount (`Remainder`), the note list
  of a result (`NoteList`), and the checked total of a note list (`NoteList.qualifyingTotal?`),
  absent exactly when the total value of its remainder is absent
  (`NoteList.qualifyingTotal?_eq_none_iff`).
- The note list of the first notes of a list (`NoteList.ofSorted`).
- The note list for both lock classes from the note lists for each lock class
  (`NoteList.mergeLockClasses`):
  - The first notes, up to the bound, of their merge (`NoteOrder.mergeLists`).
  - The remainder from the two remainders and the notes that the bound cuts off, absent when one of
    them is absent or when the sum exceeds `MAX_MONEY`, with the note list of the first notes of a
    merge as its value for the note lists of the first notes of two lists
    (`NoteList.mergeLockClasses_ofSorted`).

### [`InputSelection/NoteLists.lean`](InputSelection/NoteLists.lean)

- For one value pool:
  - Queries (`NoteListQuery`) with their lock classes, one lock class or both with the preferred one
    named, their qualifying condition (`NoteListQuery.qualifies`,
    `NoteListQuery.qualifies_eq_true_iff`) and the query for one lock class
    (`NoteListQuery.forClass`, `NoteListQuery.forClass_eq_self`).
  - The qualifying set (`SpendableNotes.qualifying`).
  - The sorted qualifying set (`SpendableNotes.sorted`).
  - The notes of the remainder (`SpendableNotes.remainderNotes`).
  - The result for one lock class (`SpendableNotes.classAnswer`) and the result of a query
    (`SpendableNotes.answer`).
  - For both lock classes the function `NoteList.mergeLockClasses` of the results for each lock
    class (`SpendableNotes.answer_forClass`, `SpendableNotes.answer_of_both`,
    `SpendableNotes.sorted_of_both`).
  - For one lock class and for both the note list of the first `maxNotes` notes of the sorted
    qualifying set (`SpendableNotes.answer_eq_ofSorted`, `SpendableNotes.answer_notes`,
    `SpendableNotes.answer_remainder`).
  - Their theorems:
    - The sorted qualifying set is a permutation of the qualifying set, is in the order of the query
      (`NoteOrder.listsBefore` with the preferred lock class first), and is the only such list, so
      the qualifying set and this comparison determine it, and with the bound `maxNotes` they
      determine the result (`SpendableNotes.sorted_perm`, `SpendableNotes.ordered_sorted`,
      `SpendableNotes.sorted_eq_of_perm_of_ordered`, `SpendableNotes.answer_eq_of_ordered`).
    - The result of a query does not depend on the order of the list of a lock class
      (`SpendableNotes.answer_eq_of_perm`).
    - The notes of the result are qualifying notes, at most `maxNotes` of them, exactly `maxNotes`
      when the qualifying set has that many, at distinct positions and in the order of the query
      (`SpendableNotes.mem_qualifying_of_mem_answer`, `SpendableNotes.length_answer`,
      `SpendableNotes.length_answer_le`, `SpendableNotes.length_answer_eq_of_le`,
      `SpendableNotes.distinctPositions_answer`, `SpendableNotes.ordered_answer`,
      `SpendableNotes.before_of_mem_answer_of_mem_remainderNotes`), and none with the bound
      `maxNotes` equal to 0 (`SpendableNotes.answer_of_maxNotes_eq_zero`).
    - The theorems about the remainder are in the module `NoteListAnswerFacts`.
- Every qualifying note is worth more than 0 (`SpendableNotes.value_pos_of_mem_qualifying`).

### [`InputSelection/NoteListAnswerFacts.lean`](InputSelection/NoteListAnswerFacts.lean)

- For one value pool, the theorems about the remainder of the result of a query
  (`SpendableNotes.answer` of the module `NoteLists`):
  - The remainder (`SpendableNotes.mem_remainderNotes_iff`,
    `SpendableNotes.length_answer_add_count`,
    `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes`, `SpendableNotes.count_answer`,
    `SpendableNotes.remainder_eq_empty_iff`), whose total value is absent exactly when the total
    value of its notes exceeds `MAX_MONEY` (`SpendableNotes.totalValue_eq_none_iff`,
    `SpendableNotes.val_of_totalValue_eq_some`,
    `SpendableNotes.valueSum_answer_add_val_of_totalValue_eq_some`).
  - The checked total of a result, which is the total value of the qualifying set when the total
    value of the remainder is present, and is absent exactly when that total value is absent
    (`SpendableNotes.qualifyingTotal?_answer_of_totalValue_eq_some`,
    `SpendableNotes.qualifyingTotal?_answer_eq_none_iff`,
    `SpendableNotes.eq_of_qualifyingTotal?_answer_eq_some`).

### [`InputSelection/NoteListRelations.lean`](InputSelection/NoteListRelations.lean)

- The queries of one call:
  - A query and the same query in another order (`SpendableNotes.qualifying_withOrder`,
    `SpendableNotes.mem_answer_or_mem_remainderNotes_withOrder_iff`,
    `SpendableNotes.count_withOrder`, `SpendableNotes.length_answer_add_count_add_count_withOrder`).
  - Queries for disjoint sets of lock classes (`SpendableNotes.position_ne_of_classes_disjoint`).
  - A query for both lock classes and the queries for each lock class:
    - The qualifying set of a query for one lock class of a query is part of the qualifying set of
      that query (`SpendableNotes.qualifying_forClass_sublist`).
    - The notes of the result for both lock classes are the first notes of the merge of the sorted
      qualifying sets for each (`SpendableNotes.answer_notes_of_both`).
    - A note of the result is a note of the result for one of its lock classes
      (`SpendableNotes.mem_answer_forClass_of_mem_answer`).
  - The spendable notes without the notes at given positions (`SpendableNotes.excluding`) with their
    notes and qualifying sets (`SpendableNotes.mem_notes_excluding_iff`,
    `SpendableNotes.qualifying_excluding`, `SpendableNotes.mem_qualifying_excluding_iff`,
    `SpendableNotes.qualifying_excluding_of_forall`) and the exclusion of no position
    (`SpendableNotes.excluding_nil`).
  - Without the positions of the result of a query, the qualifying set of the query holds the notes
    of its remainder (`SpendableNotes.mem_qualifying_excluding_answer_iff`,
    `SpendableNotes.perm_qualifying_excluding_answer`,
    `SpendableNotes.length_qualifying_excluding_answer`,
    `SpendableNotes.valueSum_qualifying_excluding_answer`), and the qualifying set of a query for
    other lock classes does not change
    (`SpendableNotes.qualifying_excluding_answer_of_classes_disjoint`).
  - The note lists of a call (`SpendableNotes.noteLists`): one result for each query, in the order
    of the queries, from the spendable notes without the excluded positions of the call
    (`SpendableNotes.length_noteLists`, `SpendableNotes.getElem_noteLists`).

### [`InputSelection/SearchLists.lean`](InputSelection/SearchLists.lean)

- The queries of a search for the lock classes of an attempt (`NoteListQuery.forSearch`,
  `NoteListQuery.oldestFirstQuery`, `NoteListQuery.mostValuableQuery`) and their qualifying
  condition (`NoteListQuery.qualifies_forSearch`).
- The eligible notes and the dust notes of a lock class (`SpendableNotes.eligible`,
  `SpendableNotes.dust`, `Note.isDust`), and a note worth 0 in neither list
  (`SpendableNotes.not_mem_eligible_dust_of_value_eq_zero`).
- The eligible notes and the dust notes of the lock classes of an attempt in one value pool
  (`SpendableNotes.eligibleFor`, `SpendableNotes.dustFor`) with distinct positions across both lock
  classes, values above the floor or at most the floor, and total values
  (`SpendableNotes.eligibleFor_of_both`, `SpendableNotes.eligibleFor_of_not_both`,
  `SpendableNotes.distinctPositions_eligibleFor`, `SpendableNotes.mem_eligibleFor_iff`,
  `SpendableNotes.floor_lt_value_of_mem_eligibleFor`,
  `SpendableNotes.valueSum_eligible_le_eligibleFor`, `SpendableNotes.valueSum_eligibleFor_le`,
  `SpendableNotes.mem_dustFor_iff`, `SpendableNotes.value_le_of_mem_dustFor`).
- The qualifying sets and the sorted qualifying sets of the queries of a search
  (`SpendableNotes.qualifying_forSearch`, `SpendableNotes.sorted_forSearch`,
  `SpendableNotes.qualifying_forSearch_floor`, `SpendableNotes.qualifying_oldestFirstQuery`).
- The length of the result of a query of a search with the bound `minValue` equal to the floor
  (`SpendableNotes.length_answer_forSearch_floor`).
- The oldest-first query (`SpendableNotes.sorted_oldestFirstQuery`,
  `SpendableNotes.mem_eligible_of_mem_answer_oldestFirstQuery`,
  `SpendableNotes.length_answer_add_count_oldestFirstQuery`,
  `SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_oldestFirstQuery`, and under a present
  total value of the remainder `SpendableNotes.valueSum_answer_add_val_oldestFirstQuery` and
  `SpendableNotes.eq_of_qualifyingTotal?_answer_oldestFirstQuery`).
- The facts that eligible notes of an attempt need (`SpendableNotes.distinctPositions_eligible`,
  `SpendableNotes.distinctPositions_eligible_append`,
  `SpendableNotes.floor_lt_value_of_mem_eligible`, `SpendableNotes.mostValuableFirst_sorted`,
  `SpendableNotes.byValue_notes_eq_sorted`).
- An eligible note and a dust note of one value pool have different positions
  (`SpendableNotes.position_ne_of_mem_eligible_of_mem_dust`).

### [`InputSelection/MostValuableQuery.lean`](InputSelection/MostValuableQuery.lean)

The most-valuable query of a search for the lock classes of an attempt: its qualifying set as the
eligible notes and the dust notes of those lock classes
(`SpendableNotes.perm_qualifying_mostValuableQuery`,
`SpendableNotes.mem_qualifying_mostValuableQuery_iff`,
`SpendableNotes.mem_dustFor_of_mem_orderWhere_isDust`), and its result
(`SpendableNotes.sorted_mostValuableQuery`, `SpendableNotes.answer_mostValuableQuery_notes`,
`SpendableNotes.eligible_before_dust_answer_mostValuableQuery`,
`SpendableNotes.filter_answer_mostValuableQuery`,
`SpendableNotes.exists_dust_mem_answer_mostValuableQuery_iff`,
`SpendableNotes.lt_cap_of_mem_answer_mostValuableQuery`,
`SpendableNotes.length_answer_add_count_mostValuableQuery`,
`SpendableNotes.valueSum_answer_add_valueSum_remainderNotes_mostValuableQuery`).

### [`InputSelection/AttemptNotes.lean`](InputSelection/AttemptNotes.lean)

- The policy of the wallet for locked notes (`LockedInputPolicy`) with its preferred lock class,
  whether it admits locked notes, the lock classes of its attempts in the order of the two groups
  and its own lock classes (`LockedInputPolicy.preferred`, `LockedInputPolicy.admitsLocked`,
  `LockedInputPolicy.attemptLocks`, `LockedInputPolicy.largestLocks`,
  `LockedInputPolicy.mem_attemptLocks_iff`, `LockedInputPolicy.largestLocks_mem_attemptLocks`,
  `LockedInputPolicy.nodup_attemptLocks`, `LockedInputPolicy.pairwise_both_attemptLocks`).
- The view of the wallet, with its spendable notes and its spendable transparent outputs, no two
  with the same outpoint (`WalletView`, `WalletView.outpoints_nodup`).
- The eligible notes of an attempt built from the view (`WalletView.attemptNotes`,
  `WalletView.attemptEligible`) with their membership (`WalletView.mem_attemptEligible_iff`) and
  their description as the qualifying sets of the oldest-first queries for the lock classes of the
  attempt (`WalletView.mem_attemptEligible_iff_qualifying`).
- The order of the eligible notes of an attempt in a value pool (`WalletView.attemptOrder`,
  `WalletView.attemptOrder_of_source`, `WalletView.attemptOrder_of_not_source`), a permutation of
  those notes in the comparison `NoteOrder.listsBefore` with the preferred lock class first, and the
  only such permutation (`WalletView.attemptOrder_perm`, `WalletView.pairwise_attemptOrder`,
  `WalletView.eq_attemptOrder_of_perm_of_pairwise`).
- The order by age as its instance (`WalletView.attemptByAge`, `WalletView.attemptByAge_of_source`,
  `WalletView.attemptByAge_perm`).
- The arrangement of the eligible notes of an attempt by value: by value, among notes of equal value
  the preferred lock class first, and within one lock class by position
  (`WalletView.attemptByValue`, `WalletView.attemptByValue_notes`).

### [`InputSelection/AttemptLists.lean`](InputSelection/AttemptLists.lean)

- The parameters of a search with the policy for locked notes (`SearchParams`).
- The spendable transparent outputs of a class for the lock classes of an attempt
  (`WalletView.outputsFor`, `WalletView.outputsFor_perm`, `WalletView.outputsFor_pairwise_value`,
  `WalletView.outpoints_pairwise`, `WalletView.outpoint_ne_of_ne`,
  `WalletView.outpoints_nodup_flatMap`), and the total value and the number of the eligible ones
  (`WalletView.outputTotal`, `WalletView.outputCount`).
- The note lists of a search for each value pool and the lock classes of each attempt, with the
  lists of transparent outputs, their totals and their numbers (`SearchLists`,
  `WalletView.searchLists`, `WalletView.searchLists_oldestFirst`,
  `WalletView.searchLists_mostValuable`, `WalletView.oldestFirst_searchLists_notes`) as the note
  lists of a call without excluded positions (`WalletView.noteLists_searchLists`).
- Two values of the note lists that agree on value pools and lock classes (`SearchLists.AgreeOn`,
  `SearchLists.AgreeOn.oldestFirst_eq`, `SearchLists.AgreeOn.mostValuable_eq`), or on their
  oldest-first lists alone (`SearchLists.OldestFirstAgreeOn`,
  `SearchLists.AgreeOn.oldestFirstAgreeOn`).
- The lists of an attempt that the wallet reads, with no merge and no bound: the notes of a
  most-valuable list that satisfy a predicate (`SearchLists.mostValuableWhere`), the list by value
  as its eligible notes (`SearchLists.eligibleByValue`), the list by age as the oldest-first list
  (`SearchLists.eligibleByAge`), and the most-valuable list with its dust notes
  (`SearchLists.byValueWithDust`).
- The theorems that each depends only on the lists of its value pool and of the lock classes of the
  attempt (`SearchLists.mostValuableWhere_congr`, `SearchLists.eligibleByValue_congr`,
  `SearchLists.eligibleByAge_congr`, `SearchLists.byValueWithDust_congr`).

### [`InputSelection/AttemptListNotes.lean`](InputSelection/AttemptListNotes.lean)

- The note lists of the attempt and the eligible notes of an attempt:
  - Each note list of the attempt is the first notes, up to the cap, of the eligible notes of the
    attempt in its order (`WalletView.eligibleByValue_searchLists_of_both`,
    `WalletView.eligibleByValue_searchLists_eq_orderWhere`, `WalletView.eligibleByValue_searchLists`
    with the arrangement `WalletView.attemptByValue`, `WalletView.eligibleByAge_searchLists`, the
    merges of the answers for each lock class
    `WalletView.eligibleByValue_searchLists_eq_mergeLockClasses` and
    `WalletView.eligibleByAge_searchLists_eq_mergeLockClasses`, and for one lock class
    `WalletView.eligibleByValue_searchLists_of_not_both`,
    `WalletView.eligibleByAge_searchLists_of_not_both`): the list by value by value, among notes of
    equal value the preferred lock class first, and within one lock class by position.
  - The merge with the dust notes holds the first notes of the spendable notes of the lock classes
    worth more than 0 in the same order, and its eligible notes are the list by value
    (`WalletView.byValueWithDust_searchLists`, `WalletView.filter_byValueWithDust_searchLists`).
  - The notes and the length of a note list of the attempt: every note of a note list of the attempt
    is an eligible note of the attempt, worth more than the floor, at a distinct position
    (`WalletView.mem_attemptEligible_of_mem_eligibleByValue`,
    `WalletView.floor_lt_value_of_mem_eligibleByValue`,
    `WalletView.distinctPositions_eligibleByValue`, and the same for the list by age).
  - A note list of the attempt has the lesser of the cap and the number of eligible notes as its
    length, so it is a permutation of all eligible notes when they fit within the cap
    (`WalletView.length_eligibleByValue_searchLists`,
    `WalletView.eligibleByValue_perm_of_length_le`, `WalletView.mem_eligibleByValue_of_length_lt`,
    and the same for the list by age).

### [`InputSelection/ListTotals.lean`](InputSelection/ListTotals.lean)

- The counts and the checked totals that the wallet computes from the oldest-first list for the lock
  classes of an attempt (`SearchLists.eligibleCount`, `SearchLists.eligibleTotal?`) and the numbers
  of the all-notes candidate (`SearchLists.allNotesCandidate?`), with the transparent outputs of the
  attempt as its transparent inputs
  (`SearchLists.counts_transparent_of_allNotesCandidate?_eq_some`).
- Their theorems:
  - Each function depends only on the oldest-first lists that it covers, and on no most-valuable
    list (`SearchLists.eligibleCount_congr_oldestFirst`,
    `SearchLists.eligibleTotal?_congr_oldestFirst`,
    `SearchLists.allNotesCandidate?_congr_oldestFirst`, and the forms
    `SearchLists.eligibleCount_congr` and the others for `SearchLists.AgreeOn`).
  - The counts and the totals are those of the eligible notes
    (`WalletView.eq_of_qualifyingTotal?_searchLists`, `WalletView.eligibleCount_searchLists`,
    `WalletView.eq_of_eligibleTotal?_searchLists`).
  - A total is absent exactly when the total value of the remainder is absent
    (`SearchLists.eligibleTotal?_eq_none_iff`, `SearchLists.allNotesCandidate?_eq_none_iff`), and
    then the eligible notes are worth more than `MAX_MONEY`
    (`WalletView.lt_valueSum_of_totalValue_searchLists_eq_none`).
  - With a count at most the cap, each note list of the attempt is a permutation of all eligible
    notes (`WalletView.eligibleByValue_perm_of_eligibleCount_le`,
    `WalletView.eligibleByAge_perm_of_eligibleCount_le`).
  - The numbers are those of the all-notes candidate
    (`WalletView.allNotesCandidate?_searchLists_eq_some`,
    `WalletView.allNotesCandidate?_searchLists_of_totalValue_le`).

### [`InputSelection/RangeTest.lean`](InputSelection/RangeTest.lean)

- The test of the range (`SearchLists.rangeTotal?`, `SearchLists.rangeWithin` for one set of lock
  classes, `SearchLists.passesRange` for every set of lock classes of the attempts of the policy,
  because the wallet computes the all-notes candidate of an attempt from the oldest-first lists and
  their remainders for the set of lock classes of the attempt) and its theorems:
  - The sum is absent exactly when a remainder has no total value
    (`SearchLists.rangeTotal?_eq_none_iff`).
  - The test passes exactly when the test of each set passes, and the test of one set exactly when
    its sum is present and at most `MAX_MONEY` (`SearchLists.passesRange_eq_true_iff`,
    `SearchLists.rangeWithin_eq_true_iff`).
  - The test reads one oldest-first list for each value pool with queries and each set of lock
    classes of the attempts, and depends only on these lists, and on no most-valuable list
    (`SearchLists.rangeTotal?_congr_oldestFirst`, `SearchLists.rangeWithin_congr_oldestFirst`,
    `SearchLists.passesRange_congr_oldestFirst`, `SearchLists.rangeTotal?_congr`,
    `SearchLists.passesRange_congr`).
  - For lists that pass the test, `SearchLists.allNotesCandidate?` returns a candidate for every
    attempt of the policy whose source value pools have queries, also for lists that are not the
    lists of one view (`SearchLists.allNotesCandidate?_isSome_of_passesRange`).
  - The test is exact, and for the lists of a view the test passes exactly when the test for the
    lock classes of the policy passes (`WalletView.rangeWithin_iff`,
    `WalletView.totalValue_le_largestLocks`, `WalletView.passesRange_eq_rangeWithin_largestLocks`,
    `WalletView.passesRange_iff`, `WalletView.passesRange_eq_false_iff`,
    `WalletView.eq_of_rangeTotal?_searchLists`, `WalletView.rangeTotal?_searchLists_of_valueSum_le`,
    `WalletView.passesRange_eq_false_of_totalValue_eq_none`).
  - When the test passes, the eligible notes of every attempt of the policy whose source value pools
    have queries are worth at most `MAX_MONEY` in all, and `SearchLists.allNotesCandidate?` returns
    their all-notes candidate (`WalletView.totalValue_le_of_passesRange`,
    `WalletView.allNotesCandidate?_searchLists_of_passesRange`).

### [`InputSelection/AgreeingLists.lean`](InputSelection/AgreeingLists.lean)

- The agreement of lists with the view on the value pools with queries, the source classes and given
  lock classes (`SearchLists.AgreesFor`).
- The same for the lock classes of the attempts of the policy (`SearchLists.AgreesWith`), which the
  lists of the view have (`WalletView.searchLists_agreesFor`, `WalletView.searchLists_agreesWith`).
- The main theorems of the note lists for every value of the lists that agrees with
  `v.searchLists params` there:
  - The note lists of the attempt (`WalletView.eligibleByValue_of_agreeOn`,
    `WalletView.eligibleByAge_of_agreeOn`).
  - The counts and the totals (`WalletView.eligibleCount_of_agreeOn`,
    `WalletView.eq_of_eligibleTotal?_of_agreeOn`).
  - The test of the range (`WalletView.passesRange_iff_of_agreeOn`).
  - The all-notes candidate and the note lists of the attempt that hold every eligible note
    (`WalletView.allNotesCandidate?_of_agreeOn`, `WalletView.eligibleByValue_perm_of_agreeOn`,
    `WalletView.eligibleByAge_perm_of_agreeOn`).
  - The least counts (`WalletView.valueLeastCount_of_agreeOn`,
    `WalletView.ageLeastCount_of_agreeOn`).
  - The least count within the limits (`WalletView.valueLeastCount_cap_of_agreeOn`) and the members
    within the limits (`WalletView.valueMember_of_agreeOn_of_withinLimits`,
    `WalletView.ageMember_of_agreeOn_of_withinLimits`).

## Transparent inputs and outputs

### [`InputSelection/InputClass.lean`](InputSelection/InputClass.lean)

- The kinds of transparent output (`TransparentKind`).
- Whether the wallet spends the outputs of a kind before notes (`TransparentKind.beforeNotes`).
- The size of a P2PKH output (`p2pkhOutputSize`).
- The size slots (`sizeSlotCount`, `SizeSlot`).
- The transparent input classes (`TransparentClass`) with their list (`TransparentClass.all`,
  `TransparentClass.mem_all`, `TransparentClass.all_nodup`) and the weight of an input byte of a
  class (`TransparentClass.byteWeight`, with the weight 1 in `TransparentClass.byteWeight_one`).
- The transparent input class of an input class (`InputClass.transparent?`,
  `InputClass.pool?_eq_none_iff`, `InputClass.pool?_eq_none_of_any_transparent?`,
  `InputClass.exists_any_transparent?_iff`, `InputClass.notes_ne_transparent`,
  `InputClass.transparent_ne_transparent`).
- Whether an input class holds coinbase outputs or post-quantum outputs (`InputClass.isCoinbase`,
  `InputClass.isPostQuantum`).
- The input classes (`InputClass`, `InputClass.notes`, `InputClass.transparent`) with the value pool
  of an input class (`InputClass.pool?`, `InputClass.eq_notes_of_pool?_eq_some`).
- A predicate that holds for every input class when it holds for the notes of every value pool and
  for every input class without a value pool (`InputClass.of_notes_of_pool?_eq_none`), or for the
  notes of every value pool and for every transparent input class
  (`InputClass.of_notes_of_transparent`).
- An input class without a value pool is not the notes of a value pool
  (`InputClass.ne_notes_of_pool?_eq_none`).
- The notes of two different value pools as different input classes (`InputClass.notes_ne_notes`).
- The list of all input classes (`InputClass.all`, `InputClass.mem_all`, `InputClass.all_nodup`)
  with the decidability of a predicate for every and for some input class and the decidable equality
  of functions on the input classes (`InputClass.decForall`, `InputClass.decExists`,
  `InputClass.decEqFun`).
- The function on the input classes from a function on the value pools and one on the transparent
  input classes (`InputClass.ofParts`, with `InputClass.ofParts_eq_of_ne`,
  `InputClass.ofParts_eq_of_ne_transparent`, `InputClass.ofParts_eq_of_pool?_eq_none`,
  `InputClass.ofParts_le`, `InputClass.ofParts_le_ofParts` and `InputClass.sum_map_all_ofParts`).
- The function on the input classes from a function on the value pools alone (`InputClass.ofPools`,
  with `InputClass.ofPools_of_pool?_eq_none`).
- No other model module names a particular input class, a kind of transparent output or a size slot
  in code, or does case analysis on an input class, with one exception: `TransparentChange.lean`
  names the kind `postQuantum`.

### [`InputSelection/TransparentChange.lean`](InputSelection/TransparentChange.lean)

- A transparent change output (`TransparentChange`) with the input class of an input that spends it
  (`TransparentChange.inputClass`), and the relay dust threshold of a transparent output
  (`relayDustThreshold`, `relayDustThreshold_pos`).
- The size and the size slot of a post-quantum change output (`PostQuantumChange`), the transparent
  change output of the kind `postQuantum` from them (`PostQuantumChange.toTransparentChange`), and
  the property of a transparent change output that its kind is `postQuantum`
  (`TransparentChange.IsPostQuantum`, `PostQuantumChange.isPostQuantum_toTransparentChange`).

### [`InputSelection/SpendableOutput.lean`](InputSelection/SpendableOutput.lean)

- The address of a transparent output (`OutputAddress`): its kind, its size slot and a number.
- A transparent output that the wallet can spend (`SpendableOutput`): its address, its coinbase
  status, its value and its place in the order of the outpoints; and its transparent input class
  (`SpendableOutput.cls`), which differs for two outputs at one address at most in the coinbase
  status (`SpendableOutput.cls_eq_of_address_eq`).
- Two lists of outputs with the same addresses (`SpendableOutput.SameAddresses`): one is empty
  exactly when the other is (`SpendableOutput.SameAddresses.eq_nil_iff`), and one has a post-quantum
  output exactly when the other has one (`SpendableOutput.SameAddresses.any_isPostQuantum`).
- For a list of such outputs, the number of outputs of a class (`SpendableOutput.countIn`), their
  total value (`SpendableOutput.valueIn`), and the total value of the list
  (`SpendableOutput.valueSum`), with the number 0 exactly for the total value 0
  (`SpendableOutput.countIn_eq_zero_iff`), a positive number exactly for a list with an output of
  the class (`SpendableOutput.countIn_pos_iff`), the outputs of a class among lists in sequence with
  one list for each class (`SpendableOutput.filter_flatMap_of_cls`) and the sum over the classes
  (`SpendableOutput.sum_valueIn`).
- The total value of lists in sequence, of a permutation and of a part of a list
  (`SpendableOutput.valueSum_append`, `SpendableOutput.valueSum_flatMap`,
  `SpendableOutput.valueSum_eq_of_perm`, `SpendableOutput.valueSum_le_of_sublist`).

### [`InputSelection/GrowingSets.lean`](InputSelection/GrowingSets.lean)

- The input bytes of a list of transparent outputs (`SpendableOutput.inputBytes`).
- The sets that the wallet forms from a list of outputs within a byte budget
  (`SpendableOutput.growingSets`), each as the set at the start with some outputs of the list
  (`SpendableOutput.of_mem_growingSets`), each later set as an earlier one with more outputs
  (`SpendableOutput.growingSets_pairwise`).
- The input bytes by class (`SpendableOutput.sum_countIn_mul`).
- The bound on the number of outputs of a class from the budget
  (`SpendableOutput.countIn_le_of_inputBytes_le`).

### [`InputSelection/TransparentRuleV1.lean`](InputSelection/TransparentRuleV1.lean)

Rule V1 for a transparent change output: its dust cutoff (`DustOutputPolicy.transparentDustCutoff`),
its change threshold (`transparentChangeThreshold`), which is at least its relay dust threshold
(`relayDustThreshold_le_transparentChangeThreshold`), and the result of the rule
(`transparentRuleV1`, `transparentRuleV1_eq_some_iff`, `eq_of_transparentRuleV1_eq_some`,
`transparentRuleV1_isSome_iff`).

### [`InputSelection/TransparentLayout.lean`](InputSelection/TransparentLayout.lean)

- The transparent part of the layout of a transaction (`TransparentLayout`):
  - The inputs of each transparent input class, the size of one input of each class and the sizes of
    the transparent outputs, with the input bytes of a class (`TransparentLayout.inputBytes`).
  - The weighted input bytes (`TransparentLayout.weightedInputBytes`).
  - The input bytes without a weight (`TransparentLayout.totalInputBytes`, with
    `TransparentLayout.totalInputBytes_le_of_inputs_le`, `TransparentLayout.totalInputBytes_addOne`,
    `TransparentLayout.inputBytes_le_totalInputBytes` and
    `TransparentLayout.totalInputBytes_eq_zero`).
  - The output bytes (`TransparentLayout.outputBytes`).
  - The comparison of the numbers of two transparent parts (`TransparentLayout.NumbersLe`, with
    `TransparentLayout.numbersLe_of_inputs_le` and
    `TransparentLayout.weightedInputBytes_le_of_numbersLe`).
  - The transparent part with one more input of a class (`TransparentLayout.addOne`,
    `TransparentLayout.weightedInputBytes_addOne`) and with the inputs of one class alone
    (`TransparentLayout.weightedInputBytes_of_inputs_eq_zero`).

### [`InputSelection/TransparentSources.lean`](InputSelection/TransparentSources.lean)

- The transparent sources that a request names (`TransparentSources`): the permitted transparent
  input classes, the numbers of ephemeral and of other transparent receivers, and the classes whose
  input size the wallet knows without an output.
- The value for a request that names none (`TransparentSources.none`).

### [`InputSelection/ClassOrder.lean`](InputSelection/ClassOrder.lean)

- The order of the transparent input classes by the size of an input and the coinbase status
  (`SearchContext.classBefore`, `SearchContext.classBefore_total`,
  `SearchContext.classBefore_trans`).
- The classes with a property in the order in which the wallet goes through classes, those of the
  kinds that it spends before notes first (`SearchContext.orderedClasses`,
  `SearchContext.orderedSourceClasses` for the source classes of the request,
  `SearchContext.orderedClassesOf`, `SearchContext.mem_orderedClassesOf_iff`,
  `SearchContext.mem_orderedClasses_iff`, `SearchContext.orderedClasses_nodup`,
  `SearchContext.orderedClasses_pairwise`).

### [`InputSelection/OutputSets.lean`](InputSelection/OutputSets.lean)

- The order of the transparent outputs over all classes (`SearchContext.outputBefore`,
  `SearchContext.outputBefore_total`, `SearchContext.outputBefore_trans`) and the eligible outputs
  of one class (`SearchContext.eligibleOutputsIn`, `SearchContext.mem_eligibleOutputsIn_iff`) and of
  the source classes in that order (`SearchContext.eligibleOutputs`,
  `SearchContext.eligibleOutputs_pairwise`, `SearchContext.mem_eligibleOutputs_iff`).
- The sets of a group with outputs of the kinds that the wallet spends before notes, the last of
  them, and the sets with outputs of the other kinds (`SearchContext.firstSets`,
  `SearchContext.lastFirstSet`, `SearchContext.lastFirstSet_eq_nil_or_mem`,
  `SearchContext.lastFirstSet_sublist`, `SearchContext.laterSets`).
- The property that every set of transparent outputs of a group has (`SearchContext.IsOutputSet`,
  `SearchContext.isOutputSet_nil`, `SearchContext.isOutputSet_of_mem_firstSets`,
  `SearchContext.isOutputSet_lastFirstSet`, `SearchContext.isOutputSet_of_mem_laterSets`), its
  outputs as eligible outputs (`SearchContext.IsOutputSet.of_mem`), for lists that agree with the
  view its outputs as outputs of the view (`SearchContext.outputs_sublist_of_agreesWith`,
  `SearchContext.IsOutputSet.mem_view`) and no two with the same outpoint
  (`SearchContext.IsOutputSet.outpoints_nodup`), and, for all lists, within the byte budget in every
  layout (`SearchContext.IsOutputSet.respects_transparentInputBytes`).
- No output and no set without a source class (`SearchContext.eligibleOutputs_of_no_sources`,
  `SearchContext.firstSets_of_no_sources`, `SearchContext.lastFirstSet_of_no_sources`,
  `SearchContext.laterSets_of_no_sources`).

### [`InputSelection/OutputRange.lean`](InputSelection/OutputRange.lean)

- The eligible outputs of a class in the lock classes of an attempt, worth at most those in the lock
  classes of the policy (`WalletView.outputTotal_le_largestLocks`).
- The source classes of a request as a list (`SearchContext.sourceClassList`,
  `SearchContext.mem_sourceClassList_iff`), the total value of their eligible outputs
  (`SearchContext.outputsTotal?`, `SearchContext.eq_of_outputsTotal?_of_agreesWith`,
  `SearchContext.outputsTotal?_isSome_of_agreesWith`) and the test of the range of a request
  (`SearchContext.passesRange`, `SearchContext.passesRange_eq_true_iff`), which implies the test for
  the notes and is that test without a source class (`SearchContext.notes_of_passesRange`,
  `SearchContext.passesRange_of_no_sources`).
- For lists that agree with the view, the test is exact
  (`SearchContext.passesRange_iff_of_agreesWith`), and bounds the outputs of a set and the eligible
  notes with them (`SearchContext.IsOutputSet.valueSum_le`,
  `SearchContext.totalValue_le_of_passesRange`).

### [`InputSelection/Rounds.lean`](InputSelection/Rounds.lean)

- Rounds (`Round`) with the attempt of a round with its transparent outputs alone and its attempts
  with notes (`Round.outputsAttempt?`, `Round.notesAttempts`,
  `Round.mem_toList_outputsAttempt?_iff`, `Round.mem_notesAttempts_iff`).
- The rule context of an attempt (`SearchContext.attemptContext`) as the rule context of its kind
  (`SearchContext.attemptContext_eq`).
- The test of the change modes (`SearchContext.hasChangeMode`).
- The attempts of a round (`SearchContext.roundAttempts`, `SearchContext.mem_roundAttempts_iff`,
  `SearchContext.locks_and_outputs_of_mem_roundAttempts`), of a list of rounds for given value pools
  of each group (`SearchContext.attemptsFrom`), and of a search from the lists
  (`SearchContext.eligiblePools`, `SearchContext.attempts`).
- The rounds of a group and of a request, in their order (`SearchContext.groupRounds`,
  `SearchContext.rounds`), with their lock classes and their sets of transparent outputs
  (`SearchContext.mem_groupRounds_iff`, `SearchContext.mem_groupRounds_of_mem_rounds`,
  `SearchContext.of_mem_rounds`, `SearchContext.outpoints_nodup_of_mem_rounds`), and the last set of
  a group (`SearchContext.lastSet`).
- The rounds and the attempts of a request without a source class
  (`SearchContext.rounds_of_no_sources`, `SearchContext.attempts_of_no_sources`).
- The conditions for an attempt in a list of rounds (`SearchContext.AttemptOf`), which hold exactly
  for the attempts of the list (`SearchContext.mem_attemptsFrom_iff`,
  `SearchContext.mem_attempts_iff`).
- The attempts for another dust action (`SearchContext.attempts_withDustAction`).

### [`InputSelection/RoundOrder.lean`](InputSelection/RoundOrder.lean)

- The order of the rounds of a request (`SearchContext.rounds_pairwise_both`,
  `SearchContext.groupRounds_pairwise`, `SearchContext.rounds_pairwise_grow`,
  `SearchContext.rounds_pairwise_outputs`).
- A relation for each two attempts of a list of rounds and of one round
  (`SearchContext.attemptsFrom_pairwise`, `SearchContext.roundAttempts_pairwise`).
- The order of the attempts of a search (`SearchContext.attempts_pairwise_both`,
  `SearchContext.attempts_pairwise_paymentPool`, `SearchContext.attempts_pairwise_card`,
  `SearchContext.attempts_pairwise_outputs`).
- No two equal attempts (`SearchContext.attempts_nodup`).

## The search

### [`InputSelection/Records.lean`](InputSelection/Records.lean)

The two kinds of records (`RecordKind`), and a pair with one optional record for each kind
(`Records`, `Records.get`, `Records.ext_get`): without a record (`Records.empty`), with at most one
(`Records.single`), one pair completed with another (`Records.or`, with its laws), and a function
applied to each record (`Records.map`).

### [`InputSelection/BaseList.lean`](InputSelection/BaseList.lean)

- The facts about a list of change modes that a change strategy lists when it is asked for one
  change output (`BaseList`): no split, and the successors of the change modes without a change
  output (`SuccessorsFollow`, `SuccessorsFollow.head?_eq`).
- Whether a list has a change mode with a change output (`ListsChangeOutput`), and the one non-empty
  list with its successors that has none
  (`SuccessorsFollow.eq_noChangeOutput_of_not_listsChangeOutput`).
- The list with given change modes with one change output, after a change mode without a change
  output or alone (`baseListOf`, `baseListOf_true`, `baseListOf_false`), with its elements
  (`mem_baseListOf_iff`).
- The successors of a list of change modes with a change output (`successorsFollow_map_toMode`),
  `BaseList` for it (`baseList_baseListOf`), when it has a change mode with a change output
  (`listsChangeOutput_baseListOf_iff`).
- The value pools of its shielded change (`shielded_mem_of_mem_baseListOf`), and its transparent
  change outputs (`transparent_mem_of_mem_baseListOf`).

### [`InputSelection/SearchContext.lean`](InputSelection/SearchContext.lean)

- The kind of an attempt (`AttemptKind`: `paymentPool` and `general`).
- The note selection of the spend policy of the caller (`NoteSelection`: `accumulate`, the released
  value `Accumulate`, and `preferFewest`, which has no counterpart in the released type).
- The fixed context of a search (`SearchContext`), with the change modes for the kind and the source
  summary (`SearchContext.listedModes`) and for the notes of a set of value pools
  (`SearchContext.changeModes`).
- The context of rules V0 to V3 for the attempts of each kind (`SearchContext.ruleContext`), with
  its fields (`SearchContext.ruleContext_closures` and the lemmas after it) and its mode fee under
  the fee rule (`SearchContext.ruleContext_hasModeFee`).
- The cap of each value pool (`SearchContext.cap`).
- The value pools of the request (`SearchContext.requestPools`,
  `SearchContext.requestPools_eq_true_iff`, `SearchContext.requestPools_of_no_ephemeral`,
  `SearchContext.requestPools_of_ephemeral`): the permitted value pools when the request names no
  ephemeral receiver, and none otherwise.
- The fixed context with other permitted value pools (`SearchContext.withPermitted`).
- The value pools with queries (`SearchContext.queried`, `SearchContext.queried_eq_true_iff`).
- The transparent source classes of a request (`SearchContext.isSourceClass`,
  `SearchContext.isSourceClass_eq_true_iff`), which depend on whether the policy of a payment is
  `requireTransparentChange` (`SearchContext.requiresTransparentChange`).
- The parameters of the call of a search (`SearchContext.params`) with their floor, cap, value pools
  with queries and policy (`SearchContext.params_floor`, `SearchContext.params_cap`,
  `SearchContext.params_queried`, `SearchContext.params_policy`).
- The facts about the fixed context that the wallet guarantees (`SearchContext.Guarantees`).
- The fixed context with another dust action (`SearchContext.withDustAction`) with its rule
  contexts, its parameters and its guarantees (`SearchContext.ruleContext_withDustAction`,
  `SearchContext.params_withDustAction`, `SearchContext.Guarantees.withDustAction`).
- The fixed context with or without a change memo (`SearchContext.withMemo`,
  `SearchContext.withMemo_eq_self`).
- The mode fee does not depend on the kind of the attempt
  (`SearchContext.modeFeeUnder_ruleContext`).

### [`InputSelection/ChangeStrategy.lean`](InputSelection/ChangeStrategy.lean)

- The policy of a change strategy for transparent change (`TransparentChangePolicy`), a change
  strategy of the wallet (`ChangeStrategy`), and the list of change modes that it lists for a
  payment when it is asked for one change output (`ChangeStrategy.modes`).
- The value pools of the shielded change (`ChangeStrategy.generalPools`,
  `ChangeStrategy.sourcePools` with `ChangeStrategy.mem_sourcePools_iff`,
  `ChangeStrategy.changePools`) with their values (`ChangeStrategy.generalPools_of_open`,
  `ChangeStrategy.generalPools_of_no_open`, `ChangeStrategy.changePools_paymentPool`,
  `ChangeStrategy.changePools_general`, `ChangeStrategy.changePools_of_fallback`,
  `ChangeStrategy.changePools_of_no_fallback`), one shielded change output in each
  (`ChangeStrategy.shieldedChange`).
- The transparent change output (`ChangeStrategy.transparentChange?`,
  `ChangeStrategy.transparentChange`), a post-quantum change output when a source class holds
  post-quantum outputs (`ChangeStrategy.transparentChange?_of_postQuantum`,
  `ChangeStrategy.transparentChange?_of_not_postQuantum`).
- The transparent change output that a transaction can have, before the policy chooses the change
  outputs of the list (`ChangeStrategy.transparentChange`): none with a source class with coinbase
  outputs or a change memo, and otherwise the output of `ChangeStrategy.transparentChange?`, when it
  is present (`ChangeStrategy.transparentChange_of_coinbase_or_memo`,
  `ChangeStrategy.transparentChange_of_not_coinbase`).
- The change outputs of the list (`ChangeStrategy.changeOutputs`), with one theorem for each policy
  (`ChangeStrategy.changeOutputs_of_shieldChange`,
  `ChangeStrategy.changeOutputs_of_transparentChangeAllowed`,
  `ChangeStrategy.changeOutputs_of_requireTransparentChange`), and one for a source class with
  coinbase outputs or a change memo with a policy other than `requireTransparentChange`
  (`ChangeStrategy.changeOutputs_of_coinbase_or_memo`).
- The fixed context with the lists of a change strategy (`SearchContext.withStrategy`), which do not
  depend on the dust action (`SearchContext.withStrategy_withDustAction`), and no source class with
  coinbase outputs with the policy `requireTransparentChange`
  (`SearchContext.isSourceClass_eq_false_of_requireTransparentChange`).

### [`InputSelection/ChangePoolFacts.lean`](InputSelection/ChangePoolFacts.lean)

The facts about the value pools of the shielded change, for every change strategy: which value pools
they can be (`ChangeStrategy.of_mem_generalPools`, `ChangeStrategy.of_mem_changePools`), each once
(`ChangeStrategy.nodup_generalPools`, `ChangeStrategy.nodup_changePools`), and the forms of
`ChangeStrategy.changePools` (`ChangeStrategy.changePools_cases`).

### [`InputSelection/ChangeStrategyFacts.lean`](InputSelection/ChangeStrategyFacts.lean)

- The facts about the list of change modes of a change strategy, for every change strategy:
  - When `ChangeStrategy.shieldedChange` is empty for the kind `general`
    (`ChangeStrategy.shieldedChange_eq_nil_iff`).
  - The two forms of the change outputs of the list (`ChangeStrategy.changeOutputs_cases`) with the
    elements of the transparent one (`ChangeStrategy.mem_transparentChange_iff`), each change output
    once (`ChangeStrategy.changeOutputs_nodup`).
  - The list as a list without splits (`ChangeStrategy.baseList_modes`), and its form when it starts
    with a change mode without a change output (`ChangeStrategy.modes_of_startsWithoutChange`).
  - Its shielded change in a value pool in which the account can receive change, open or a source
    value pool (`ChangeStrategy.mem_changePools_of_mem_modes`,
    `ChangeStrategy.canReceive_of_mem_modes`, `ChangeStrategy.open_or_source_of_mem_modes`), in a
    value pool in the first stage of closure only when its notes are the only source class
    (`ChangeStrategy.onlySource_of_mem_modes`), and in one value pool without a source value pool
    and with at most one open value pool (`ChangeStrategy.changePool_eq_of_mem_modes`).
  - A change output in every change mode of a list that does not start with a change mode without a
    change output (`ChangeStrategy.hasChangeOutput_of_not_startsWithoutChange`).
  - No transparent change output with a change memo, or a source class with coinbase outputs, or the
    policy `shieldChange` (`ChangeStrategy.transparentOutputSizes_of_mem_modes`).
  - No shielded change with the policy `requireTransparentChange`
    (`ChangeStrategy.changePool_eq_none_of_mem_modes`), and an empty list with a change memo too
    (`ChangeStrategy.modes_eq_nil_of_requireTransparentChange`).
  - Transparent change only without shielded change with the policy `transparentChangeAllowed`
    (`ChangeStrategy.shieldedChange_eq_nil_of_mem_modes`).
  - Every transparent change output a post-quantum change output with a source class with
    post-quantum outputs (`ChangeStrategy.isPostQuantum_of_mem_modes`).
  - For the kind `paymentPool` and one source value pool, the value pools of the shielded change
    (`ChangeStrategy.changePools_paymentPool_single`,
    `ChangeStrategy.changePool_eq_of_mem_modes_paymentPool`) and the list
    (`ChangeStrategy.modes_paymentPool_of_canReceive`,
    `ChangeStrategy.modes_paymentPool_of_not_canReceive`).
- The guarantees of the fixed context with the lists of a change strategy
  (`SearchContext.guarantees_withStrategy`).

### [`InputSelection/Attempts.lean`](InputSelection/Attempts.lean)

- Attempts (`Attempt`), with the transparent outputs that every candidate spends
  (`Attempt.outputs`), and their decidable equality.
- The attempt of a round in the value pool of the payments and the attempts of a round with the kind
  `general`, before the test of their change modes (`Attempt.paymentPool?`,
  `Attempt.generalAttempts`, `Attempt.mem_toList_paymentPool?_iff`,
  `Attempt.mem_generalAttempts_iff`).
- The source summary of the candidates of an attempt (`Attempt.sourceSummary`,
  `Attempt.sourceSummary_of_outputs_eq_nil`, `Attempt.sourceSummary_ofNotes`), whose facts agree
  (`Attempt.factsAgree_sourceSummary`).
- The candidates of an attempt without a note (`Attempt.candidatesWithoutNotes`,
  `Attempt.mem_candidatesWithoutNotes_iff`).

### [`InputSelection/AttemptFacts.lean`](InputSelection/AttemptFacts.lean)

- The value pools of each group from the view (`SearchContext.viewPools`), and the facts about each
  attempt of the list:
  - The facts of an attempt that satisfies the conditions (`SearchContext.AttemptOf.exists_round`,
    `SearchContext.AttemptOf.listed`, `SearchContext.AttemptOf.pools_of_source`,
    `SearchContext.AttemptOf.exists_source_or_outputs_ne_nil`,
    `SearchContext.AttemptOf.sources_eq_firstPools`, `SearchContext.AttemptOf.sources_eq_single`).
  - Each attempt of the list is well formed (`SearchContext.locks_mem_of_mem_attempts`,
    `SearchContext.exists_round_of_mem_attempts`, `SearchContext.isOutputSet_of_mem_attempts`,
    `SearchContext.changeModes_ne_nil_of_mem_attempts`,
    `SearchContext.exists_source_or_outputs_ne_nil_of_mem_attempts`,
    `SearchContext.queried_of_mem_attempts`, `SearchContext.eligibleCount_pos_of_mem_attempts`,
    `SearchContext.sources_eq_firstPools_of_mem_attempts`,
    `SearchContext.sources_eq_single_of_mem_attempts`,
    `SearchContext.locks_of_mem_attempts_of_not_admitsLocked`).
  - For lists that agree with the view, the list is the list of the view and an attempt is in it
    exactly when it satisfies the conditions in the view
    (`SearchContext.eligiblePools_eq_viewPools`, `SearchContext.attempts_eq_attemptsFrom_viewPools`,
    `SearchContext.mem_attempts_iff_of_agreesWith`), with an eligible note in each source value pool
    and a selection with the source value pools of the attempt
    (`SearchContext.attemptNotes_ne_nil_of_mem_attempts`,
    `SearchContext.exists_selection_of_mem_attempts`).
  - The bound on the total value and the least count for an attempt of the list
    (`SearchContext.totalValue_le_of_mem_attempts`,
    `SearchContext.valueLeastCount_cap_of_mem_attempts`).
  - Usable sources, and rule V3 for a candidate with the source summary of the attempt
    (`SearchContext.sourcesUsable_of_mem_attempts`, `SearchContext.ruleV3_attemptContext_iff`, and
    for a change mode that is not a split `SearchContext.ruleV3_attemptContext_iff_mem`).
  - A value pool with the cap 0 (`SearchContext.sources_eq_false_of_cap_eq_zero`,
    `SearchContext.kind_eq_general_of_cap_eq_zero`).
  - The change of the attempt in the value pool of the payments under the guarantees
    (`SearchContext.changePool_of_mem_attempts_of_paymentPool`,
    `SearchContext.changeModes_of_mem_attempts_of_paymentPool`).
  - Under the guarantees, the open source value pool of that attempt and rule V2 for every candidate
    with the source value pool of the attempt, in every change mode for which rule V3 holds
    (`SearchContext.closures_eq_notClosed_of_mem_attempts_of_paymentPool`,
    `SearchContext.ruleV2_of_mem_attempts_of_paymentPool`).

### [`InputSelection/AttemptOutputs.lean`](InputSelection/AttemptOutputs.lean)

The transparent outputs of the attempts of the list: none for a request without a source class
(`SearchContext.outputs_eq_nil_of_no_sources`), no outpoint twice for lists that agree with the view
(`SearchContext.outpoints_nodup_of_mem_attempts`), and for an attempt with a source value pool the
last first set or a later set of its group (`SearchContext.outputs_of_source_of_mem_attempts`).

### [`InputSelection/BalanceCall.lean`](InputSelection/BalanceCall.lean)

- The errors that end a search (`SearchError`).
- The errors of `balanceInMode` that end a search (`ModeError.searchError?`, with
  `ModeError.searchError?_eq_some_feeUnavailable_iff`,
  `ModeError.searchError?_eq_some_inputTotalOutOfRange_iff`,
  `ModeError.searchError?_ne_poolTotalOutOfRange`, `ModeError.eq_of_searchError?_eq_some`).
- The result of a call of the balance function (`BalanceCall`, `BalanceCall.isFails`,
  `BalanceCall.isFails_eq_true_iff`, `Candidate.balanceCall`) with its value for each value of the
  evaluation (`Candidate.balanceCall_of_evaluate_eq_none` and the lemmas after it) and the
  evaluation for each value of the call (`Candidate.balanceCall_eq_ok_iff`,
  `Candidate.balanceCall_eq_fails_iff`, `Candidate.balanceCall_eq_ends_iff`).

### [`InputSelection/BalanceCallFacts.lean`](InputSelection/BalanceCallFacts.lean)

- The facts of a call of the balance function in terms of the candidate:
  - The conditions of each error that ends a search
    (`Candidate.balanceCall_eq_ends_poolTotalOutOfRange_iff`,
    `Candidate.balanceCall_eq_ends_of_balance_iff`,
    `Candidate.balanceCall_eq_ends_feeUnavailable_iff`,
    `Candidate.balanceCall_eq_ends_inputTotalOutOfRange_iff`, `Candidate.balanceCall_ends_iff`,
    `Candidate.balanceCall_ne_ends`).
  - The error of the fee rule as the only error that ends the search when the sum of the input
    totals is at most `MAX_MONEY` (`Candidate.eq_feeUnavailable_of_balanceCall_eq_ends`).
  - For a rule context that has the mode fee under the fee rule (`RuleContext.HasModeFee`), a call
    returns a balance exactly when the candidate is admissible (`Candidate.balanceCall_isOk_iff`,
    `Candidate.not_admissible_of_balanceCall_eq_fails`).
  - A failed test as an error of `balanceInMode` for inputs with the candidate
    (`Candidate.exists_balanceInMode_of_balanceCall_eq_fails`).
  - The facts of the failed tests with a surplus below the change threshold, a value too low and a
    closed pool deposit (`Candidate.balanceCall_eq_fails_changeBelowThreshold`,
    `Candidate.balanceCall_eq_fails_valueTooLow`,
    `Candidate.balanceCall_eq_fails_closedPoolDeposit`).
- A balance of a call as a result of `balanceInMode` for inputs with the candidate
  (`Candidate.exists_balanceInMode_of_balanceCall_eq_ok`).

### [`InputSelection/SurplusRecord.lean`](InputSelection/SurplusRecord.lean)

The record of a candidate that fails rule V1 (`SurplusRecord`), and the record of a failed balance
test (`SurplusRecord.ofError?`, `SurplusRecord.ofError?_eq_some_iff`).

### [`InputSelection/Evaluation.lean`](InputSelection/Evaluation.lean)

- The outcome of an evaluation (`EvaluationOutcome`), the value of an evaluation (`Evaluation`).
- The limit test and the balance test for a candidate of an attempt
  (`SearchContext.PassesLimitTest`, `SearchContext.balanceCall`), a change mode that fails a test
  without an error that ends the search (`SearchContext.FailsTests`,
  `SearchContext.not_failsTests_iff`, `SearchContext.FailsTests.not_admissible`) and one that sets a
  record of a kind (`SearchContext.SetsRecord`).
- A listed change mode that is not a split never fails rule V3 for a candidate with the source
  summary of the attempt (`SearchContext.balanceCall_ne_changeModeNotPermitted`).
- The evaluation over a list (`SearchContext.evaluateFrom`), its calls
  (`SearchContext.calledModes`), the change modes after a given one in a list
  (`SearchContext.laterModes`, `SearchContext.laterModes_append`) and the records that the wallet
  keeps at the end of an evaluation (`SearchContext.keptRecords`).
- The evaluation of a candidate of an attempt (`SearchContext.evaluate`) and its calls
  (`SearchContext.calls`).
- The value for each first change mode (`SearchContext.evaluateFrom_nil` and the lemmas after it).
- The evaluation and the calls of a list whose first change modes fail a test
  (`SearchContext.evaluateFrom_append`, `SearchContext.calledModes_append`,
  `SearchContext.calledModes_of_not_failsTests`, `SearchContext.failsTests_or_exists_first`).
- The outcome over a list (`SearchContext.evaluateFrom_outcome_eq_passes_iff`,
  `SearchContext.evaluateFrom_outcome_eq_error_iff`,
  `SearchContext.evaluateFrom_outcome_eq_noChangeMode_iff`).

### [`InputSelection/EvaluationTheorems.lean`](InputSelection/EvaluationTheorems.lean)

- Conservation and rule V2 for a call of the balance function that returns a balance
  (`SearchContext.conservation_of_balanceCall`, `SearchContext.ruleV2_of_balanceCall`).
- A passing evaluation (`SearchContext.evaluate_passes`, `SearchContext.evaluate_passes_mem`,
  `SearchContext.evaluate_passes_passesLimitTest`, `SearchContext.evaluate_passes_balance`,
  `SearchContext.evaluate_passes_admissible`, `SearchContext.evaluate_passes_conservation`,
  `SearchContext.evaluate_passes_ruleV2`, `SearchContext.evaluate_passes_first`).
- No change mode passes (`SearchContext.evaluate_noChangeMode`,
  `SearchContext.evaluate_noChangeMode_or_error`).
- An error (`SearchContext.evaluate_error`) and a called change mode whose call ends the search
  (`SearchContext.evaluate_outcome_of_mem_calls`).
- Exactness without an error of the fee rule (`SearchContext.evaluate_ne_error_of_le`,
  `SearchContext.evaluate_ne_error_of_calls`, `SearchContext.evaluate_passes_iff_of_le`,
  `SearchContext.evaluate_passes_or_error_of_sufficient`,
  `SearchContext.evaluate_passes_of_sufficient`).

### [`InputSelection/EvaluationRecord.lean`](InputSelection/EvaluationRecord.lean)

- The records over a list (`SearchContext.evaluateFrom_records_eq_or`), and the record of a kind
  (`SearchContext.evaluateFrom_cons_record_of_setsRecord`,
  `SearchContext.evaluateFrom_cons_record_of_not_setsRecord`,
  `SearchContext.evaluateFrom_record_eq_none`, `SearchContext.evaluateFrom_record_eq_some_iff`).
- The change modes after the one that sets a record (`SearchContext.laterModes_of_setsRecord`).
- The records and the outcome (`SearchContext.evaluateFrom_outcome_eq`,
  `SearchContext.evaluate_outcome_eq`, `SearchContext.evaluate_records_eq_or`,
  `SearchContext.evaluate_evaluate_records`, `SearchContext.evaluate_record_eq_some_iff`,
  `SearchContext.evaluate_record_facts`).
- A record from a listed change mode that sets one, when no change mode passes and, for a change
  mode without a change output, no later change mode breaks a limit
  (`SearchContext.evaluateFrom_record_isSome_of_setsRecord`,
  `SearchContext.evaluate_record_isSome_of_setsRecord`).

### [`InputSelection/CandidateRun.lean`](InputSelection/CandidateRun.lean)

- The outcome of a search within an attempt (`AttemptOutcome`: a result, no result, or an error)
  with its decidable equality, and its value with the records (`AttemptRun`).
- A search that ends with an error and keeps the records (`AttemptRun.ofError`) and a search
  followed by a further search after no result (`AttemptRun.andThen`), with the value in each case
  and associativity (`AttemptRun.andThen_of_noResult`, `AttemptRun.andThen_of_ne`,
  `AttemptRun.ofError_andThen`, `AttemptRun.andThen_assoc`).
- The outcome and the records of the evaluation of the candidate of a list of notes for each value
  pool (`SearchContext.candidateOutcome`, `SearchContext.candidateRecords`).
- The run over a list of candidates (`SearchContext.runCandidates`) and the candidates that the
  wallet evaluates in it (`SearchContext.runEvaluated`), with their value for each first candidate
  (`SearchContext.runCandidates_nil` and the lemmas after it,
  `SearchContext.mem_of_mem_runEvaluated`).
- The run over two lists as the run over the first followed by the run over the second
  (`SearchContext.runCandidates_append`).
- The run of a list whose first candidates have the outcome `.noChangeMode`
  (`SearchContext.evaluate_outcome_eq_candidateOutcome`,
  `SearchContext.runCandidates_outcome_of_forall_noChangeMode`,
  `SearchContext.runCandidates_append_of_noChangeMode`, `SearchContext.runEvaluated_append`,
  `SearchContext.noChangeMode_or_exists_first`).

### [`InputSelection/CandidateOutcomes.lean`](InputSelection/CandidateOutcomes.lean)

- The three outcomes of a run over a list of candidates
  (`SearchContext.runCandidates_outcome_cases`, `SearchContext.runCandidates_outcome_eq_result_iff`,
  `SearchContext.runCandidates_outcome_eq_error_iff`,
  `SearchContext.runCandidates_outcome_eq_noResult_iff`, `SearchContext.runCandidates_result`,
  `SearchContext.runCandidates_error`, `SearchContext.runCandidates_noResult`).
- An evaluated candidate whose evaluation ends with an error
  (`SearchContext.runCandidates_outcome_of_mem_runEvaluated`).

### [`InputSelection/RunResults.lean`](InputSelection/RunResults.lean)

- The records after the run (`SearchContext.runCandidates_cons_records_of_ne`,
  `SearchContext.runCandidates_record`) and the outcome, which does not depend on the records before
  it (`SearchContext.runCandidates_outcome_eq`).
- A sound proposal for a list of change modes (`SearchContext.ProposalSound`).
- A sound result of a search within an attempt (`SearchContext.ResultSound`), the abbreviation for a
  sound proposal for the list of change modes that the change strategy lists for the attempt, which
  every result of a run over selections of the attempt with its source value pools is
  (`SearchContext.runCandidates_result_sound`).

### [`InputSelection/OneSourceAttempt.lean`](InputSelection/OneSourceAttempt.lean)

- The candidate with the first notes of a list in one value pool and the sequence of these
  candidates (`Note.prefixIn`, `Note.prefixesIn`) with their notes, spend counts and membership
  (`Note.prefixIn_self`, `Note.prefixIn_of_ne`, `Note.counts_ofNotes_prefixIn`,
  `Note.mem_prefixesIn_iff`).
- For a bound at most the length of the list, the candidates of a sequence in the increasing order
  of their number of notes and no candidate twice in a sequence (`Note.prefixesIn_pairwise_length`,
  `Note.prefixesIn_nodup`), their notes as the notes of a selection
  (`Note.exists_selection_prefixIn`).
- The all-notes candidate (`Note.ofNotes_prefixIn_length_eq_allNotes`).
- The spend counts of a selection of an attempt with one source value pool
  (`Selection.counts_eq_update_of_single`).
- The test that every listed change mode breaks the limits with given spend counts
  (`SearchContext.BreaksAllAt`) and with a count in one value pool as its case
  (`SearchContext.BreaksAll`) and the bound on the size (`SearchContext.sizeBound`) with its
  theorems (`SearchContext.sizeBound_le`, `SearchContext.not_breaksAll_of_lt_sizeBound`,
  `SearchContext.breaksAll_sizeBound_of_lt`, `SearchContext.breaksAll_of_sizeBound_lt`,
  `SearchContext.sizeBound_eq_self_iff`).
- The bounds and the sequences by age and by value (`SearchContext.ageBound`,
  `SearchContext.valueBound`, `SearchContext.ageSequence`, `SearchContext.valueSequence`).
- The candidates of an attempt with one source value pool (`SearchContext.oneSourceCandidates`) and
  the search within it, for its source value pool (`SearchContext.oneSourceSearch`), with the
  equations of the candidates (`SearchContext.oneSourceCandidates_of_accumulate`,
  `SearchContext.oneSourceCandidates_of_preferFewest`).
- The membership of a candidate (`SearchContext.mem_oneSourceCandidates_iff`,
  `SearchContext.prefixIn_mem_oneSourceCandidates_of_le`).
- No candidate twice in a sequence (`SearchContext.nodup_ageSequence_valueSequence`).

### [`InputSelection/OneSourceSound.lean`](InputSelection/OneSourceSound.lean)

- For lists that agree with the view and an attempt of the list with one source value pool:
  - The note lists of the attempt of the view (`SearchContext.eligibleByValue_eq_view`,
    `SearchContext.eligibleByAge_eq_view`) and their lengths
    (`SearchContext.length_eligibleByValue_of_mem_attempts`,
    `SearchContext.length_eligibleByAge_of_mem_attempts`).
  - Each candidate of the list as a selection of eligible notes of the attempt
    (`SearchContext.selection_of_prefixIn`, `SearchContext.selection_of_mem_oneSourceCandidates`)
    with input totals that sum to at most `MAX_MONEY` when the lists pass the test of the range
    (`SearchContext.sumClasses_le_of_mem_oneSourceCandidates`).
  - The candidates by value as the most valuable notes of the arrangement
    `WalletView.attemptByValue` and the candidates by age as the first notes by age
    (`SearchContext.prefixIn_eligibleByValue_eq_mostValuable`,
    `SearchContext.prefixIn_eligibleByAge_eq_byAge`).
  - When the cap is at least the number of eligible notes of the attempt, the candidate with that
    number of first notes of each of the two lists as the all-notes candidate
    (`SearchContext.ofNotes_prefixIn_lists_eq_allNotes`).
  - Under a valid size estimate (`LayoutContext.ValidEstimate`), no selection with more notes than
    the bound within the limits in a listed change mode
    (`SearchContext.not_withinLimits_of_sizeBound_lt`).
  - Soundness: a result is sound (`SearchContext.ResultSound`), and its notes lie in the source
    value pool (`SearchContext.oneSourceSearch_result_sound`).

### [`InputSelection/OneSourceComplete.lean`](InputSelection/OneSourceComplete.lean)

- The witness, completeness and the fewest notes are under a valid size estimate
  (`LayoutContext.ValidEstimate`), for lists that agree with the view and pass the test of the range
  and an attempt of the list with one source value pool.
- The witness of completeness (`SearchContext.witness_of_sufficient`).
- Completeness of the search within an attempt with one source value pool
  (`SearchContext.oneSourceSearch_result_or_error`) and its form without an error
  (`SearchContext.oneSourceSearch_result_of_calls`).
- When a candidate of the list is within the limits and admissible in a listed change mode, the
  search returns a result or ends with an error, and the error can come from the evaluation of that
  candidate itself (`SearchContext.oneSourceSearch_ne_noResult_of_mem`).
- The search without a result:
  - The wallet evaluates every candidate, every positive count up to the bound by value and, under
    `accumulate`, every positive count up to the bound by age
    (`SearchContext.oneSourceSearch_noResult`, `SearchContext.oneSourceSearch_noResult_sizes`).
  - The all-notes candidate in the sequence by value
    (`SearchContext.exists_allNotes_mem_valueSequence_iff`), and its evaluation
    (`SearchContext.oneSourceSearch_noResult_allNotes`), also when it is within the limits in a
    listed change mode (`SearchContext.oneSourceSearch_noResult_allNotes_of_withinLimits`).
- The fewest notes under `preferFewest`: a result holds no more notes than any non-empty selection
  of eligible notes of the attempt that is sufficient and within the limits in a change mode with
  one change output (`SearchContext.oneSourceSearch_fewest`).

### [`InputSelection/EarlierChoices.lean`](InputSelection/EarlierChoices.lean)

- The earlier value pools and the last value pool of an attempt (`Attempt.earlierPools`,
  `Attempt.lastPool?`, with `Attempt.members_eq_earlierPools_append`, `Attempt.source_of_lastPool?`,
  `Attempt.nodup_earlierPools`, `Attempt.mem_earlierPools_iff`).
- The choices of earlier counts of an attempt (`SearchContext.earlierChoices`) with their theorems:
  membership, order and no choice twice, for an attempt of the list and lists that agree with the
  view (`SearchContext.mem_earlierChoices_iff`, `SearchContext.pairwise_earlierChoices`,
  `SearchContext.nodup_earlierChoices`).
- The test that leaves out a choice, `SearchContext.BreaksAllAt` of the module `OneSourceAttempt`
  for the earlier counts and one note of the last value pool (`SearchContext.ChoiceLeftOut`), and
  the kept choices (`SearchContext.keptChoices`, `SearchContext.mem_keptChoices_iff`).
- The safety of the test under a size estimate that does not fall as the numbers grow
  (`SearchContext.not_withinLimits_of_choiceLeftOut`).

### [`InputSelection/AttemptSequence.lean`](InputSelection/AttemptSequence.lean)

- A search without a result that keeps the records (`AttemptRun.start`, `AttemptRun.start_andThen`,
  `AttemptRun.andThen_start`).
- The end of a search with an error when one is given (`AttemptRun.ofError?`, with its records
  `AttemptRun.andThen_ofError?_records`).
- A sequence of searches (`AttemptRun.seq`) with its value for no search, a first search, two lists
  and a sequence of sequences (`AttemptRun.foldl_andThen`, `AttemptRun.seq_nil`,
  `AttemptRun.seq_cons`, `AttemptRun.seq_append`, `AttemptRun.seq_map_seq`), its outcome
  (`AttemptRun.seq_outcome_eq_noResult_iff`, `AttemptRun.seq_eq_of_ne_noResult`,
  `AttemptRun.seq_result`, `AttemptRun.seq_error`) and its records (`AttemptRun.seq_records_eq_or`).

### [`InputSelection/AttemptSteps.lean`](InputSelection/AttemptSteps.lean)

- The steps of a search within an attempt (`AttemptStep`): an error of a search for a least count,
  or a list of candidates.
- The candidates of a list of steps up to the first error and the first error
  (`AttemptStep.candidatesOf`, `AttemptStep.firstError?`) with their theorems
  (`AttemptStep.firstError?_eq_none_iff`, `AttemptStep.firstError?_eq_some_iff`,
  `AttemptStep.candidatesOf_append_of_none`, `AttemptStep.candidatesOf_append_error`,
  `AttemptStep.exists_of_mem_candidatesOf`, `AttemptStep.mem_candidatesOf_of_none`,
  `AttemptStep.firstError?_append`, `AttemptStep.exists_of_firstError?_map_eq_some`).
- The run of a step (`SearchContext.runStep`).
- The sequence of the runs of a list of steps as the run over its candidates followed by its first
  error (`SearchContext.seq_map_runStep`), with its outcome, which does not depend on the records
  before it (`SearchContext.seq_map_runStep_outcome_eq`), its record of a kind
  (`SearchContext.seq_map_runStep_record`) and its outcomes
  (`SearchContext.seq_map_runStep_outcome_eq_result_iff`,
  `SearchContext.seq_map_runStep_outcome_eq_noResult_iff`,
  `SearchContext.seq_map_runStep_outcome_eq_error_iff`).

### [`InputSelection/SeveralSourceAttempt.lean`](InputSelection/SeveralSourceAttempt.lean)

- The notes of every note of the lists by value (`SearchLists.allByValueNotes`,
  `SearchLists.allByValueNotes_of_source`).
- The families of a choice under each note selection (`SearchContext.familyOrders`,
  `SearchContext.familyOrders_of_accumulate`, `SearchContext.familyOrders_of_preferFewest`,
  `SearchContext.byValue_mem_familyOrders`), the steps of a choice and the search within it
  (`SearchContext.choiceSteps`, `SearchContext.choiceSearch`).
- The condition for the all-notes candidate (`SearchContext.AllNotesFit`), its step and its search
  (`SearchContext.allNotesStep`, `SearchContext.allNotesSearch`,
  `SearchContext.allNotesStep_of_fit`, `SearchContext.allNotesStep_of_not_fit`).
- The steps, the candidates and the search within an attempt with several source value pools
  (`SearchContext.severalSourceSteps`, `SearchContext.severalSourceCandidates`,
  `SearchContext.severalSourceSearch`) with their equations
  (`SearchContext.severalSourceSearch_eq_seq`, `SearchContext.severalSourceSearch_eq`,
  `SearchContext.familyStep_mem_severalSourceSteps`,
  `SearchContext.allNotesStep_mem_severalSourceSteps`).
- The pairs of a kept choice and a family order (`SearchContext.familyPairs`,
  `SearchContext.severalSourceSteps_eq_familyPairs`).
- The search within any attempt, its steps and its candidates (`SearchContext.attemptSearch`,
  `SearchContext.attemptSteps`, `SearchContext.attemptCandidates`) in each case of the source value
  pools (`SearchContext.attemptSearch_cases`), as the sequence of the runs of its steps and as the
  run over its candidates followed by the first error of its steps
  (`SearchContext.attemptSearch_eq_seq`, `SearchContext.attemptSearch_eq`).

### [`InputSelection/SeveralSourceSound.lean`](InputSelection/SeveralSourceSound.lean)

- The members and the all-notes candidate from the note lists of the attempt as selections with the
  source value pools of the attempt (`SearchContext.exists_selection_memberNotes`,
  `SearchContext.sources_memberNotes`, `SearchContext.exists_selection_allByValueNotes`,
  `SearchContext.sources_allByValueNotes`, `SearchContext.selection_of_sources_eq`).
- Each candidate of the search as a selection with a note in each source value pool
  (`SearchContext.selection_of_mem_severalSourceCandidates`).
- Each candidate without a note as a selection of an attempt without a source value pool
  (`SearchContext.selection_of_mem_candidatesWithoutNotes`), and as its only selection
  (`SearchContext.notes_eq_nil_of_no_source`,
  `SearchContext.candidatesWithoutNotes_of_mem_attempts`).
- Soundness (`SearchContext.severalSourceSearch_result_sound`,
  `SearchContext.attemptSearch_result_sound`).
- The search within any attempt: its outcome does not depend on the records before it
  (`SearchContext.attemptSearch_outcome_eq`), its record of a kind
  (`SearchContext.severalSourceSearch_record`, `SearchContext.attemptSearch_record`), and its
  result, error and no result (`SearchContext.attemptSearch_outcome_eq_result_iff`,
  `SearchContext.attemptSearch_outcome_eq_error_iff`,
  `SearchContext.attemptSearch_outcome_eq_noResult_iff`).
- The end of the search at an error of a family, as a statement about the value of the search
  (`SearchContext.severalSourceSearch_of_familyError`) and with the pair of a choice and a family
  that returned the error, or the evaluation that ended with it
  (`SearchContext.severalSourceSearch_error_cases`).

### [`InputSelection/SeveralSourceComplete.lean`](InputSelection/SeveralSourceComplete.lean)

- The search without a result (`SearchContext.severalSourceSearch_noResult`), the condition for the
  all-notes candidate in the view (`SearchContext.allNotesFit_iff`), the all-notes candidate from
  the note lists of the attempt (`SearchContext.ofNotes_allByValueNotes`) and its evaluation
  (`SearchContext.severalSourceSearch_noResult_allNotes`).
- Completeness: the witness (`SearchContext.severalSourceSearch_witness_of_sufficient`), and a
  result or an error for an attempt with several source value pools and for any attempt
  (`SearchContext.severalSourceSearch_result_or_error`,
  `SearchContext.attemptSearch_result_or_error`).

### [`InputSelection/AttemptsSearch.lean`](InputSelection/AttemptsSearch.lean)

- The outcome of the search over the attempts (`SearchOutcome`, `SearchOutcome.ofAttempt`,
  `SearchOutcome.toAttemptOutcome`, with `SearchOutcome.toAttemptOutcome_ofAttempt`,
  `SearchOutcome.ofAttempt_eq_result_iff`, `SearchOutcome.ofAttempt_eq_error_iff`,
  `SearchOutcome.ofAttempt_eq_noResult_iff`), its records and its value (`AttemptRecord`,
  `SearchRun`, `SearchRun.afterRecords`).
- The outcome and the records of the search within an attempt with no record given
  (`SearchContext.attemptOutcome`, `SearchContext.attemptRecords`).
- The search over a list of attempts and the attempts that the wallet searches
  (`SearchContext.searchFrom`, `SearchContext.searchedFrom`); their value for each first attempt
  (`SearchContext.searchFrom_nil` and the lemmas after it) and for a list whose first attempts have
  no result (`SearchContext.searchFrom_append_of_noResult`,
  `SearchContext.searchedFrom_append_of_noResult`).
- The three outcomes (`SearchContext.searchFrom_outcome_cases`,
  `SearchContext.searchFrom_outcome_eq_result_iff`, `SearchContext.searchFrom_outcome_eq_error_iff`,
  `SearchContext.searchFrom_outcome_eq_noResult_iff`, `SearchContext.searchFrom_result`,
  `SearchContext.searchFrom_error`, `SearchContext.searchFrom_noResult`,
  `SearchContext.mem_of_mem_searchedFrom`).

### [`InputSelection/RequestSearch.lean`](InputSelection/RequestSearch.lean)

- The search of a request (`SearchContext.search`), which is the search over the list of its
  attempts, and the attempts that the wallet searches (`SearchContext.searched`).
- The last round of each group (`SearchContext.lastRounds`), as a round of the request, and all
  rounds for a request without a source class (`SearchContext.mem_rounds_of_mem_lastRounds`,
  `SearchContext.lastRounds_of_no_sources`).
- The attempts of the report (`SearchContext.reportAttempts`), which are those of the last rounds,
  as attempts of the list, all of them for a request without a source class
  (`SearchContext.mem_attempts_of_mem_reportAttempts`,
  `SearchContext.reportAttempts_of_no_sources`).
- The outcomes of the search of a request (`SearchContext.search_result`,
  `SearchContext.search_error`, `SearchContext.search_noResult`).

### [`InputSelection/SearchRecord.lean`](InputSelection/SearchRecord.lean)

- The record of a kind of the search over the attempts: the record of that kind of the first
  searched attempt whose search sets one, with that attempt (`SearchContext.searchFrom_record`,
  `SearchContext.attemptRecords_get_eq_some_iff`, `SearchContext.searchFrom_record_eq_some_iff`).
- The search over the attempts as the sequence of the searches within the attempts with the records
  carried through (`SearchContext.seq_map_attemptSearch`).
- The facts of a record of the search of a request (`SearchContext.search_record_facts`).
- A record of the search over the attempts of a request without a result, from an evaluated
  candidate of an attempt of the list for which a listed change mode sets one that the wallet keeps
  (`SearchContext.search_record_isSome_of_setsRecord`).

## The request and its report

### [`InputSelection/PotentialAttempts.lean`](InputSelection/PotentialAttempts.lean)

- Potential attempts, with source value pools and transparent input classes (`PotentialAttempt`),
  and their source summary (`PotentialAttempt.sourceSummary`), whose facts agree
  (`PotentialAttempt.factsAgree_sourceSummary`).
- The potential attempts of a request (`SearchContext.generalSourceSets`,
  `SearchContext.potentialAttempts`, with `SearchContext.mem_generalSourceSets_iff` and
  `SearchContext.mem_potentialAttempts_iff`), and those of a request without a source class
  (`SearchContext.potentialAttempts_of_no_sources`).
- The potential attempt of an attempt (`SearchContext.toPotential`,
  `SearchContext.mem_classes_toPotential_iff`), with the source summary of the attempt
  (`SearchContext.isSourceClass_of_mem_attempts`, `SearchContext.sourceSummary_toPotential`).
- Every attempt of the list as a potential attempt
  (`SearchContext.toPotential_mem_potentialAttempts`).

### [`InputSelection/TransparentChecks.lean`](InputSelection/TransparentChecks.lean)

- The checks of a request about transparent outputs and transparent sources, each with the condition
  under which it fails:
  - The relay dust threshold of each transparent output that the request fixes
    (`SearchContext.PayoutsAboveRelayDust`, `SearchContext.not_payoutsAboveRelayDust_iff`), coinbase
    outputs as the only sources of a request with a transparent output among the payouts or with the
    policy `requireTransparentChange` (`SearchContext.NotOnlyCoinbase`,
    `SearchContext.not_notOnlyCoinbase_iff`).
  - An ephemeral receiver with another transparent receiver (`SearchContext.EphemeralAlone`,
    `SearchContext.not_ephemeralAlone_iff`).

### [`InputSelection/RequestChecks.lean`](InputSelection/RequestChecks.lean)

- The checks of a request, the first two through the rule context of the kind `general`
  (`SearchContext.NoClosedPoolPayment`, `SearchContext.PaymentPoolsUsable`,
  `SearchContext.RequiredBundlesUsable`, `SearchContext.HasPotentialChangeMode`,
  `SearchContext.PassesChecks`, `SearchContext.passesChecks_iff`).
- The first value pool that fails each of the first three checks
  (`SearchContext.firstClosedPoolPayment?`, `SearchContext.firstPaymentNotUsable?` and
  `SearchContext.firstRequiredNotUsable?`, each with its conditions).
- The checks and the guarantees (`SearchContext.noClosedPoolPayment_iff`,
  `SearchContext.paymentPoolsUsable_iff`, `SearchContext.hasPotentialChangeMode_of_mem_attempts`,
  `SearchContext.not_hasPotentialChangeMode_of_no_source`,
  `SearchContext.passesChecks_of_mem_attempts`, `SearchContext.ruleGuarantees_of_passesChecks`).
- The checks with another dust action (`SearchContext.passesChecks_withDustAction`).

### [`InputSelection/RequestCheckOrder.lean`](InputSelection/RequestCheckOrder.lean)

- The errors of a request (`RequestError`), with that of a selection of an all-funds request that is
  too large (`RequestError.selectionTooLarge`).
- The error of one check (`RequestError.unless`, `RequestError.unless_eq_none_iff`,
  `RequestError.unless_eq_some_iff`).
- The error of the first failed check in the order of the wallet (`SearchContext.checkError?`):
  - None exactly when the checks pass (`SearchContext.checkError?_eq_none_iff`,
    `SearchContext.checkError?_of_passesChecks`).
  - An error exactly when its check fails and the checks before it pass
    (`SearchContext.checkError?_eq_some_iff`).
  - One theorem for the error of each check (`SearchContext.checkError?_eq_closedPoolPayment_iff`,
    `SearchContext.checkError?_eq_paymentPoolNotUsable_iff`,
    `SearchContext.checkError?_eq_requiredBundleNotUsable_iff`,
    `SearchContext.checkError?_eq_payoutBelowRelayDust_iff`,
    `SearchContext.checkError?_eq_onlyCoinbaseSources_iff`,
    `SearchContext.checkError?_eq_ephemeralWithOtherReceiver_iff`,
    `SearchContext.checkError?_eq_noPotentialChangeMode_iff`).

### [`InputSelection/Request.lean`](InputSelection/Request.lean)

The function for a request (`SearchContext.runRequest`), its value in each case
(`SearchContext.runRequest_of_checkError?_eq_some`,
`SearchContext.runRequest_of_passesRange_eq_false`, `SearchContext.runRequest_of_passesRange`), and
the conditions for a value of the search and for each error of a request
(`SearchContext.runRequest_eq_ok_iff`, `SearchContext.runRequest_eq_error_iff`).

### [`InputSelection/RequestSound.lean`](InputSelection/RequestSound.lean)

- Soundness of the function for a request, for lists that agree with the view
  (`SearchContext.runRequest_result_sound`).
- Under the guarantees and for such lists, its form in the terms of the closure states
  (`SearchContext.runRequest_result_closureRules`), and no bundle in the layout of a result in a
  value pool that is not usable or not active
  (`SearchContext.runRequest_result_noBundle_of_notUsable`,
  `SearchContext.runRequest_result_noBundle_of_notActive`).
- For lists that agree with the view, the candidates of the search within an attempt of the list
  (`SearchContext.selection_of_mem_attemptCandidates`), and, when the lists also pass the test of
  the range, the bound on their input totals
  (`SearchContext.sumClasses_le_of_mem_attemptCandidates`).
- The evaluation of the candidate of a result passes in the change mode of the result, with its
  balance (`SearchContext.runRequest_result_candidateOutcome`).
- Under the guarantees, the facts of the closure states (`SearchContext.ClosureRuleFacts`) hold for
  every call of the balance function that returns a balance for a candidate whose spend counts and
  input totals agree and whose source value pools are usable
  (`SearchContext.closureRuleFacts_of_balanceCall`), and for every sound proposal of an attempt of
  the list (`SearchContext.ProposalSound.closureRules`).
- Under the guarantees and when the required bundles are usable, the layout has no bundle in a value
  pool that is not usable, for every candidate with usable source value pools for which rule V3
  holds (`SearchContext.noBundle_of_ruleV3`), and for every sound proposal of an attempt of the list
  (`SearchContext.ProposalSound.noBundle_of_notUsable`).
- The theorems for a result follow from those for a sound proposal.

### [`InputSelection/RequestErrors.lean`](InputSelection/RequestErrors.lean)

- The errors of the function for a request:
  - The members of the families of an attempt of the list
    (`SearchContext.sumClasses_memberNotes_le_of_mem_attempts`).
  - A call of the wallet that returns the error of the fee rule (`SearchContext.FeeErrorCall`).
  - An error of the search within an attempt and of the function for a request
    (`SearchContext.feeErrorCall_of_evaluation`, `SearchContext.feeErrorCall_of_familyLeastCounts`,
    `SearchContext.attemptSearch_error`, `SearchContext.runRequest_error`).
  - The converse (`SearchContext.FeeErrorCall.attemptSearch_outcome`,
    `SearchContext.feeErrorCall_iff`).
  - The candidate of such a call (`SearchContext.FeeErrorCall.exists_candidate`).

### [`InputSelection/RequestComplete.lean`](InputSelection/RequestComplete.lean)

- Completeness of the function for a request, with the checks of the request as a hypothesis
  (`SearchContext.runRequest_ne_noResult`), and for a set of transparent outputs alone
  (`SearchContext.runRequest_ne_noResult_of_outputsAlone`).
- The spend counts at the caps of an attempt (`SearchContext.capCounts`,
  `SearchContext.capCounts_of_source`, `SearchContext.capCounts_of_not_source`).
- The checked mode fee at the caps (`SearchContext.FeeAtCaps`, `SearchContext.feeAtCaps_of_forall`,
  `SearchContext.modeFeeUnder_le_of_feeAtCaps`).
- The spend counts of the calls of the wallet
  (`SearchContext.counts_le_capCounts_of_passesLimitTest`,
  `SearchContext.counts_memberNotes_le_capCounts`).
- No call that returns the error of the fee rule (`SearchContext.not_feeErrorCall`), and
  completeness without an error (`SearchContext.runRequest_result_of_searched`,
  `SearchContext.runRequest_result_of_not_feeErrorCall`, `SearchContext.runRequest_result`).
- The preference of the order (`SearchContext.search_noResult_of_not_rel`,
  `SearchContext.search_result_preferredLocks`, `SearchContext.search_result_paymentPool`,
  `SearchContext.search_result_fewerSources`, `SearchContext.search_result_earlierOutputs`).

### [`InputSelection/ReportPairs.lean`](InputSelection/ReportPairs.lean)

- The listed change modes that are not splits (`SearchContext.baseModes`,
  `SearchContext.mem_baseModes_iff`).
- The pairs of a list of attempts and the pairs of the all-notes calls (`SearchContext.pairsFrom`,
  `SearchContext.allNotesPairs`) with their membership (`SearchContext.mem_pairsFrom_iff`,
  `SearchContext.mem_allNotesPairs_iff`), their order (`SearchContext.pairsFrom_cons`,
  `SearchContext.pairsFrom_append`, `SearchContext.allNotesPairs_eq_of_reportAttempts_eq`) and the
  condition for no pair (`SearchContext.allNotesPairs_eq_nil_iff`, and under the guarantees
  `SearchContext.allNotesPairs_eq_nil_iff_of_guarantees`).

### [`InputSelection/ReportCalls.lean`](InputSelection/ReportCalls.lean)

- The entry of an all-notes call (`AllNotesEntry`, `AllNotesEntry.pair`), its result as a result of
  a call of the balance function (`AllNotesEntry.call`, `AllNotesEntry.call_ne_ends`), the entry of
  a call (`AllNotesEntry.ofCall`, `AllNotesEntry.ofCall_eq_error_iff`,
  `AllNotesEntry.ofCall_eq_ok_iff`).
- The entry of a pair (`SearchContext.allNotesEntry`, `SearchContext.allNotesEntry_of_eq_some`,
  `SearchContext.allNotesEntry_of_eq_none`, `SearchContext.allNotesEntry_eq_error_iff`,
  `SearchContext.allNotesEntry_eq_ok_iff`, `SearchContext.allNotesEntry_isOk_iff`).
- The all-notes call for an attempt and a change mode (`SearchContext.allNotesCall`) with its value
  in each case (`SearchContext.allNotesCall_of_eq_some`, `SearchContext.allNotesCall_of_eq_none`).
- For lists that pass the test of the range, the numbers of the all-notes candidate of every attempt
  of the list (`SearchContext.allNotesCandidate?_isSome_of_mem_attempts`).
- For lists that agree with the view and pass the test of the range, the all-notes candidate of the
  view and the call for it (`SearchContext.allNotesCandidate?_of_mem_attempts`,
  `SearchContext.allNotesCall_of_mem_attempts`), with the error of the fee rule as the only error
  that ends such a call (`SearchContext.eq_feeUnavailable_of_allNotesCall_eq_ends`).
- The all-notes calls that the wallet makes (`SearchContext.allNotesCalls`): the error of the first
  call that ends the search (`SearchContext.allNotesCalls_eq_error_iff`), or the entries of the
  pairs in order (`SearchContext.allNotesCalls_eq_ok_iff`).

### [`InputSelection/FailureReasons.lean`](InputSelection/FailureReasons.lean)

- The reasons of a failure (`FailureReason`).
- The spend counts with one spend in each source class of a potential attempt
  (`PotentialAttempt.oneSpendCounts`).
- For one entry: the condition that it covers the payouts (`AllNotesEntry.CoversPayouts`,
  `AllNotesEntry.not_coversPayouts_of_error`), its surplus for the reason "the surplus has no
  destination" (`AllNotesEntry.refusedSurplus?`, `AllNotesEntry.refusedSurplus?_eq_some_iff`,
  `AllNotesEntry.refusedSurplus?_eq_none_iff`), its value pool for the reason "closed value pool"
  (`AllNotesEntry.closedPool?`, `AllNotesEntry.closedPool?_eq_some_iff`), its values for the reason
  "insufficient funds" (`AllNotesEntry.shortfall?`, `AllNotesEntry.shortfall?_eq_some_iff`,
  `AllNotesEntry.exists_result_eq_valueTooLow`,
  `AllNotesEntry.not_coversPayouts_of_shortfall?_isSome`,
  `AllNotesEntry.result_ne_closedPoolDeposit_of_shortfall?_isSome`) and its rank
  (`AllNotesEntry.rank`, `AllNotesEntry.rank_of_present`, `AllNotesEntry.rank_of_absent`).

### [`InputSelection/FailureValues.lean`](InputSelection/FailureValues.lean)

- The values of each reason:
  - The layout of an entry and its limit for the reason "limit exceeded"
    (`SearchContext.entryLayout`, `SearchContext.entryBreak?`,
    `SearchContext.entryBreak?_eq_some_iff`, `SearchContext.entryBreak?_eq_none_iff`).
  - For a list of entries: the value of each reason (`SearchContext.limitExceeded?`,
    `AllNotesEntry.surplusHasNoDestination?`, `AllNotesEntry.closedValuePool?`,
    `AllNotesEntry.insufficientFunds?`) and its value in each case
    (`SearchContext.limitExceeded?_eq_some_iff`, `SearchContext.limitExceeded?_eq_none_iff`,
    `AllNotesEntry.surplusHasNoDestination?_eq_some_iff`,
    `AllNotesEntry.surplusHasNoDestination?_eq_none_iff`,
    `AllNotesEntry.closedValuePool?_eq_some_iff`, `AllNotesEntry.closedValuePool?_eq_none_iff`,
    `AllNotesEntry.insufficientFunds?_eq_some_iff`, `AllNotesEntry.insufficientFunds?_eq_none_iff`).
  - The case without a pair:
    - Whether the wallet knows the size of an input of a class (`SearchContext.knowsSize`).
    - The value of a potential attempt and a change mode, the values, and the required amount
      (`SearchContext.potentialValue?`, `SearchContext.potentialValues`,
      `SearchContext.noPairRequired?`, `SearchContext.potentialValue?_eq_some_iff`,
      `SearchContext.mem_potentialValues_iff`, `SearchContext.noPairRequired?_eq_some_iff`,
      `SearchContext.noPairRequired?_eq_none_iff`).

### [`InputSelection/ReasonChoice.lean`](InputSelection/ReasonChoice.lean)

- The reason "insufficient funds" for a list of entries (`SearchContext.fundsReason?`,
  `SearchContext.fundsReason?_of_ne_nil`, `SearchContext.exists_of_fundsReason?_eq_some`).
- The choice of the reason (`SearchContext.chooseReason`, `SearchContext.chooseReason_eq_some_iff`).
- The condition of each value of the choice:
  - "limit exceeded" (`SearchContext.chooseReason_eq_limitExceeded_iff`).
  - "the surplus has no destination" (`SearchContext.chooseReason_eq_surplusHasNoDestination_iff`).
  - "closed value pool" (`SearchContext.chooseReason_eq_closedValuePool_iff`).
  - "insufficient funds" without and with entries (`SearchContext.chooseReason_nil`,
    `SearchContext.chooseReason_eq_insufficientFunds_iff`,
    `SearchContext.chooseReason_insufficientFunds_facts`).
  - No reason (`SearchContext.chooseReason_eq_none_iff`).
- The cases (`SearchContext.chooseReason_ne_changeWouldBeDust`, `SearchContext.chooseReason_cases`).

### [`InputSelection/FailureReport.lean`](InputSelection/FailureReport.lean)

- The reason "change would be dust" of a record (`SearchContext.dustReason`), and the reason "the
  surplus has no destination" of one, with whether the change strategy lists a change mode with a
  change output for its attempt (`SearchContext.surplusReason`).
- The report of a search without a result (`SearchContext.failureReport`) with a record of the kind
  `RecordKind.withChange` (`SearchContext.failureReport_of_withChange_eq_some`), with a record of
  the kind `RecordKind.withoutChange` alone
  (`SearchContext.failureReport_of_withoutChange_eq_some`), and without a record
  (`SearchContext.failureReport_empty`, `SearchContext.failureReport_empty_eq_ok_iff`), with its
  cases (`SearchContext.failureReport_cases`, `SearchContext.failureReport_eq_error_iff`).
- The outcome of the function for a request with its report (`RequestOutcome`): the outcome
  `ProposalOutcome` for the reasons `FailureReason`.
- The outcome for a value of the search (`SearchContext.reportOutcome`) with its value in each case
  (`SearchContext.reportOutcome_of_result`, `SearchContext.reportOutcome_of_error`,
  `SearchContext.reportOutcome_of_noResult_of_ok`,
  `SearchContext.reportOutcome_of_noResult_of_error`, `SearchContext.reportOutcome_eq_result_iff`,
  `SearchContext.reportOutcome_eq_error_iff`, `SearchContext.reportOutcome_eq_failure_iff`).
- The function for a request with its report (`SearchContext.runRequestReport`) with each of its
  values (`SearchContext.runRequestReport_eq_error_iff`, `SearchContext.runRequestReport_eq_ok_iff`,
  `SearchContext.runRequestReport_eq_result_iff`,
  `SearchContext.runRequestReport_eq_searchError_iff`,
  `SearchContext.runRequestReport_eq_failure_iff`).

### [`InputSelection/ReportEntries.lean`](InputSelection/ReportEntries.lean)

- The facts of the entries of the all-notes calls:
  - The attempt of an entry as an attempt of the report
    (`SearchContext.attempt_mem_reportAttempts_of_mem_allNotesCalls`).
  - The pair of an entry and the entry of a pair (`SearchContext.entry_pair_of_mem_allNotesCalls`,
    `SearchContext.exists_entry_of_mem_allNotesPairs`), the result of an entry as the call of the
    balance function for its candidate (`SearchContext.call_eq_balanceCall_of_mem_allNotesCalls`,
    `SearchContext.balanceCall_eq_ok_of_mem_allNotesCalls`,
    `SearchContext.balanceCall_eq_fails_of_mem_allNotesCalls`).
  - The transparent inputs of the candidate of every entry
    (`SearchContext.counts_transparent_of_mem_allNotesCalls`).
  - For lists that agree with the view and pass the test of the range, the candidate of an entry as
    the all-notes candidate of its attempt, its spend counts and the range of its input totals
    (`SearchContext.candidate_eq_of_mem_allNotesCalls`,
    `SearchContext.counts_pos_iff_of_mem_allNotesCalls`,
    `SearchContext.sumClasses_le_of_mem_allNotesCalls`), and its four results
    (`SearchContext.result_cases_of_mem_allNotesCalls`).
  - The amounts of an entry with the error `valueTooLow`
    (`SearchContext.valueTooLow_facts_of_mem_allNotesCalls`).
  - The entries of a reported reason other than "change would be dust" and "the surplus has no
    destination" (`SearchContext.exists_entries_of_runRequestReport_eq_failure`).

### [`InputSelection/RecordFacts.lean`](InputSelection/RecordFacts.lean)

- The facts of a record of a kind of the search (`SearchContext.RecordFacts`,
  `SearchContext.record_facts_of_runRequest`).
- The change modes after that of a record of the kind `RecordKind.withoutChange`
  (`SearchContext.record_laterModes_of_runRequest`).
- The facts of the reason "the surplus has no destination", from a record or from an entry of the
  all-notes calls (`SearchContext.EntrySurplusFacts`,
  `SearchContext.runRequestReport_surplusHasNoDestination_facts`), with a change mode with a change
  output in the list for an entry (`SearchContext.EntrySurplusFacts.listsChangeOutput`), in each of
  which rule V0 or rule V2 fails (`SearchContext.EntrySurplusFacts.not_ruleV0_or_not_ruleV2`).
- The record and its list, the change mode without a change output alone, for a report whose list
  has no change output (`SearchContext.runRequestReport_not_listed_facts`).

### [`InputSelection/ReportLimit.lean`](InputSelection/ReportLimit.lean)

- The all-notes candidate within the limits after no result, as a candidate that the wallet
  evaluated without a passing change mode, whose notes are a permutation of the eligible notes in
  each value pool (`SearchContext.allNotes_mem_runEvaluated_of_withinLimits`,
  `SearchContext.allNotes_perm_of_withinLimits`).
- The candidate of an entry within the limits as a candidate that the wallet evaluated
  (`SearchContext.candidate_evaluated_of_mem_allNotesCalls`).
- The facts of an entry that covers the payouts within the limits when the search has no result and
  no record (`SearchContext.noChangeOutput_of_entryLayout_withinLimits`).
- The report "limit exceeded" with the first entry that covers the payouts and breaks a limit, and
  the first limit that its layout breaks (`SearchContext.LimitReportFacts`,
  `SearchContext.runRequestReport_limitExceeded_facts`).
- The byte budget is never the limit of that report
  (`SearchContext.runRequestReport_limitExceeded_ne_transparentInputBytes`).

### [`InputSelection/ReportReasons.lean`](InputSelection/ReportReasons.lean)

- For lists that agree with the view and a valid size estimate, one of the reasons applies to the
  entries of a search without a result and without a record (`SearchContext.chooseReason_ne_none`),
  and the function for a request with its report never returns a failure with no reason
  (`SearchContext.runRequestReport_ne_failure_none`).
- For lists that agree with the view, the error of that function is the error of the fee rule, from
  the search or from the first all-notes call that ends the reporting
  (`SearchContext.runRequestReport_error_facts`).

### [`InputSelection/ReportFunds.lean`](InputSelection/ReportFunds.lean)

- Rule V0 with more notes in value pools that already hold a note (`ruleV0_ofNotes_update_append`,
  `ruleV0_ofNotes_append`) and for all eligible notes (`Selection.ruleV0_allNotes`).
- The exactness of an entry with the error `valueTooLow`
  (`SearchContext.not_ruleV0_of_valueTooLow`).
- The report "insufficient funds" with the entry that the wallet reads
  (`SearchContext.FundsReportFacts`, `SearchContext.runRequestReport_insufficientFunds_facts`).

### [`InputSelection/ReportClosed.lean`](InputSelection/ReportClosed.lean)

- Rule V2 at a value pool in the first stage of closure that receives the change, in a rule context
  with the mode fee under a fee rule. It fails for every selection with a note in each source value
  pool of the attempt when the payouts plus the mode fee of the candidate of all eligible notes are
  0 (`Selection.not_ruleV2At_of_outflow_eq_zero`).
- The facts of an entry with the error `closedPoolDeposit`, for lists that agree with the view and
  pass the test of the range (`SearchContext.ClosedEntryFacts`,
  `SearchContext.closedPoolDeposit_facts_of_mem_allNotesCalls`).
- The report "closed value pool", for lists that agree with the view and a valid size estimate
  (`SearchContext.ClosedReportFacts`, `SearchContext.runRequestReport_closedValuePool_facts`), and
  the minimum fee 0 of the fee rule under the guarantees
  (`SearchContext.minimumFee_eq_zero_of_closedValuePool`).

### [`InputSelection/ReportDust.lean`](InputSelection/ReportDust.lean)

- A request with the dust action `allowDustChange` (`SearchContext.runRequest_allowDustChange`).
- The facts of the record (`SearchContext.DustRecordFacts`,
  `SearchContext.dustRecord_facts_of_runRequest`).
- The report "change would be dust", about the attempt, the change mode and the candidate of the
  record (`SearchContext.DustReportFacts`,
  `SearchContext.runRequestReport_changeWouldBeDust_facts`).

### [`InputSelection/StrategyRequest.lean`](InputSelection/StrategyRequest.lean)

- The error of a request with a change strategy (`SearchContext.strategyError`,
  `SearchContext.strategyError_eq_iff`) and the error of its first check that fails
  (`SearchContext.checkErrorFor?`), with its value in each case
  (`SearchContext.checkErrorFor?_eq_none_iff`,
  `SearchContext.checkErrorFor?_eq_noChangeOutputForMemo_iff`,
  `SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`,
  `SearchContext.checkErrorFor?_eq_some_iff_of_ne`, `SearchContext.checkErrorFor?_of_not_hasMemo`,
  `SearchContext.checkError?_ne_noChangeOutputForMemo`) and the meaning of the error of the change
  memo (`SearchContext.changePool_eq_none_of_noChangeOutputForMemo`).
- The check of the change modes without a change memo, which passes exactly when the request has a
  potential attempt (`SearchContext.hasPotentialChangeMode_withStrategy_iff`), and with one and the
  policy `requireTransparentChange`, which always fails
  (`SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange`).
- The functions for a request with a change strategy: the function for a request
  (`SearchContext.runRequestFor`, `SearchContext.runRequestFor_eq_ok_iff`,
  `SearchContext.runRequestFor_eq_error_iff`), its report (`SearchContext.runRequestReportFor`,
  `SearchContext.runRequestReportFor_eq`) and its proposal (`SearchContext.proposeRequestFor`,
  `SearchContext.proposeRequestFor_eq`), which does not depend on the sweep plan with the policy
  `requireTransparentChange` (`SearchContext.proposeRequestFor_of_requireTransparentChange`).

### [`InputSelection/StrategyReport.lean`](InputSelection/StrategyReport.lean)

- Whether the list of a change strategy of the wallet has a change mode with a change output: when
  its change outputs are not empty (`ChangeStrategy.listsChangeOutput_modes_iff`), and, for a list
  that has the change mode without a change output, when that change mode has a successor
  (`ChangeStrategy.listsChangeOutput_modes_iff_successor`).
- The reason "the surplus has no destination" with the policy `shieldChange` for a request without
  shielded change, whose list has no change output
  (`SearchContext.runRequestReport_not_listed_of_shieldChange`).

## The proposal

### [`InputSelection/FreeOutputs.lean`](InputSelection/FreeOutputs.lean)

- The transparent outputs that can be free inputs:
  - The free outputs of a class (`SearchContext.freeOutputsIn`,
    `SearchContext.mem_freeOutputsIn_iff`): its uneconomic outputs at the address of a transparent
    input of the unswept proposal, which are spendable outputs of the view when the lists hold
    outputs of the view (`SearchContext.mem_view_of_mem_freeOutputsIn`).
  - A further transparent input of a proposal with first free outputs is a free output of its class
    (`SearchContext.mem_freeOutputsIn_of_mem_furtherOutputs`).
  - For lists that agree with the view, no two of them have the same outpoint, and none has the
    outpoint of an output of the view worth more than its floor
    (`SearchContext.outpoints_nodup_append_freeOutputs_of_sublist`), such as an output of the
    attempt (`SearchContext.outpoints_nodup_append_freeOutputs`).
  - A proposal with first free outputs spends from the addresses of the attempt
    (`SearchContext.sameAddresses_of_extendsOutputs`).
  - Each free transparent input has the kind and the size of an input of the attempt
    (`SearchContext.exists_classSize_eq_of_mem_furtherOutputs`), and a first coinbase input is at
    the address of one that is no coinbase output
    (`SearchContext.exists_not_coinbase_of_first_coinbase`).
  - A free transparent input occurs only for an attempt of the kind `general`
    (`SearchContext.kind_eq_general_of_furtherOutputs_ne_nil`).

### [`InputSelection/ProposalFacts.lean`](InputSelection/ProposalFacts.lean)

- The facts of a sound proposal that follow from the structure alone:
  - A sound proposal from a call that returns a balance
    (`SearchContext.ProposalSound.of_balanceCall`).
  - Rule V1 (`SearchContext.ruleV1Result?_of_balanceCall`, `SearchContext.ProposalSound.ruleV1`),
    the values of the change outputs without a change memo
    (`SearchContext.ProposalSound.changeValues_pos`), the least values of a split
    (`SearchContext.ProposalSound.leastValues`), and the facts of the fee (`SearchContext.FeeFacts`,
    `SearchContext.feeFacts_of_balanceCall`, `SearchContext.ProposalSound.fee`).
  - The policy dust threshold as a lower bound on the change outputs of a split, when every change
    mode of the list satisfies the condition for listing and the dust action is not
    `allowDustChange` (`SearchContext.ProposalSound.dustThreshold_le_of_listable`).
  - A note in each source value pool of the attempt (`SearchContext.ProposalSound.notes_ne_nil`).

### [`InputSelection/Proposal.lean`](InputSelection/Proposal.lean)

A proposal (`Proposal`): an attempt, the notes of a candidate in each value pool, a change mode and
a balance, with its candidate (`Proposal.candidate`) and its decidable equality.

### [`InputSelection/ProposalOutcome.lean`](InputSelection/ProposalOutcome.lean)

- The outcome of a function that looks for a proposal, for any type of reasons for which there is
  none (`ProposalOutcome`), with its decidable equality.
- The outcome with a function applied to its proposal (`ProposalOutcome.mapResult`), also for the
  value of a function for a request, which can be an error of the request
  (`ProposalOutcome.mapResultOk`), with the condition for each value
  (`ProposalOutcome.mapResultOk_eq_error_iff`, `ProposalOutcome.mapResultOk_eq_result_iff`,
  `ProposalOutcome.mapResultOk_eq_failure_iff`, `ProposalOutcome.mapResultOk_eq_searchError_iff`).

### [`InputSelection/ListWithSplits.lean`](InputSelection/ListWithSplits.lean)

- Lists with splits (`ListWithSplits`):
  - The order of the splits (`ChangeMode.StepsDown`, `SplitsDescend`).
  - A list without a split is a list with splits for itself (`listWithSplits_self`,
    `SearchContext.listWithSplits_changeModes`).
  - The change modes of a list with splits that are not splits
    (`ListWithSplits.mem_base_of_not_isSplit`, `ListWithSplits.mem_of_mem_base`).
  - One change output in the same value pool after a split
    (`ListWithSplits.withoutSplit_mem_after`), and every change mode of a list with splits, without
    its split, as a change mode of the list without splits (`ListWithSplits.withoutSplit_mem_base`).
  - Rule V3 for a change mode of a list with splits for the list of an attempt, and a candidate with
    the source summary of the attempt (`SearchContext.ruleV3_of_mem_listWithSplits`).
  - For a size estimate that satisfies `LayoutContext.EstimateMonotone` and a split within the
    limits, the change mode without the split after it within the limits with a surplus at least
    that of the split (`SearchContext.withoutSplit_after_passesLimitTest`).
- A list with splits has no condition on the least values of a split, beyond that of a split itself.
- The condition for listing a split (`ChangeOutputs.Listable`) is a separate hypothesis of
  `SearchContext.ProposalSound.dustThreshold_le_of_listable`.
- A list with splits for a list that satisfies `BaseList` keeps the successors of that list
  (`ListWithSplits.successor_mem`).

### [`InputSelection/ChangeChoice.lean`](InputSelection/ChangeChoice.lean)

- The choice of the change mode for a candidate over a list of change modes
  (`SearchContext.chooseChangeMode`).
- The change modes that the wallet skips and goes past (`SearchContext.SkipsSplit`,
  `SearchContext.GoesPast`, `SearchContext.withoutSkipped`).
- A change mode whose call returns a balance or a failed test is not skipped, and one that passes
  both tests is not gone past (`SearchContext.not_skipsSplit_of_balanceCall_eq_ok`,
  `SearchContext.not_skipsSplit_of_balanceCall_eq_fails`,
  `SearchContext.not_goesPast_of_balanceCall_eq_ok`).
- The value of the choice for each first change mode (`SearchContext.chooseChangeMode_nil` and the
  lemmas after it).
- The choice as the evaluation over the change modes that the wallet does not skip
  (`SearchContext.chooseChangeMode_eq_evaluateFrom`) and as the evaluation over a list without a
  split (`SearchContext.chooseChangeMode_eq_evaluateFrom_of_not_isSplit`,
  `SearchContext.chooseChangeMode_changeModes`).
- The conditions of each outcome (`SearchContext.chooseChangeMode_eq_passes_iff`,
  `SearchContext.chooseChangeMode_eq_error_iff`,
  `SearchContext.chooseChangeMode_eq_noChangeMode_iff`).
- The facts of a change mode of a choice (`SearchContext.chooseChangeMode_passes_facts`).
- The order of preference for a change mode with two or more change outputs
  (`SearchContext.chooseChangeMode_passes_split`).

### [`InputSelection/UnsweptProposal.lean`](InputSelection/UnsweptProposal.lean)

- The change mode and the balance of the unswept proposal of a result, the proposal before the
  wallet adds further inputs to it (`SearchContext.unsweptProposal`,
  `SearchContext.unsweptProposal_none`, `SearchContext.unsweptProposal_some`).
- The choice for the candidate of a passing evaluation over a list with splits always returns a
  change mode (`SearchContext.chooseChangeMode_of_evaluate_passes`), and returns the change mode of
  the evaluation when the wallet goes past every split
  (`SearchContext.chooseChangeMode_eq_of_goesPast_splits`).
- The unswept proposal of a result always has a change mode when the wallet has no list or a list
  with splits for the list of the attempt (`SearchContext.runRequest_chooseChangeMode`,
  `SearchContext.runRequest_unsweptProposal_passes`), and has the change mode of the result over the
  list of the attempt (`SearchContext.runRequest_unsweptProposal_changeModes`).
- The unswept proposal for the reason "change would be dust"
  (`SearchContext.DustReportFacts.unsweptProposal_passes`).

### [`InputSelection/ProposalSound.lean`](InputSelection/ProposalSound.lean)

- For lists that agree with the view, the soundness of the unswept proposal of a result
  (`SearchContext.runRequest_unsweptProposal_sound`), and the facts of the fee for it
  (`SearchContext.runRequest_unsweptProposal_fee`).
- Under the guarantees and for such lists, the facts of the closure states
  (`SearchContext.runRequest_unsweptProposal_closureRules`), and no bundle in a value pool that is
  not usable (`SearchContext.runRequest_unsweptProposal_noBundle_of_notUsable`).

### [`InputSelection/DustNotes.lean`](InputSelection/DustNotes.lean)

- The dust notes of a value pool for the lock classes of an attempt, the notes of the most-valuable
  list for those lock classes worth more than 0 and at most the floor, as an instance of the notes
  of a most-valuable list that satisfy a predicate (`SearchLists.dustNotes`,
  `SearchLists.mem_dustNotes_iff`).
- Every dust note is worth more than 0 and at most the floor, and no dust note is an eligible note
  (`SearchLists.value_pos_of_mem_dustNotes`, `SearchLists.value_le_of_mem_dustNotes`,
  `SearchLists.not_mem_eligible_of_mem_dustNotes`).
- The dust notes depend only on the list of the attempt (`SearchLists.dustNotes_congr`).
- For the lists of a view, the dust notes are the first dust notes in the order by value of the
  notes of the lock classes, as many as the cap leaves after the eligible notes of the lock classes
  together, so a value pool has a dust note only when those lock classes together have fewer
  eligible notes than the cap (`WalletView.dustNotes_searchLists`,
  `WalletView.lt_cap_of_mem_dustNotes_searchLists`, `WalletView.dustNotes_sublist`).
- For lists that agree with the view for some sets of lock classes, the dust notes are those of the
  view (`WalletView.dustNotes_of_agreeOn`), every dust note is a dust note of the view with a lock
  class of the attempt, the dust notes have distinct positions and are in the order by value, among
  notes of equal value the preferred lock class first (`WalletView.mem_dust_of_mem_dustNotes`,
  `WalletView.distinctPositions_dustNotes`, `WalletView.ordered_dustNotes`).

### [`InputSelection/FurtherInputs.lean`](InputSelection/FurtherInputs.lean)

- The proposal of a candidate with further inputs, notes or transparent outputs:
  - The attempt of a proposal with further inputs (`Attempt.withSources`,
    `Attempt.withSources_self`, `Attempt.kind_withSources_of_ne`,
    `Attempt.kind_withSources_of_outputs_ne`, `Attempt.sources_withSources`), with its source
    summary for further transparent inputs (`Attempt.sourceSummary_withSources_append`).
  - The notes with further notes in one value pool (`Note.appendIn`, `NoteCounts.ofNotes_appendIn`),
    with the source value pools and the attempt for a value pool that has a note
    (`Candidate.sources_ofNotes_appendIn`, `Attempt.withSources_ofNotes_appendIn`).
  - The proposal (`Proposal.withNotes`; the structure `Proposal` is in `Proposal.lean`), and a
    proposal whose notes are the notes of the result followed by first notes of given lists
    (`Proposal.ExtendsNotes`).
  - The further notes of a proposal in one value pool (`Proposal.furtherNotes`,
    `Proposal.furtherNotes_eq_of_append`), and its further transparent inputs
    (`Proposal.furtherOutputs`, `Proposal.outputs_eq_append`).
  - A proposal whose transparent inputs are those of the result followed by first outputs of given
    lists (`Proposal.ExtendsOutputs`, `Proposal.ExtendsOutputs.outputs_prefix`,
    `Proposal.extendsOutputs_of_eq`).
  - A proposal that spends the inputs of the result and no other input (`Proposal.SameInputs`).

### [`InputSelection/ClassInputs.lean`](InputSelection/ClassInputs.lean)

- Some inputs of one input class, notes of a value pool or transparent outputs of a class
  (`ClassInputs`), with their input class, their number and the first of them (`ClassInputs.cls`,
  `ClassInputs.length`, `ClassInputs.take`, `ClassInputs.length_take_of_le`,
  `ClassInputs.cls_take`).
- The notes and the transparent outputs of a candidate after the wallet adds them
  (`ClassInputs.addNotes`, `ClassInputs.addOutputs`, `ClassInputs.addNotes_of_ne`).
- The spend counts of that candidate, when each output has the class of the inputs
  (`ClassInputs.OfClass`, `ClassInputs.OfClass.take`, `ClassInputs.counts_add`).

### [`InputSelection/FurtherTests.lean`](InputSelection/FurtherTests.lean)

- The tests of a candidate with further inputs:
  - The test of the range of a candidate (`Candidate.InRange`).
  - The balance of a call (`BalanceCall.balance?`, `BalanceCall.balance?_eq_some_iff`).
  - The lists of change modes for every kind and source summary (`SearchContext.modesFor`,
    `SearchContext.modesFor_none`, `SearchContext.modesFor_some`, `SearchContext.SplitsFor`,
    `SearchContext.getD_map_eq_modesFor`, `SearchContext.listWithSplits_modesFor`).
  - The test of the list for the attempt of a proposal (`SearchContext.ListsForSources`).
  - The tests of a candidate with further inputs and their balance
    (`SearchContext.PassesFurtherTests`, `SearchContext.PassesFurtherTests.inRange`,
    `SearchContext.furtherBalance?`, `SearchContext.furtherBalance?_eq_some_iff`).
  - A proposal that passes the tests (`SearchContext.TestedProposal`), whose first transparent
    inputs are those of the result, with its call of the balance function
    (`SearchContext.TestedProposal.balanceCall_eq`).
- It also holds the lists with splits of `splits?.map` (`SearchContext.listWithSplits_of_mem_map`).

### [`InputSelection/FurtherSound.lean`](InputSelection/FurtherSound.lean)

- The unswept proposal passes the tests of a candidate with further inputs
  (`SearchContext.furtherBalance?_of_proposalSound`,
  `SearchContext.testedProposal_of_proposalSound`).
- A sound proposal with further inputs from given lists (`SearchContext.FurtherInputsSound`), with
  the lists with splits of the unswept proposal and of the tests of the proposal, and further notes
  worth more than 0 in usable value pools; and its facts
  (`SearchContext.FurtherInputsSound.balance`, `.limitTest`, `.admissible`, `.conservation`,
  `.change_add_feePaid`, `.ruleV2`, `.ruleV1`, `.fee`, `.listed`, `.ruleV3_of_listed`, `.mem_extra`,
  `.mem_notes_or_mem_extra`, `.countsAgree`, `.sourcesUsable`, `.closureRules`,
  `.noBundle_of_notUsable`).
- The total value of the further inputs of a proposal (`Proposal.freeValue`), with the input totals
  of a proposal with further inputs and its inputs when that value is 0
  (`Proposal.ExtendsNotes.sumClasses_totals`,
  `Proposal.ExtendsNotes.sameInputs_of_freeValue_eq_zero`).
- The total value is at least the value of the further notes in one value pool
  (`Proposal.valueSum_furtherNotes_le_freeValue`).

### [`InputSelection/FreeInputCount.lean`](InputSelection/FreeInputCount.lean)

- The fee test (`AdmitsFee`), with the mode fee without free inputs as a mode fee that passes it
  (`AdmitsFee.refl`), and with a mode fee that passes it at most that mode fee (`AdmitsFee.le`) and
  equal to it (`AdmitsFee.eq`).
- Whether the mode fee with a number of further spends in an input class passes the fee test
  (`SearchContext.sameModeFee`, `SearchContext.sameModeFee_eq_true_iff`), and the greatest such
  number (`SearchContext.freeCount`) with its bound and its property (`SearchContext.freeCount_le`,
  `SearchContext.sameModeFee_freeCount_of_pos`).
- For numbers with an input of the class in the transaction, a number between two that pass also
  passes (`SearchContext.sameModeFee_of_between`), and from a number that passes on, the numbers
  that pass are those up to the greatest one (`SearchContext.sameModeFee_iff_le_freeCount`).

### [`InputSelection/FreeInputStep.lean`](InputSelection/FreeInputStep.lean)

- The free inputs of one input class:
  - The value pools in which the wallet looks for free inputs (`SearchContext.searchesFreeNotes`,
    `SearchContext.searchesFreeNotes_eq_true_iff`, `SearchContext.queried_of_searchesFreeNotes`),
    their dust notes (`SearchContext.dustIn`) and the list of the free inputs of each value pool
    (`SearchContext.freeNoteLists`, `SearchContext.freeNoteLists_of_searches`,
    `SearchContext.freeNoteLists_of_not_searches`, `SearchContext.mem_freeNoteLists`,
    `SearchContext.value_pos_of_mem_freeNoteLists`), whose notes are dust notes of the view
    (`SearchContext.mem_dust_of_mem_freeNoteLists`) and have other positions than eligible notes and
    than each other (`SearchContext.distinctPositions_append_take_freeNoteLists`).
  - The inputs of the steps of the procedure, in order (`SearchContext.stepInputs`).
  - A test of a new candidate (`CandidateTest`), and the test for a payment: the balance of a new
    candidate that passes the tests and pays at most the fee of the unswept proposal
    (`SearchContext.freeInputBalance?`, `SearchContext.freeInputBalance?_eq_some_iff`).
  - For any test, the search of one step (`SearchContext.keptSearch`, with
    `SearchContext.keptSearch_eq_some_iff` and `SearchContext.keptSearch_eq_none_iff`), and the step
    on a proposal (`SearchContext.freeInputStep`, `SearchContext.freeInputStep_of_some`,
    `SearchContext.freeInputStep_of_none`), which leaves the notes of every value pool of another
    input class unchanged (`SearchContext.freeInputStep_notes_of_ne`).

### [`InputSelection/FreeInputs.lean`](InputSelection/FreeInputs.lean)

- The procedure over the value pools and the transparent input classes, for any test of a new
  candidate (`SearchContext.addInputsBy`).
- The facts of a proposal in the procedure, with the change mode of the unswept proposal and a mode
  fee that passes the fee test (`SearchContext.KeepsModeAndFee`, `SearchContext.FreeInputsFold`,
  `SearchContext.freeInputsFold_init`), so at most that of the unswept proposal
  (`SearchContext.KeepsModeAndFee.modeFee_le`) and equal to it
  (`SearchContext.KeepsModeAndFee.modeFee_eq`).
- The mode fee of a new candidate of a step whose count passes the fee test
  (`SearchContext.admitsFee_trial`).
- The inputs of a step whose first ones extend those of the result (`SearchContext.TrialsExtend`),
  such as the dust notes of a value pool (`SearchContext.FreeInputsFold.trialsExtend_notes`) and the
  free outputs of a class (`SearchContext.FreeInputsFold.trialsExtend_outputs`,
  `SearchContext.extendsOutputs_append`), and the facts after the step of such inputs
  (`SearchContext.FreeInputsFold.freeInputStep`) and after the steps
  (`SearchContext.freeInputsFold_notes`, `SearchContext.freeInputsFold_outputs`,
  `SearchContext.addInputsBy_fold`).
- The proposal after the steps is the unswept proposal, or has more notes or more transparent inputs
  than the result (`SearchContext.addInputsBy_eq_or_lt`).
- For a payment, the procedure with the test of a payment (`SearchContext.addFreeInputs`,
  `SearchContext.addFreeInputs_fold`, `SearchContext.addFreeInputs_eq_or_lt`), the facts of the free
  inputs of a kept proposal (`SearchContext.FreeInputsKept`, `SearchContext.FreeInputsFold.kept`),
  and the tests that it passes (`SearchContext.FreeInputsFold.unswept_or_testedProposal`).

### [`InputSelection/FreeInputSound.lean`](InputSelection/FreeInputSound.lean)

- A sound proposal with free inputs (`SearchContext.FreeInputsSound`): a sound proposal with further
  inputs from the lists of free inputs, with the facts of the free inputs, and with the transparent
  inputs of the result followed by first free outputs of each class.
- Under the guarantees, every value pool with a note in its list of free inputs is usable, for an
  attempt of the list and a change mode for which rule V3 holds
  (`SearchContext.usable_of_mem_freeNoteLists_of_mem_attempts`).
- Under the guarantees and for lists that agree with the view, every free note is a dust note of the
  view (`SearchContext.FreeInputsSound.mem_dust`), the soundness of the proposal with free inputs of
  a result (`SearchContext.runRequest_addFreeInputs_sound`) and no bundle in a value pool that is
  not usable for it (`SearchContext.runRequest_addFreeInputs_noBundle_of_notUsable`), and, for lists
  with splits that satisfy `SearchContext.SplitsFor`, the proposal with free inputs exists and is
  sound (`SearchContext.runRequest_addFreeInputs_exists`).

### [`InputSelection/FreeInputFee.lean`](InputSelection/FreeInputFee.lean)

- The fee saved (`Proposal.feeSaved`).
- The bounds on the fee of the unswept proposal
  (`SearchContext.ProposalSound.modeFee_le_feePaid_le`).
- For a proposal with further inputs that has a balance in the change mode of the unswept proposal,
  and at most the mode fee of the unswept proposal:
  - Its surplus, that of the unswept proposal, plus the total value of the further inputs, plus the
    amount by which the mode fee falls (`SearchContext.surplus_of_furtherInputs`).
  - Rule V1 for it and for the unswept proposal (`SearchContext.ruleV1_pair_of_furtherInputs`), its
    fee, which is its mode fee or its mode fee plus its own surplus
    (`SearchContext.feePaid_eq_or_of_furtherInputs`), and its fee, which is its mode fee when it is
    at most the fee of the unswept proposal and the further inputs are worth more than 0
    (`SearchContext.feePaid_eq_modeFee_of_furtherInputs`).
- The proposal of a sweep can have another change mode or a higher mode fee, and these facts do not
  cover it then.
- For a sound proposal with free inputs, the input totals and the surplus
  (`SearchContext.FreeInputsSound.sumClasses_totals`, `SearchContext.FreeInputsSound.surplus_eq`),
  the proposal without a free input (`SearchContext.FreeInputsSound.eq_unswept_of_sameInputs`), also
  without a change output (`SearchContext.FreeInputsSound.eq_unswept_of_not_hasChangeOutput`), and
  the fee: at least the mode fee, exactly the mode fee with a free input, less than the fee of the
  unswept proposal exactly when the proposal has a free input and the unswept proposal pays more
  than the mode fee of the proposal, the surplus at least the policy dust threshold or above the cap
  when the unswept proposal pays more than its own mode fee, and the fee saved, which is the amount
  by which the mode fee falls, when the unswept proposal pays its mode fee and for a split
  (`SearchContext.FreeInputsSound.balanceCall_eq_ok`,
  `SearchContext.FreeInputsSound.modeFee_le_feePaid`,
  `SearchContext.FreeInputsSound.feePaid_eq_modeFee_of_not_sameInputs`,
  `SearchContext.FreeInputsSound.feePaid_lt_iff`,
  `SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_lt_feePaid`,
  `SearchContext.FreeInputsSound.feeSaved_eq_of_feePaid_eq`,
  `SearchContext.FreeInputsSound.feeSaved_eq_of_split`).
- The bound on the fee in the procedure: with the fee of the unswept proposal or the fee of the kept
  proposal as the bound, the search of a step is the same (`SearchContext.keptSearch_feeBound_eq`).

### [`InputSelection/FreeInputValue.lean`](InputSelection/FreeInputValue.lean)

- The change of a sound proposal with free inputs (`SearchContext.FreeInputsSound.change_sum`,
  `SearchContext.FreeInputsSound.change_one`, `SearchContext.FreeInputsSound.change_split`).
- The net value of a value pool with free inputs:
  - For one more note and the same fee paid, the net value of the value pool of the note and of
    every other value pool (`Candidate.netValue_addsNote_of_changePool_eq`,
    `Candidate.netValue_addsNote_of_changePool_ne`, `Candidate.netValue_addsNote_of_ne`).
  - The net value of each value pool of a sound proposal with free inputs, with the value of the
    free inputs and the fee saved in the value pool of the change
    (`SearchContext.FreeInputsSound.netValue`).

### [`InputSelection/SweepPlan.lean`](InputSelection/SweepPlan.lean)

- A sweep plan of a note-management policy (`SweepPlan`): the managed value pool, the greatest
  number of logical actions of its bundle, and the lists of notes that the policy admits, with the
  two failures of storage as two inputs.
- What must hold of the lists (`SweepPlan.ListsValid`, `SweepPlan.listsValid_iff`,
  `SweepPlan.ListsValid.of_mem_take`).
- The conditions of a sweep plan on the layout of a candidate (`SweepPlan.LayoutHolds`,
  `SweepPlan.layoutHolds_iff`).
- For layouts in one context, with the managed value pool as a source value pool in both or in
  neither, the two transactions have the same source classes (`SweepPlan.LayoutHolds.sameSources`),
  and every bundle outside the managed value pool is that of the unswept proposal
  (`SweepPlan.LayoutHolds.shielded_eq`). Also, every other value pool has the same number of change
  outputs as in the unswept proposal (`SweepPlan.LayoutHolds.changeCountIn_eq`), and the change
  outside the managed value pool (`SweepPlan.LayoutHolds.changePool_eq_some_iff`).
- With the conditions on the layout, the total logical actions and the mode fee of the candidate
  rise by at most the logical actions of the plan beyond those of the bundle of the managed value
  pool of the unswept proposal, and by at most the floor of the fee rule for each of them, and do
  not rise when that bundle has at least the logical actions of the plan
  (`SweepPlan.LayoutHolds.totalLogicalActions_le`, `SweepPlan.LayoutHolds.modeFeeUnder_le`).
- The condition on the amount above the mode fee (`TransactionBalance.ExcessAtMost`), a comparison
  of the two amounts above the mode fees as integers.

### [`InputSelection/SweepStep.lean`](InputSelection/SweepStep.lean)

- The procedure of a sweep:
  - The transparent part of the layout of a new candidate is that of the unswept proposal exactly
    when the change modes have the same sizes of transparent change outputs
    (`SearchContext.layout_transparent_appendIn_iff`).
  - The balance of a new candidate that the wallet keeps (`SearchContext.sweepBalance?`,
    `SearchContext.sweepBalance?_eq_some_iff`).
  - The count that the wallet keeps for one list (`SearchContext.sweepList?`,
    `SearchContext.sweepList?_eq_some_iff`, `SearchContext.sweepList?_eq_none_iff`).
  - The further notes that it keeps for a plan (`SearchContext.sweepLists?`,
    `SearchContext.sweepLists?_eq_some_iff`, `SearchContext.sweepLists?_eq_none_iff`,
    `SearchContext.exists_of_sweepLists?_eq_some`).
  - The proposal of a sweep (`SearchContext.sweep`, `SearchContext.sweep_of_some`,
    `SearchContext.sweep_of_none`), which is the unswept proposal, or has more notes in the managed
    value pool, has a change output, and passes the conditions on the layout and the two conditions
    on the fee (`SearchContext.sweep_eq_or_kept`, with the corollaries
    `SearchContext.sweep_eq_or_lt` and `SearchContext.sweep_eq_or_passes`).

### [`InputSelection/SweepSound.lean`](InputSelection/SweepSound.lean)

- The facts of the notes of a proposal of a sweep (`SweepPlan.SweptNotes`,
  `SweepPlan.SweptNotes.of_append`).
- The attempt of the proposal of a sweep (`SearchContext.sweep_attempt`).
- A kept new candidate passes the tests (`SearchContext.testedProposal_of_sweepBalance?`).
- The notes of the proposal of a sweep (`SearchContext.sweep_sweptNotes`); and its soundness as a
  sound proposal with further inputs (`SearchContext.sweep_sound`).

### [`InputSelection/SweepFacts.lean`](InputSelection/SweepFacts.lean)

- The conditions of the plan on the layout of the proposal of a sweep with further notes
  (`SearchContext.sweep_layoutHolds`), and its change output
  (`SearchContext.sweep_hasChangeOutput`).
- The amount above the mode fee is at most that of the unswept proposal
  (`SearchContext.sweep_excessAtMost`).
- The fee that the transaction pays is at most that of the unswept proposal plus the value of the
  further notes (`SearchContext.sweep_feePaid_le`).
- The bound on the rise of the mode fee, for a kept part of a list and for the unswept proposal when
  the wallet keeps no part (`SearchContext.sweep_modeFee_le`).
- The change and the mode fee are together at least those of the unswept proposal plus the value of
  the further notes (`SearchContext.sweep_change_add_modeFee_le`).
- The total value of the change outputs is at least that of the unswept proposal
  (`SearchContext.sweep_change_le`).
- The other facts of the fee are those of `SearchContext.sweep_sound`: `.fee.modeFee_le`,
  `.conservation`, `.extendsNotes.sumClasses_totals` and `.change_add_feePaid`.

### [`InputSelection/RequestProposal.lean`](InputSelection/RequestProposal.lean)

- The choice between a sweep and free inputs (`SearchContext.sweepPlan?`,
  `SearchContext.sweepPlan?_eq_some_iff`, `SearchContext.sweepPlan?_eq_none_iff`), with no sweep,
  and the same proposal for every sweep plan, with the policy `requireTransparentChange`
  (`SearchContext.sweepPlan?_of_requiresTransparentChange`,
  `SearchContext.proposeRequest_of_requiresTransparentChange`).
- The proposal with further inputs (`SearchContext.addFurtherInputs`,
  `SearchContext.addFurtherInputs_of_some`, `SearchContext.addFurtherInputs_of_none`).
- The proposal of a result (`SearchContext.finishProposal`,
  `SearchContext.finishProposal_of_passes`, `SearchContext.finishProposal_of_not_passes`).
- The proposal of a request (`SearchContext.finishResult`, `SearchContext.finishOutcome`,
  `SearchContext.proposeRequest`), whose outcome is a `RequestOutcome`, with its outcomes
  (`SearchContext.proposeRequest_eq_error_iff`, `SearchContext.proposeRequest_eq_result_iff`,
  `SearchContext.proposeRequest_eq_failure_iff`, `SearchContext.proposeRequest_eq_searchError_iff`).
- Every result has a proposal (`SearchContext.runRequest_proposeRequest`), which is the proposal
  with free inputs or the proposal of the sweep (`SearchContext.runRequest_finishProposal_of_none`,
  `SearchContext.runRequest_finishProposal_of_some`) and, for lists that agree with the view, is
  sound in each case, with free inputs under the guarantees and with a sweep when the lists of the
  sweep plan are valid (`SweepPlan.ListsValid`)
  (`SearchContext.runRequest_finishProposal_sound_of_none`,
  `SearchContext.runRequest_finishProposal_sound_of_some`), also when the choice for the result
  returns no change mode and the wallet finishes without lists with splits
  (`SearchContext.runRequest_finishProposal_fallback_sound_of_none`,
  `SearchContext.runRequest_finishProposal_fallback_sound_of_some`).
- The proposal for the reason "change would be dust"
  (`SearchContext.DustReportFacts.proposeRequest_result`).

### [`InputSelection/ProposalTests.lean`](InputSelection/ProposalTests.lean)

- For lists that agree with the view and for every change mode: the proposal with further inputs of
  a sound unswept proposal, and every proposal of a request, pass the tests of a candidate with
  further inputs, with the transparent inputs of the result followed by first free outputs of each
  class (`SearchContext.addFurtherInputs_tested`, `SearchContext.proposeRequest_tested`).
- The attempt of a proposal of a request is the attempt of the result, up to its source value pools,
  its further transparent inputs and its kind.
- Each transparent output that a proposal of a request spends has a source class
  (`SearchContext.isSourceClass_of_extendsOutputs`) and is a spendable output of the view, each
  further one is worth at most the floor of its class, and no two have the same outpoint
  (`SearchContext.proposeRequest_transparentInputs`).
- A proposal of a request spends from the addresses of the result
  (`SearchContext.proposeRequest_sameAddresses`).
- Rule V3 (`SearchContext.proposeRequest_ruleV3`) and the facts of the fee
  (`SearchContext.proposeRequest_feeFacts`) hold for every proposal of a request.

### [`InputSelection/TransparentProposal.lean`](InputSelection/TransparentProposal.lean)

- Transparent change in the report "change would be dust": sufficiency with the dust action
  `allowDustChange` (`SearchContext.DustRecordFacts.sufficientAllowDust_transparent_iff`) and a
  result for the request with that dust action
  (`SearchContext.DustReportFacts.proposeRequest_result_transparent`).
- The balance with transparent change (`SearchContext.transparentChange_of_balanceCall`).
- For lists that agree with the view, no proposal of a request has a transparent change output below
  its relay dust threshold (`SearchContext.proposeRequest_transparentChange`).

### [`InputSelection/TransparentOutputs.lean`](InputSelection/TransparentOutputs.lean)

- The statements on the proposals of a request are for lists that agree with the view.
- The transparent outputs of a proposal, the payouts and the transparent change output
  (`SearchContext.proposalTransparentOutputs`), as the transparent outputs of its layout
  (`SearchContext.map_size_proposalTransparentOutputs`), each worth at least its relay dust
  threshold (`SearchContext.proposeRequest_transparentOutputs`).
- No transparent output in the layout of a transaction that spends a coinbase output, for a
  candidate of any input classes, when the class of the coinbase output is a source class of the
  request and rule V3 holds for the list of a change strategy
  (`SearchContext.outputSizes_eq_nil_of_coinbase`), and so in the layout of a proposal that spends a
  coinbase output (`SearchContext.proposeRequest_outputSizes_of_coinbase`).
- A transparent change output beside a post-quantum input, which is a post-quantum output
  (`SearchContext.proposeRequest_isPostQuantum_change`).
- No transparent change in a proposal for a change strategy with the policy `shieldChange`
  (`SearchContext.proposeRequest_transparentOutputSizes_of_shieldChange`), no shielded change and no
  coinbase input with the policy `requireTransparentChange`
  (`SearchContext.proposeRequest_changePool_of_requireTransparentChange`,
  `SearchContext.proposeRequest_coinbase_eq_false_of_requireTransparentChange`), with that policy
  and without a change memo the transparent change output that the account has for an attempt in the
  list of that attempt (`SearchContext.transparent_mem_listedModes_of_requireTransparentChange`),
  and transparent change only without shielded change with the policy `transparentChangeAllowed`
  (`SearchContext.proposeRequest_shieldedChange_of_transparentChangeAllowed`).

### [`InputSelection/NoChangeProposal.lean`](InputSelection/NoChangeProposal.lean)

- A change mode without a change output in a record and in the reason "the surplus has no
  destination" (`SearchContext.RecordFacts.noChangeOutput`,
  `SearchContext.runRequestReport_surplusHasNoDestination_noChangeOutput`).
- The balance and the fee of a proposal without a change output
  (`SearchContext.noChangeOutput_of_balanceCall`, `SearchContext.proposeRequest_noChangeOutput`).
- No free input (`SearchContext.runRequest_finishProposal_of_not_hasChangeOutput`).

## All-funds requests

### [`InputSelection/ResidualOutput.lean`](InputSelection/ResidualOutput.lean)

- The residual output of an all-funds request (`ResidualOutput`) with the change mode of the
  transaction (`ResidualOutput.changeMode`).
- The payouts with the residual output at a value (`ResidualOutput.payouts`), whose number of
  payments and sizes do not depend on the value (`ResidualOutput.paymentCount_payouts`,
  `ResidualOutput.transparentOutputSizes_payouts`).
- The value of the change (`ResidualOutput.changeValue`,
  `ResidualOutput.total_payouts_add_changeValue`).
- The relay dust threshold (`ResidualOutput.relayThreshold`).
- The least residual (`ResidualOutput.leastResidual`, `ResidualOutput.leastValue_le_leastResidual`)
  as one bound for the conditions on the output and rule V1
  (`ResidualOutput.exists_applyRuleV1_changeValue_iff`).
- The residual output with the split of a change mode (`ResidualOutput.withSplit?`,
  `ResidualOutput.of_withSplit?_eq_some`, `ResidualOutput.exists_withSplit?_eq_some`,
  `ResidualOutput.withSplit?_eq_none`), and the value of the change with a change output
  (`ResidualOutput.changeValue_of_hasChangeOutput`).

### [`InputSelection/AllFundsRequest.lean`](InputSelection/AllFundsRequest.lean)

- The bound of a request on the spend counts (`PathBound`, `PathBound.unbounded`,
  `PathBound.coinbaseInputs`).
- An all-funds request (`AllFundsRequest`) with other permitted value pools
  (`AllFundsRequest.withPermitted`), and its contexts for a value of the residual output
  (`AllFundsRequest.contextWith`, `AllFundsRequest.rules`, `AllFundsRequest.rules_hasModeFee`),
  which do not depend on the policy for transparent change
  (`AllFundsRequest.contextWith_requiresTransparentChange`), its change mode and least residual
  (`AllFundsRequest.mode`, `AllFundsRequest.leastResidual`, `AllFundsRequest.leastResidual_pos`).
- The layout and the mode fee for spend counts (`AllFundsRequest.layoutOf`,
  `AllFundsRequest.modeFee`, `AllFundsRequest.modeFee?`), which do not depend on the value of the
  residual output (`AllFundsRequest.layout_rules`, `AllFundsRequest.modeFee_rules`).
- The test of the limits with the bound (`AllFundsRequest.withinLimits`,
  `AllFundsRequest.withinLimits_eq_true_iff`, `AllFundsRequest.withinLimits_of_le`).
- The residual as an integer (`AllFundsRequest.residualOf`, `AllFundsRequest.residualOf_eq_sub`),
  greater with one more input worth more than the floor of its class, when the input is a
  transparent output or the candidate already has a note of its value pool, and at least as great
  with more value and the same spend counts (`AllFundsRequest.residualOf_lt_of_addsInput`,
  `AllFundsRequest.residualOf_le_of_totalsLe`).
- The preconditions (`AllFundsRequest.MeetsPreconditions`, `AllFundsRequest.guarantees_rules`,
  `AllFundsRequest.closures_ne_firstStage`).
- Rule V3 for every candidate (`AllFundsRequest.ruleV3`).

### [`InputSelection/AllFundsPaths.lean`](InputSelection/AllFundsPaths.lean)

The all-funds requests of a send-max to a shielded recipient, to a transparent recipient and to a
recipient of ZIP 320, of a shielding and of a coinbase shielding (`AllFundsRequest.sendMaxToPool`,
`AllFundsRequest.sendMaxToTransparent`, `AllFundsRequest.sendMaxZip320`,
`AllFundsRequest.shielding`, `AllFundsRequest.coinbaseShielding`).

### [`InputSelection/AllFundsAdmissible.lean`](InputSelection/AllFundsAdmissible.lean)

- The candidates with which the wallet can answer an all-funds request at a residual
  (`AllFundsRequest.AdmissibleAt`, `AllFundsRequest.Delivers`).
- The residual of such a candidate (`AllFundsRequest.ruleV1Result?_of_surplus_eq`,
  `AllFundsRequest.Delivers.residualOf_eq`, `AllFundsRequest.AdmissibleAt.residualOf_eq`).
- The input totals and rule V1 at the residual
  (`AllFundsRequest.sumClasses_totals_eq_of_residualOf_eq`,
  `AllFundsRequest.applyRuleV1_of_balanceCall_eq_ok`,
  `AllFundsRequest.delivers_of_balanceCall_eq_ok`).
- The equivalence with the bound of the least residual (`AllFundsRequest.delivers_iff`,
  `AllFundsRequest.admissibleAt_iff`).

### [`InputSelection/AllFundsDelivery.lean`](InputSelection/AllFundsDelivery.lean)

- The balance of a candidate for an all-funds request at its residual, or no balance
  (`AllFundsRequest.deliver?`): a balance call at the residual gives an admissible candidate
  (`AllFundsRequest.admissibleAt_of_balanceCall_eq_ok`), whose balance has the whole residual and
  exactly the mode fee (`AllFundsRequest.AdmissibleAt.of_balanceCall_eq_ok`).
- The conditions for a balance (`AllFundsRequest.deliver?_eq_some_iff`,
  `AllFundsRequest.deliver?_isSome_iff`).
- No change output worth 0 without a change memo
  (`AllFundsRequest.changeValues_pos_of_deliver?_eq_some`).
- A proposal that delivers a residual (`AllFundsRequest.ProposalDelivers`), with its change and its
  fee (`AllFundsRequest.ProposalDelivers.balance`).

### [`InputSelection/TakenChoices.lean`](InputSelection/TakenChoices.lean)

- For a list of keys, a greatest count of each key and a test of counts:
  - The sets of sources (`CountChoices.sourceSets`, `CountChoices.mem_sourceSets_iff`), their number
    (`CountChoices.length_sourceSets`), and, for distinct keys, their order
    (`CountChoices.HasFirst`, `CountChoices.pairwise_sourceSets`).
  - The sources of a choice (`CountChoices.sources`, `CountChoices.mem_sources_iff`).
  - The choices that the wallet takes from a set and from all sets (`CountChoices.takenFrom`,
    `CountChoices.taken`), with the full choice (`CountChoices.fullChoice`,
    `CountChoices.fullChoice_of_mem`, `CountChoices.fullChoice_of_not_mem`,
    `CountChoices.takenFrom_of_full`) and the greatest count of the last key
    (`CountChoices.lastCount`, `CountChoices.eq_true_iff_le_lastCount`,
    `CountChoices.mem_takenFrom_iff`).
  - For distinct keys, the order of the choices taken from one set
    (`CountChoices.pairwise_takenFrom`).
  - The properties of the taken choices, for distinct keys with positive greatest counts
    (`CountChoices.of_mem_takenFrom`, `CountChoices.of_mem_taken`), and that, for distinct keys, the
    taken choices cover the choices that pass the test, have a positive count at some key and at no
    key outside the list, and have at most the greatest count of each key
    (`CountChoices.exists_mem_takenFrom`, `CountChoices.exists_mem_taken`).

### [`InputSelection/ChoiceOrder.lean`](InputSelection/ChoiceOrder.lean)

- The order in which the wallet goes through choices of counts (`CountChoices.Precedes`): the
  sources of a choice before its counts.
- The order as two comparisons of counts (`CountChoices.presence`,
  `CountChoices.hasFirst_iff_greaterFirst_presence`, `CountChoices.sources_eq_iff`,
  `CountChoices.precedes_iff`); it is a strict order (`CountChoices.not_precedes_self`,
  `CountChoices.Precedes.trans`, `CountChoices.Precedes.not_symm`), of two different choices with
  inputs of the keys alone one comes before the other (`CountChoices.precedes_or_precedes_of_ne`),
  and it stays the same for a longer list of keys (`CountChoices.Precedes.of_sublist`).
- The taken choices are in this order (`CountChoices.pairwise_taken`).

### [`InputSelection/ChoiceWork.lean`](InputSelection/ChoiceWork.lean)

- The work of a selection of counts, for a list of keys, a greatest count of each key and a test of
  counts: the useful length of a key in a set of sources (`CountChoices.usefulLength`), the work of
  a set (`CountChoices.setWork`) and of a list of keys (`CountChoices.work`).
- For a test that smaller counts with the same sources pass when greater ones do: no choice that
  passes the test is above the useful lengths (`CountChoices.le_usefulLength`).
- For keys without a duplicate too: from a set whose full choice fails the test, the wallet takes
  the same choices with the counts up to the useful lengths
  (`CountChoices.takenFrom_eq_usefulLength`); it takes from one set at most one choice more than the
  work of the set (`CountChoices.length_takenFrom_le`), and from all sets at most as many choices as
  the work (`CountChoices.length_taken_le_work`).
- The work of a set as a number of choices (`CountChoices.setWork_eq_length_choicesFrom`), the work
  when every full choice passes the test (`CountChoices.work_eq_length`), and the work 0
  (`CountChoices.work_eq_zero_iff`).

### [`InputSelection/AllFundsLists.lean`](InputSelection/AllFundsLists.lean)

- The named input classes of an all-funds request in order (`AllFundsRequest.namedPool`,
  `AllFundsRequest.namedPool_eq_false`, `AllFundsRequest.classes`,
  `AllFundsRequest.notes_mem_classes_iff`, `AllFundsRequest.transparent_mem_classes_iff`,
  `AllFundsRequest.nodup_classes`).
- The parameters and the lock classes of its lists (`AllFundsRequest.params`,
  `AllFundsRequest.locks`).
- The values of the list of each class, each more than the floor of the class, and their number
  (`AllFundsRequest.values`, `AllFundsRequest.classFloor_lt_of_mem_values`,
  `AllFundsRequest.lengths`).
- The named classes with a non-empty list (`AllFundsRequest.populated`,
  `AllFundsRequest.mem_populated_iff`, `AllFundsRequest.nodup_populated`).
- The candidate of a choice of counts (`AllFundsRequest.candidateOf`).

### [`InputSelection/AllFundsSelection.lean`](InputSelection/AllFundsSelection.lean)

- The taken choices of an all-funds request (`AllFundsRequest.takenChoices`,
  `AllFundsRequest.of_mem_takenChoices`).
- A choice within the limits (`AllFundsRequest.ChoiceWithinLimits`,
  `AllFundsRequest.choiceWithinLimits_of_mem_takenChoices`), that the taken choices cover the
  choices within the limits (`AllFundsRequest.exists_mem_takenChoices`).
- The price of a choice (`PricedChoice`, `AllFundsRequest.price`, `AllFundsRequest.price_eq_ok_iff`,
  `AllFundsRequest.price_eq_error`, `AllFundsRequest.price_eq_feeUnavailable`).
- The selection of the greatest residual (`AllFundsRequest.select`).
- More inputs with the same sources do not lower the residual
  (`AllFundsRequest.residualOf_candidateOf_le`), and one more input at least gives a greater one
  (`AllFundsRequest.residualOf_candidateOf_lt_addOne`, `AllFundsRequest.residualOf_candidateOf_lt`).
- The error of a selection (`AllFundsRequest.exists_of_select_eq_error`) and its value without an
  error (`AllFundsRequest.exists_of_select_eq_ok`, `AllFundsRequest.select_eq_none_iff`,
  `AllFundsRequest.select_eq_some`).
- The selection ends without an error and keeps no choice exactly when no choice is within the
  limits (`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`).
- The kept choice has the greatest residual of all choices with at least one input within the limits
  (`AllFundsRequest.select_greatest`).

### [`InputSelection/AllFundsFirstGreatest.lean`](InputSelection/AllFundsFirstGreatest.lean)

- What the selection of an all-funds request keeps: the first choice within the limits with the
  greatest residual in the order of the choices (`AllFundsRequest.IsFirstGreatest`), which at most
  one choice is (`AllFundsRequest.IsFirstGreatest.unique`).
- The taken choices are in the order (`AllFundsRequest.pairwise_takenChoices`), and every choice
  with the greatest residual is a taken one (`AllFundsRequest.ChoiceWithinLimits.mem_takenChoices`).
- A selection that ends without an error keeps a choice exactly when it is the first one with the
  greatest residual (`AllFundsRequest.isFirstGreatest_of_select_eq_some`,
  `AllFundsRequest.kept_eq_some_iff_isFirstGreatest`).
- The case without a kept choice is in the module `AllFundsSelection`.

### [`InputSelection/AllFundsView.lean`](InputSelection/AllFundsView.lean)

- The lists of an all-funds request that agree with the view:
  - A selection of eligible inputs of the view in the named input classes
    (`AllFundsRequest.EligibleSelection`, `AllFundsRequest.EligibleSelection.mem_classes`).
  - The lists as first inputs of the view (`AllFundsRequest.eligibleByValue_eq`,
    `AllFundsRequest.eligibleOutputsIn_eq`).
  - The first inputs of a list have the greatest value
    (`AllFundsRequest.EligibleSelection.le_first`), and, for a valid size estimate that covers the
    transparent inputs and source classes with a positive input size, spend counts within the limits
    are at most the caps (`AllFundsRequest.counts_le_caps`), and the residual of a selection within
    the limits is at most that of the choice with its counts
    (`AllFundsRequest.EligibleSelection.residualOf_le`).

### [`InputSelection/AllFundsRange.lean`](InputSelection/AllFundsRange.lean)

- The test of the range of an all-funds request over the totals of all named input classes
  (`AllFundsRequest.eligibleTotal?`, `AllFundsRequest.rangeTotal?`, `AllFundsRequest.passesRange`,
  `AllFundsRequest.passesRange_eq_true_iff`).
- The input totals of every choice within the range after it, for lists that agree with the view
  (`AllFundsRequest.eq_of_eligibleTotal?`, `AllFundsRequest.sum_values_le`,
  `AllFundsRequest.sumClasses_candidateOf_le_maxMoney`).

### [`InputSelection/AllFundsProposal.lean`](InputSelection/AllFundsProposal.lean)

- The first inputs of the lists for a choice of counts (`AllFundsRequest.firstNotes`,
  `AllFundsRequest.firstOutputs`) and the proposal that spends them (`AllFundsRequest.proposalOf`),
  whose candidate is that of the choice (`AllFundsRequest.ofNotes_first_eq_candidateOf`,
  `AllFundsRequest.candidate_proposalOf`).
- The functions from the kept choice and from the lists to the proposal (`AllFundsRequest.finish`,
  `AllFundsRequest.greatestProposal`).

### [`InputSelection/AllFundsGreatest.lean`](InputSelection/AllFundsGreatest.lean)

- The claim of the greatest residual:
  - The kept choice against every non-empty selection of eligible inputs of the view within the
    limits (`AllFundsRequest.le_residual_of_select`).
  - The inputs of the proposal as such a selection (`AllFundsRequest.eligibleSelection_first`).
  - The assumptions of the theorems on the proposal, among them the preconditions of the request
    (`AllFundsRequest.Assumptions`).
  - The facts of the proposal (`AllFundsRequest.IsAnswer`, `AllFundsRequest.IsGreatest`,
    `AllFundsRequest.greatestProposal_isGreatest`), also from any priced choice within the limits
    (`AllFundsRequest.exists_finish_eq_of_price`, `AllFundsRequest.isAnswer_of_finish`,
    `AllFundsRequest.price_of_select_eq_some`, `AllFundsRequest.exists_finish_eq`,
    `AllFundsRequest.sourcesUsable_of_mem_classes`).
- No admissible selection with at least one input when the function returns `none`
  (`AllFundsRequest.not_admissibleAt_of_greatestProposal_eq_none`).
- The fee rule as the only source of an error
  (`AllFundsRequest.eq_feeUnavailable_of_greatestProposal_eq_error`).

### [`InputSelection/AllFundsNumbers.lean`](InputSelection/AllFundsNumbers.lean)

- The number of eligible inputs of each named input class of an all-funds request
  (`AllFundsRequest.eligibleCounts`, `AllFundsRequest.mem_classes_of_eligibleCounts_pos`), which for
  lists that agree with the view is the number in the view (`AllFundsRequest.eligibleCounts_notes`,
  `AllFundsRequest.length_orderWhere_eq_eligibleCounts`,
  `AllFundsRequest.eligibleCounts_transparent`,
  `AllFundsRequest.EligibleSelection.eligibleCounts_pos`).
- For such lists and the conditions of `AllFundsRequest.Assumptions` on the size estimate and the
  input sizes, the lists have enough inputs for every choice of eligible inputs within the limits
  (`AllFundsRequest.le_lengths_of_withinLimits`).

### [`InputSelection/EverythingReports.lean`](InputSelection/EverythingReports.lean)

- The reports of storage for a request for everything (`EverythingReports`): the numbers of the
  inputs that qualify in no lock class of the policy and, for a request that names all receivers of
  the account, of outputs at ephemeral receivers (`UnqualifiedInputs`), of the outputs of a class
  that the transaction excludes (`ExcludedOutputs`), and of the notes of a permitted value pool that
  is not usable.
- The classes of a report with an input worth more than the floor of the class (`reportedClasses`).
- The numbers that a report has for given values (`UnqualifiedInputs.ofValues`,
  `UnqualifiedInputs.lt_greatest_ofValues_iff`, `ExcludedOutputs.ofValues`,
  `ExcludedOutputs.count_ofValues_pos_iff`).

### [`InputSelection/AllFundsReasons.lean`](InputSelection/AllFundsReasons.lean)

The reasons for which an all-funds request has no proposal (`AllFundsReason`), the missing value of
a priced choice (`AllFundsRequest.valueReason?`), and the outcome for a priced choice, which the
functions for an all-funds request share (`AllFundsRequest.choiceOutcome`,
`AllFundsRequest.choiceOutcome_cases`).

### [`InputSelection/AllFundsMaxSpendable.lean`](InputSelection/AllFundsMaxSpendable.lean)

- The function for an all-funds request that asks for the inputs that one transaction can spend
  (`AllFundsRequest.maxSpendable`) and the reason when the wallet takes no choice
  (`AllFundsRequest.noChoiceReason?`, `AllFundsRequest.firstOneInputClass?`,
  `AllFundsRequest.of_firstOneInputClass?_eq_some`,
  `AllFundsRequest.firstOneInputClass?_eq_none_iff`).
- Under the assumptions of `AllFundsRequest.Assumptions`, when the wallet takes no choice, no choice
  of eligible inputs with at least one input is within the limits and there is a reason
  (`AllFundsRequest.withinLimits_eq_false_of_select_eq_none`,
  `AllFundsRequest.single_le_eligibleCounts`, `AllFundsRequest.exists_noChoiceReason?_eq_some`,
  `AllFundsRequest.of_noChoiceReason?_eq_some`).
- The outcomes of the function (`AllFundsRequest.maxSpendable_cases`,
  `AllFundsRequest.maxSpendable_eq_result_iff`, `AllFundsRequest.of_maxSpendable_eq_failure`,
  `AllFundsRequest.of_maxSpendable_eq_failure_of_ne`), and, under the same assumptions, what each
  reason states (`AllFundsRequest.of_maxSpendable_eq_noEligibleInput`,
  `AllFundsRequest.of_maxSpendable_eq_outsidePathBound`,
  `AllFundsRequest.of_maxSpendable_eq_limitExceeded`,
  `AllFundsRequest.of_maxSpendable_eq_valueMissing`).
- The reason that inputs do not qualify does not occur, for any request
  (`AllFundsRequest.maxSpendable_ne_inputsDoNotQualify`).

### [`InputSelection/AllFundsEverything.lean`](InputSelection/AllFundsEverything.lean)

- The function for a request for everything (`AllFundsRequest.everything`):
  - The reported inputs worth more than the floor of their class
    (`AllFundsRequest.unqualifiedInputs`, `AllFundsRequest.ephemeralOutputs`,
    `AllFundsRequest.excludedClass`, `AllFundsRequest.excludedOutputs`), those in a value pool of
    the request that is not usable (`AllFundsRequest.requestPoolNotUsable`,
    `AllFundsRequest.notUsableNotes`, `AllFundsRequest.notUsableNotes_eq_nil_iff`), that there is
    none (`AllFundsRequest.EveryInputQualifies`).
  - The first reason that needs no fee (`AllFundsRequest.everythingReason?`).
- The outcome depends on the reports only through the four lists of the reason `inputsDoNotQualify`,
  each entry with its numbers (`AllFundsRequest.everything_congr_reports`).
- Under the assumptions of `AllFundsRequest.Assumptions` and within the limits, the lists hold every
  eligible input (`AllFundsRequest.eligibleByValue_eq_of_withinLimits`,
  `AllFundsRequest.eligibleOutputsIn_eq_of_withinLimits`,
  `AllFundsRequest.mem_first_of_withinLimits`), and the input totals are those of the wallet
  (`AllFundsRequest.totals_candidateOf_eligibleCounts`).

### [`InputSelection/AllFundsEverythingFacts.lean`](InputSelection/AllFundsEverythingFacts.lean)

- The outcomes of the function for a request for everything:
  - What each reason states (`AllFundsRequest.EverythingStates`,
    `AllFundsRequest.everythingReason?_eq_none_iff`,
    `AllFundsRequest.everythingStates_of_everythingReason?_eq_some`) and, under the assumptions of
    `AllFundsRequest.Assumptions` as in the rest of this list, that the function returns a reason
    exactly then (`AllFundsRequest.everything_eq_failure_iff`).
  - The price and the outcome of all eligible inputs (`AllFundsRequest.price_eligibleCounts`,
    `AllFundsRequest.everything_eq_choiceOutcome`).
  - A proposal answers the request and spends every eligible input
    (`AllFundsRequest.everything_isAnswer`), and exists exactly when no report has an input worth
    more than the floor of its class, there is an eligible input, and the candidate of all eligible
    inputs is admissible (`AllFundsRequest.exists_everything_eq_result_iff`).
  - The three kinds of outcome (`AllFundsRequest.everything_cases`).

### [`InputSelection/AllFundsSplit.lean`](InputSelection/AllFundsSplit.lean)

- The split of the change of an all-funds request:
  - The request with a split (`AllFundsRequest.splitRequest?`,
    `AllFundsRequest.of_splitRequest?_eq_some`), with the contexts and the preconditions of the
    request (`AllFundsRequest.contextWith_of_splitRequest?`,
    `AllFundsRequest.meetsPreconditions_of_splitRequest?`), at least its mode fee when the change
    mode of the request is not a split (`AllFundsRequest.modeFee_le_of_splitRequest?`) and the same
    sum of the residual and the mode fee
    (`AllFundsRequest.residualOf_add_modeFee_of_splitRequest?`).
  - The unswept proposal (`AllFundsRequest.unswept`, `AllFundsRequest.modesBefore`,
    `AllFundsRequest.splitProposal?`, `AllFundsRequest.splitProposal?_eq_some_iff`), which has the
    first split that the wallet does not skip, and is the first proposal when the wallet skips every
    one (`AllFundsRequest.unswept_cases`), and which, for a request without a change output, is the
    first proposal (`AllFundsRequest.unswept_eq_self`); its facts (`AllFundsRequest.IsUnswept`,
    `AllFundsRequest.unswept_isUnswept`, `AllFundsRequest.IsUnswept.candidate_eq`,
    `AllFundsRequest.IsUnswept.residual_le`).
  - The values of the outputs of a split (`AllFundsRequest.changeValues_of_split`).
  - What a list with splits gives (`AllFundsRequest.modesBefore_of_listWithSplits`).

### [`InputSelection/AllFundsFreeInputs.lean`](InputSelection/AllFundsFreeInputs.lean)

- The free inputs of an all-funds request (`AllFundsRequest.withFreeInputs`), by the procedure of a
  payment with another test of a new candidate.
- The value pools that take part are named (`AllFundsRequest.namedPool_of_searchesFreeNotes`).
- The facts of the proposal with free inputs, among them that its inputs are distinct inputs of the
  view (`AllFundsRequest.IsFinal`, `AllFundsRequest.withFreeInputs_isFinal`), and that its mode fee
  is at most that of the unswept proposal (`AllFundsRequest.IsFinal.modeFee_le`) and equal to it
  (`AllFundsRequest.IsFinal.modeFee_eq`).
- A candidate with at most the mode fee of an admissible candidate, usable source value pools and
  input totals of at least the same sum never fails by its value
  (`AllFundsRequest.deliver?_isSome_iff_of_modeFee_le`), as every new candidate of a step that
  passes the fee test (`AllFundsRequest.deliver?_isSome_iff_of_step`).

### [`InputSelection/AllFundsFinal.lean`](InputSelection/AllFundsFinal.lean)

- The final proposal of an all-funds request, after the choice of a split and the step with free
  inputs (`AllFundsRequest.finalProposal`), and the two functions for a whole request
  (`AllFundsRequest.maxSpendableFinal`, `AllFundsRequest.everythingFinal`) with the final proposal
  in the place of the first proposal, and with the same failures and errors.
- The facts of the final proposal (`AllFundsRequest.finalProposal_isFinal`), whose first inputs are
  those of the first proposal (`AllFundsRequest.IsUnswept.extends_first`,
  `AllFundsRequest.IsUnswept.freeValue_eq`), and which spends from the addresses of the first
  proposal (`AllFundsRequest.IsUnswept.sameAddresses`).
- The facts for each of the two functions, with the greatest residual of the first proposal
  (`AllFundsRequest.maxSpendableFinal_isFinal`) and with every eligible input
  (`AllFundsRequest.everythingFinal_isFinal`).

### [`InputSelection/EphemeralRequest.lean`](InputSelection/EphemeralRequest.lean)

- Two requests that name an ephemeral receiver and differ in the permitted value pools alone, with
  the same other arguments, such as the lists, the change strategy, the reports of storage and the
  sweep plan.
- For a payment, they have the same parameters of the call to storage, the same error of the first
  check that fails, and the same outcomes of the functions for a request, its report and its
  proposal, with a change strategy and without one (`SearchContext.functions_withPermitted`).
- For an all-funds request, they have the same parameters of the call, the same outcomes of the two
  functions for the first proposal, the same proposal with free inputs and the same balance of a
  candidate (`AllFundsRequest.functions_withPermitted`).
- The same final proposal (`AllFundsRequest.finalProposal_withPermitted`) and the same outcomes of
  the two functions for a whole request (`AllFundsRequest.finalFunctions_withPermitted`).
- The proposal with a split is the same too, and the request beside it has the other permitted value
  pools (`AllFundsRequest.splitProposal?_withPermitted`). This is so for the unswept proposal and
  its request too (`AllFundsRequest.unswept_withPermitted`).
- A proposal has no note of a value pool that is no value pool of the request: for a payment, when
  the lists agree with the view (`SearchContext.proposeRequest_notes_eq_nil`), and for an all-funds
  request, under the assumptions of `AllFundsRequest.Assumptions`
  (`AllFundsRequest.maxSpendableFinal_notes_eq_nil`,
  `AllFundsRequest.everythingFinal_notes_eq_nil`).
- Two lemmas are about one step: the step with further inputs, for a value pool that is no source
  value pool of the attempt and of which the result has no note
  (`SearchContext.addFurtherInputs_notes_eq_nil`), and the final proposal, for a first proposal that
  answers the request, under the same assumptions (`AllFundsRequest.finalProposal_notes_eq_nil`).
- For a request for everything that names an ephemeral receiver, no reported note of a value pool
  that is not usable is a cause of a failure (`AllFundsRequest.notUsableNotes_of_ephemeral`).

### [`InputSelection/AllFundsWork.lean`](InputSelection/AllFundsWork.lean)

- The work limit of an all-funds request: the work of the selection
  (`AllFundsRequest.selectionWork`), the error for a limit (`AllFundsRequest.workError?`,
  `AllFundsRequest.workError?_eq_none_iff`, `AllFundsRequest.of_workError?_eq_some`), and the
  outcome of a function with the limit (`AllFundsRequest.withWorkLimit`).
- The outcome is the same when the work is at most the limit (`AllFundsRequest.withWorkLimit_of_le`)
  and the error otherwise (`AllFundsRequest.withWorkLimit_of_lt`,
  `AllFundsRequest.withWorkLimit_of_lt_length`), for lists that pass the test of the range.
- An outcome with the limit that is `.ok` is the outcome without it
  (`AllFundsRequest.withWorkLimit_eq_ok_iff`).
- The limit and a function on the proposal (`AllFundsRequest.mapResultOk_withWorkLimit`).
- The outcomes for the inputs that one transaction can spend
  (`AllFundsRequest.withWorkLimit_maxSpendable_cases`).
- The useful lengths (`AllFundsRequest.ChoiceWithinLimits.le_usefulLength`).
- The work as a bound on the number of the sets and of the taken choices
  (`AllFundsRequest.length_sourceSets_le_selectionWork`,
  `AllFundsRequest.length_takenChoices_le_selectionWork`), when all inputs of each set of sources
  fit (`AllFundsRequest.selectionWork_eq_length_of_withinLimits`), and when it is 0
  (`AllFundsRequest.selectionWork_eq_zero_iff`).

## Amounts and general lemmas

### [`InputSelection/Sums.lean`](InputSelection/Sums.lean)

- Sums over the value pools (`sumPools`, `sumExcept`), with the sum of a sum of two functions over
  the value pools (`sumPools_add`) and the comparison of two sums over all value pools but one
  (`sumExcept_le_sumExcept`).
- Sums over the input classes (`sumClasses`, `sumClassesExcept`) with their lemmas
  (`sumClasses_eq_add_sumClassesExcept`, `le_sumClasses`, `sumClasses_le_sumClasses`,
  `sumClassesExcept_eq_zero`, `sumClassesExcept_eq_zero_iff`, `sumClassesExcept_eq_zero_of_imp`,
  `sumClasses_eq_add_of_eq_add`, `sumClassesExcept_congr`, `sumClassesExcept_le_sumClassesExcept`,
  `SameSources.sumClassesExcept_pos_iff`).
- Spend counts with one value for each input class (`SpendCounts`), with more spends in one input
  class (`SpendCounts.addMany`, `SpendCounts.addMany_self`, `SpendCounts.addMany_of_ne`,
  `SpendCounts.addMany_zero`, `SpendCounts.addMany_le_addMany`) and with one more
  (`SpendCounts.addOne`, `SpendCounts.addOne_le_of_lt`, `SpendCounts.sumClassesExcept_addOne_self`).
- The same spend counts or less in some input class (`SpendCounts.eq_or_exists_lt_of_le`).
- The spend counts in one input class alone (`SpendCounts.single`, with `SpendCounts.single_self`
  and `SpendCounts.single_of_ne`).
- Input totals with one value for each input class (`InputTotals`).
- Note counts (`NoteCounts`).
- The bound on each value of a function whose sum over the input classes is at most `MAX_MONEY`
  (`le_maxMoney_of_sumClasses_le`).

### [`InputSelection/Amounts.lean`](InputSelection/Amounts.lean)

Amounts in zatoshis with checked construction and checked sums (`Zatoshis`, `MAX_MONEY`).

### [`InputSelection/ListNat.lean`](InputSelection/ListNat.lean)

Lemmas and functions for lists of natural numbers (namespace `InputSelection.ListNat`): sums, also
of a part of a list (`ListNat.sum_le_sum_of_sublist`), `addToFirst`, and the comparison at each
position `PointwiseLe`.

### [`InputSelection/ListSum.lean`](InputSelection/ListSum.lean)

- Lemmas about the sum of a function over a list (namespace `InputSelection.ListSum`), and the sum
  of optional numbers over a list (`ListSum.sumOption?`, `ListSum.sumOption?_eq_some_iff`,
  `ListSum.sumOption?_isSome_iff`):
  - The sum of a sum of two functions, the sum of a function that is 0 everywhere, the sum of a
    smaller function (`ListSum.sum_map_add`, `ListSum.sum_map_eq_zero`,
    `ListSum.sum_map_le_sum_map`, `ListSum.sum_map_le_sum_map_of_mem`).
  - The sum over a list without duplicates that holds an element, as the value there plus the sum
    with the value 0 there (`ListSum.sum_map_eq_add_sum_map_ite`), and that sum with the value 0
    there for two functions that agree elsewhere and for a function that is 0 elsewhere
    (`ListSum.sum_map_ite_congr`, `ListSum.sum_map_ite_eq_zero`).
  - The sum of a function that exceeds another function by a value at one element of such a list and
    agrees with it elsewhere (`ListSum.sum_map_eq_add_of_eq_add`).
  - The sum over a list without duplicates is at most the sum over a list that holds its elements,
    the first elements of a list ordered by the function from the greatest value have the greatest
    sum among as many distinct elements of the list, and two such lists that are permutations of
    each other have the same values in the same order.
  - The sum of a function over a list without duplicates is at most the sum of a greater function
    over a list that holds the elements with a positive value
    (`ListSum.sum_map_le_of_nodup_of_pos`), with the first elements up to a bound against fewer
    elements of a list (`ListSum.length_le_and_sum_map_le_take`).

### [`InputSelection/ListPrefix.lean`](InputSelection/ListPrefix.lean)

- Lemmas about the first elements of a list:
  - A lemma about `List.find?` (namespace `InputSelection.ListFind`): the elements before its result
    do not satisfy the predicate.
  - Lemmas about the first elements of a list (namespaces `InputSelection.ListTake`,
    `InputSelection.ListMerge`, `InputSelection.ListFilter`): the first elements of the first
    elements of a list, of a merge of first elements, and of a filtered list whose elements before
    an element that passes the filter also pass it.
  - The elements of a list without duplicates that are elements of a sublist, in the order of the
    list (`ListFilter.filter_mem_eq_of_sublist`).
  - The elements of a list but the last (namespace `InputSelection.ListLast`,
    `ListLast.dropLast_append_of_getLast?`, `ListLast.nodup_dropLast_and_not_mem`).

### [`InputSelection/ListExcept.lean`](InputSelection/ListExcept.lean)

- Lemmas about a function with errors mapped over a list with `List.mapM` (namespace
  `InputSelection.ListExcept`):
  - The result for a first element with a result or an error, every element with a result among the
    results, every result as the result of an element, and the first element with an error
    (`ListExcept.mapM_cons_of_ok`, `ListExcept.mapM_cons_of_error`,
    `ListExcept.exists_of_mapM_cons_eq_ok`, `ListExcept.exists_mem_of_mapM_eq_ok`,
    `ListExcept.exists_mem_of_mem_of_mapM_eq_ok`, `ListExcept.exists_of_mapM_eq_error`), and its
    converse (`ListExcept.mapM_append_cons_of_error`).
  - The results of a function whose result determines its argument (`ListExcept.mapM_eq_ok_iff`).

### [`InputSelection/ListMinOn.lean`](InputSelection/ListMinOn.lean)

The first element of a list with the least value of a function and the first with the greatest
value, each as a decomposition of the list (namespace `InputSelection.ListMinOn`,
`ListMinOn.minOn?_eq_some_iff`, `ListMinOn.maxOn?_eq_some_iff`).

### [`InputSelection/ListPerm.lean`](InputSelection/ListPerm.lean)

A list without duplicates whose elements are elements of a larger list without duplicates (namespace
`InputSelection.ListPerm`): followed by the rest of the larger list, a permutation of it
(`ListPerm.append_filter_not_mem_perm`), and with the length of the larger list, a permutation of it
(`ListPerm.perm_of_subset_of_length_eq`).

### [`InputSelection/ListSublists.lean`](InputSelection/ListSublists.lean)

The list of all sublists of a list (`ListSublists.sublists`, `ListSublists.mem_sublists_iff`), and
their number (`ListSublists.length_sublists`).

### [`InputSelection/InsertionSort.lean`](InputSelection/InsertionSort.lean)

The sort of a list by a comparison, for elements of every type (`InsertionSort.insertSorted`,
`InsertionSort.sort`): a permutation of the list (`InsertionSort.insertSorted_perm`,
`InsertionSort.sort_perm`), in the order of a total and transitive comparison
(`InsertionSort.pairwise_sort`), which keeps the order of two elements that may each come before the
other (`InsertionSort.pair_sublist_sort`).

### [`InputSelection/SameSources.lean`](InputSelection/SameSources.lean)

- Two counts with the same sources (`SameSources`), and counts that are at most others with the same
  sources (`LeSameSources`), for any type of keys.
- The relation from the comparison and one direction for the sources (`LeSameSources.of_le`), for
  equal counts (`LeSameSources.refl`) and for a greater count of one key (`LeSameSources.update`).

### [`InputSelection/FunctionUpdate.lean`](InputSelection/FunctionUpdate.lean)

- A function with its value at one argument replaced, for a type of arguments with decidable
  equality (`Fun.update`), with its value at that argument and at every other (`Fun.update_self`,
  `Fun.update_of_ne`).
- One value replaced twice (`Fun.update_update`).
- The function with its own value at an argument (`Fun.update_eq_self`).
- An element of lists that are empty except at one argument (`Fun.mem_update_nil`).

### [`InputSelection/CountChoices.lean`](InputSelection/CountChoices.lean)

- The choices of counts for a list of keys with a greatest count for each key, from the greatest
  down (`CountChoices.choicesFrom`), and their order (`CountChoices.GreaterFirst`).
- The laws of this order and its decidability (`CountChoices.not_greaterFirst_nil`,
  `CountChoices.greaterFirst_cons_iff`, `CountChoices.decidableGreaterFirst`,
  `CountChoices.not_greaterFirst_self`, `CountChoices.GreaterFirst.congr`,
  `CountChoices.GreaterFirst.trans`, `CountChoices.greaterFirst_or_greaterFirst_or_eq`,
  `CountChoices.GreaterFirst.of_sublist`).
- The theorems about the choices: membership, order and no choice twice
  (`CountChoices.mem_choicesFrom_iff`, `CountChoices.pairwise_choicesFrom`,
  `CountChoices.nodup_choicesFrom`), their number (`CountChoices.length_choicesFrom`), and the
  choices with a property for smaller greatest counts (`CountChoices.filter_choicesFrom_eq`).
- A key is an element of a type with decidable equality.

### [`InputSelection/CeilDiv.lean`](InputSelection/CeilDiv.lean)

Division rounded up (`ceilDiv`), with which the ZIP 317 rule counts the logical actions of the
transparent part, its characterization (`ceilDiv_le_iff`), its value at 0 (`ceilDiv_zero_left`), its
monotonicity in the dividend (`ceilDiv_le_ceilDiv`), the bound for a sum (`ceilDiv_add_le`), and its
values for `n * d + a` and for a common factor (`ceilDiv_mul_add`, `ceilDiv_mul_mul`).

### [`InputSelection/DownwardSearch.lean`](InputSelection/DownwardSearch.lean)

- Searches over the counts from a bound downward (namespace `InputSelection.DownwardSearch`):
  - The first count from a bound down to 1 for which a function returns a value
    (`DownwardSearch.firstSome`, with `DownwardSearch.firstSome_eq_some_iff`,
    `DownwardSearch.firstSome_eq_none_iff` and `DownwardSearch.firstSome_congr`).
  - The greatest count up to a bound that satisfies a predicate (`DownwardSearch.greatest`, with
    `Option.guard`), with its bound and its property (`DownwardSearch.greatest_le`,
    `DownwardSearch.greatest_spec_of_pos`, `DownwardSearch.eq_false_of_greatest_lt`) and the initial
    segment of the counts with a predicate that holds below each count at which it holds
    (`DownwardSearch.eq_true_iff_le_greatest`).
- Both searches are compositions of the core functions `List.findSome?` and `List.find?` over the
  reversed range (`DownwardSearch.firstSome_eq_findSome?`, `DownwardSearch.greatest_eq_find?`).

## The program `selection-cases`

[`cases-format.md`](cases-format.md) describes the commands of the program and the JSON form that
these modules implement. Every declaration of these modules but `main` is in the namespace
`SelectionCases`, and this part leaves that prefix out.

### [`SelectionCases/Json.lean`](SelectionCases/Json.lean)

- The generic parts of the decoders, without the model:
  - A place in a document (`Step`, `Place`, `Place.text`), and an error of a decoder (`Problem`,
    `DecodeError`, `DecodeError.text`).
  - The parser of a document (`parseDocument`). Before it calls the JSON parser of Lean for the
    whole document, it refuses a number that does not consist of digits alone, an unpaired surrogate
    escape (`unpairedSurrogate?`), and a key that an object has twice (`checkLiterals`, with the
    tokens of a document, `tokens`).
  - The decoders of simple values (`Decoder`, `nat`, `bool`, `string`, `option`, `list`, `choice`)
    and of a value with a condition (`checked`).
  - The decoders of an object (`Fields`, `field`, `optionalField`, `object`) and of an inductive
    type (`variant`). An object with a key that its decoder does not read is an error.
  - The decoder of a function on a finite domain (`Domain`, `function`, `collectBool`,
    `collectFin`).

### [`SelectionCases/EntryPoint.lean`](SelectionCases/EntryPoint.lean)

An entry point: a function of the model that the program can call for a case (`EntryPoint`, with
`EntryPoint.ofFunction`), and a result that differs from the expected one (`Mismatch`).

### [`SelectionCases/Pools.lean`](SelectionCases/Pools.lean)

- The JSON form of a value pool (`poolName`, `encodePool`, `pool`) and of a set of value pools
  (`poolSet`).
- The value pools as the domain of a function (`poolDomain`).
- No other module of the program names a particular value pool.

### [`SelectionCases/Classes.lean`](SelectionCases/Classes.lean)

- The decoders of a kind of transparent output (`transparentKind`) and of a size slot (`sizeSlot`).
- The transparent input classes and the input classes as domains of functions
  (`transparentClassDomain`, `inputClassDomain`, with the keys `transparentClassKey` and
  `inputClassKey`).

### [`SelectionCases/Modes.lean`](SelectionCases/Modes.lean)

The decoders of a change mode (`changeMode`) and of its parts (`split`, `changeOutputs`,
`transparentChange`, `successor`).

### [`SelectionCases/Context.lean`](SelectionCases/Context.lean)

- The decoder of the context of the rules (`ruleContext`), with the mode fee and the function that
  gives the listed change modes as its arguments.
- The decoders of the parts of the context (`closure`, `transparentOutput`, `payouts`, `dustAction`,
  `dustOutputPolicy`, `splitDivision`, `changeSettings`).

### [`SelectionCases/Balance.lean`](SelectionCases/Balance.lean)

- The theorem that the result of `balanceInMode` does not depend on the mode fee of the context
  (`balanceInMode_eq_of_modeFee`).
- The theorem that the result of `balanceInMode` depends on the listed change modes of the context
  only through those for the source summary of the candidate (`balanceInMode_eq_of_changeModes`).
- The arguments of `balanceInMode` with their decoder (`BalanceCall`, `balanceCall`), and the
  decoders `zatoshis` and `balanceInputs`.
- The encoder and the decoder of a result (`encodeBalanceResult`, `balanceResult`) and of its parts.
- The entry point `balanceInMode` (`balanceEntryPoint`).

### [`SelectionCases/Cases.lean`](SelectionCases/Cases.lean)

- The list of the entry points (`entryPoints`).
- The results of the cases of a document (`runCases`).
- The comparison of the results with the expected results (`checkCases`, `CheckedCase`,
  `mismatchLines`).

### [`SelectionCases/Main.lean`](SelectionCases/Main.lean)

The program (`main`), its two commands (`runCommand`, `checkCommand`), and the exit statuses for a
mismatch (`mismatchStatus`) and for an error (`errorStatus`).

## Examples

### Examples: Fixture modules

#### [`InputSelection/Examples/Fixtures.lean`](InputSelection/Examples/Fixtures.lean)

- The values that several example modules use:
  - The closure states under the consensus rules from NU5 until NU6.3, from NU6.3 and from NU8, and
    with Sapling in the second stage of closure.
  - Payouts, among them payouts without a payment (`noPayouts`), settings of rule V1 and sets of
    value pools.
  - Change modes.
  - Spend counts and candidates.
  - The contexts `nu8Context`, `nu8MemoContext`, which is `nu8Context` with a change memo,
    `orchardChangeContext` and `fee5000Context`.
  - The styles of the bundles from NU5 until NU6.3 and from NU6.3 (`stylesUntilNU6_3`,
    `stylesFromNU6_3`), a partial size estimate after the formula of the wallet with the transparent
    input bytes, and the layout contexts `partialContext` and `nu8Layout`.
  - The default limits (`defaultLimits`).
  - Amounts (`zat`).
  - Inputs of `balanceInMode` (`oneNoteInputs`).
  - The two properties of the partial size estimate (`partialContext_validEstimate`).
  - Notes (`note`).
  - A ZIP 317 rule with the marginal fee `MAX_MONEY / 3` (`thirdRule`).
  - The fixed rule with the fee 10,000 (`fixedRule`).
  - A fixed context of a search with the closure states from NU6.3 that lists one change output in
    Sapling and then one in Ironwood (`evalSearch`).
  - An attempt with the source value pool Ironwood (`ironwoodAttempt`).
  - The lock classes of attempts (`unlockedAlone`, `unlockedFirst`, `lockedAlone`, `lockedFirst`).
  - A note list with an empty remainder (`listWith`).
  - Written-out note lists with unlocked notes alone, empty for the admitted-locked lock class alone
    (`unlockedLists`).
  - The notes of each value pool (`notesOf`).
  - A fixed context of the function for a request (`requestSearch`).
  - Two attempts of it (`payIronwood`, `generalSapling`).
  - A fixed context of the function for a request with the ZIP 317 rule whose change strategy lists
    change in Sapling for every set of source value pools with Sapling (`paySearch` with its
    guarantees).

#### [`InputSelection/Examples/PoolSetFixtures.lean`](InputSelection/Examples/PoolSetFixtures.lean)

The sets of all value pools but one that several example modules use (`notIronwood`, `notOrchard`).

#### [`InputSelection/Examples/BoundaryFixtures.lean`](InputSelection/Examples/BoundaryFixtures.lean)

- The values at the boundary of the range of the mode fee that the modules `FeeErrorCases` and
  `ReportCases` use:
  - An attempt of the function for a request in Sapling with both lock classes
    (`generalSaplingBoth`).
  - Two fixed contexts of the function for a request whose mode fee lies at the boundary of the
    range (`errorMemoSearch` with a change memo, and `stepSearch` without one), and note lists with
    one Sapling note of `4 * (MAX_MONEY / 5) + 1` (`boundarySaplingLists`).

#### [`InputSelection/Examples/SettingsFixtures.lean`](InputSelection/Examples/SettingsFixtures.lean)

The settings of rule V1 with the dust action, the policy dust threshold and the cap as arguments,
without a change memo (`settingsWith`).

#### [`InputSelection/Examples/SplitFixtures.lean`](InputSelection/Examples/SplitFixtures.lean)

The splits that several example modules use: change outputs and change modes with two or more change
outputs (`splitOutputs`, `splitOf`), and a full request whose unswept proposal has a split in
Orchard, with the closure states from NU8 (`closedSourcesSearch` with its guarantees,
`hundredOrchardLists`, `orchardAttempt`, `orchardSplitEleven`).

#### [`InputSelection/Examples/ChangeStrategyFixtures.lean`](InputSelection/Examples/ChangeStrategyFixtures.lean)

Change strategies with a P2PKH change output and a post-quantum change output (`strategyWith`),
source summaries (`withoutNotes`, `coinbaseWith`, `besideInput`), and the empty set of value pools
(`noPools`).

#### [`InputSelection/Examples/TransparentFixtures.lean`](InputSelection/Examples/TransparentFixtures.lean)

- Transparent input classes (`p2pkh`, `p2pkhCoinbase`, `otherLegacy`, `otherCoinbase`, `pqSingle`).
- Transparent change outputs (`p2pkhChange`, `p2shChange`, `pqChange`) and a change mode with one
  (`p2pkhMode`).
- The input sizes of transaction versions 6 and 7 (`v6InputSize`, `v7InputSize`) with layout
  contexts (`v6Layout`, `v7Layout`).
- Transparent parts written out (`legacyAndPq`) and the layout with no shielded bundle
  (`transparentOnly`).
- The standard rules with the marginal fee 1,000 from NU8 and before (`fromNU8Rule`,
  `beforeNU8Rule`).
- A rule with 17 output bytes for one logical action (`outputRule17`).
- Spend counts with transparent inputs (`transparentCounts`, `countsAt`).
- The candidate with one transparent input (`oneInput`).
- A spendable transparent output (`output`), at one address for each kind and size slot unless an
  example gives another number.
- Payouts with two transparent payments of 25,000 (`twoTransparentPayments`).
- The P2PKH classes as the classes with a known input size (`p2pkhSizeKnown`).
- The transparent sources with given permitted classes and one receiver that is not ephemeral
  (`classSources`).

#### [`InputSelection/Examples/NoChangeFixtures.lean`](InputSelection/Examples/NoChangeFixtures.lean)

- Change modes without a change output (`noChangeThenP2pkh`, `noChangeThenIronwood`,
  `noChangeLast`).
- Fixed contexts with two transparent payments of 25,000 (`noChangeSearchWith`, `noChangeSearch`
  with its guarantees).
- Lists of two Ironwood notes (`twoIronwood`).
- The default limits with a limit of 1 on the Sapling bundle (`saplingLimitOne`).
- Whether a search has no result, with the surpluses of its two records (`recordsOf`).

#### [`InputSelection/Examples/PaddingFixtures.lean`](InputSelection/Examples/PaddingFixtures.lean)

The values that the example modules of the paddings use: paddings with a given minimum (`minimumOf`,
`requiredOf`), the numbers of a bundle layout (`numbers`), and a layout context with the minimum 4
for Ironwood (`ironwoodFourLayout`).

#### [`InputSelection/Examples/NoteListFixtures.lean`](InputSelection/Examples/NoteListFixtures.lean)

The spendable notes of one value pool in both lock classes with notes of equal value, a note worth
exactly the floor, a note worth 0 and notes worth less than the floor (`view`), for the modules
`NoteListCases` and `BothClassAnswerCases`.

#### [`InputSelection/Examples/AttemptListFixtures.lean`](InputSelection/Examples/AttemptListFixtures.lean)

- A view with Sapling and Ironwood in both lock classes, with two notes of equal value in the two
  lock classes of Ironwood, and two dust notes: one worth exactly the floor and one worth 500
  (`view`), its source value pools Sapling and Ironwood (`saplingAndIronwood`).
- The parameters of a search (`params`).
- The eligible notes of an attempt with both lock classes (`attempt4`), for the modules
  `AttemptListCases`, `RangeTestCases`, `OutputListCases` and `OutputViewCases`.

#### [`InputSelection/Examples/OutputSetFixtures.lean`](InputSelection/Examples/OutputSetFixtures.lean)

Input sizes of 150 and 200 bytes for the two legacy size slots (`sizes150And200`), three outputs of
these classes (`threeOutputs`), fixed contexts with given source classes and a byte budget
(`outputSearch`), lists of a search with outputs written out (`outputLists`), and the outpoints of a
list of sets (`outpointsOf`).

#### [`InputSelection/Examples/OutputPaymentFixtures.lean`](InputSelection/Examples/OutputPaymentFixtures.lean)

- Payouts with one payment (`ironwoodPayoutOf`, `transparentPayoutOf`).
- A view with the notes of one value pool and transparent outputs (`viewWith`).
- A layout context whose size estimate counts the transparent outputs (`outputBytesLayout`).
- The fixed context of a payment with transparent sources (`outputPayment`, `withSizes`,
  `withoutShieldedReceiver`).
- One such context with the notes of a candidate (`outputPaymentSearch`, `ironwoodThirty`).
- Change strategies (`toP2pkh`, `withoutTransparentChange`, `withP2pkhChangeAlone`,
  `withoutReceivers`).
- The lists and the value of a request for a view (`listsFor`, `proposalFor`).
- A proposal with given inputs and change (`paymentProposal`).

#### [`InputSelection/Examples/ExactPaymentFixtures.lean`](InputSelection/Examples/ExactPaymentFixtures.lean)

The values that the examples of exact payments from notes use: the outcome of a request that spends
one Ironwood note (`paid`), a payment with a fixed fee (`fixedFeePayment`), and two payments for
which the mode fee is higher with a change output than without one (`twoPayments`), also with the
change modes of a change strategy (`listedPayments`).

#### [`InputSelection/Examples/AttemptFixtures.lean`](InputSelection/Examples/AttemptFixtures.lean)

- The values that the example modules of the attempts use:
  - Fixed contexts with the closure states from NU8 (`nu8Search`) and from NU5 until NU6.3
    (`untilNU6_3Search`), with their guarantees (`nu8Search_guarantees`,
    `untilNU6_3Search_guarantees`).
  - Note lists written out by their counts for each lock class, the list for both lock classes with
    the counts of both (`listsOf`).
  - The attempts of each kind (`paymentAttempt`, `generalAttempt`).

#### [`InputSelection/Examples/RoundFixtures.lean`](InputSelection/Examples/RoundFixtures.lean)

The fixed context `oneSearch` with the input sizes of version 7 (`sizedSearch`), P2PKH outputs
(`p2pkhOutput`), a round with the unlocked class (`unlockedRound`), and Ironwood as the value pool
of every group (`ironwoodPools`).

#### [`InputSelection/Examples/OneSourceFixtures.lean`](InputSelection/Examples/OneSourceFixtures.lean)

- A fixed context with the guarantees that lists one change output in Ironwood for the attempt in
  the value pool of the payments and one in Sapling and then one in Ironwood for every other attempt
  (`oneSearch`), the same with a change memo (`oneMemoSearch`).
- The attempt of the kind `paymentPool` with the only source value pool Ironwood (`paymentIronwood`,
  from `ironwoodAttempt` of the module `Fixtures`).
- Written-out note lists of Ironwood notes (`ironwoodLists`).
- The notes of a candidate in Ironwood (`ironwoodOnly`).

#### [`InputSelection/Examples/RequestFixtures.lean`](InputSelection/Examples/RequestFixtures.lean)

- Written-out note lists with notes of both lock classes, the lists for both lock classes being the
  oldest-first concatenation and the merge by value (`classNotes`, `twoClassLists`).
- The lists of one Ironwood note (`oneIronwood`).
- The lists of one Sapling note and one Ironwood note (`oneSaplingOneIronwood`).
- Attempts in Ironwood with one lock class and with both, and in Sapling and Ironwood
  (`generalIronwood`, `payIronwoodBoth`, `generalSaplingIronwood`).
- A fixed context with its guarantees whose change goes to a value pool in the first stage of
  closure, for a payment of any value (`closedChangeSearch`, `closedChangeSearch_guarantees`).

#### [`InputSelection/Examples/FreeOutputFixtures.lean`](InputSelection/Examples/FreeOutputFixtures.lean)

A fixed context of a payment with a ZIP 317 rule and a number of grace actions (`gracePayment`), a
class of post-quantum coinbase outputs (`pqCoinbase`), a change strategy with shielded change
(`toShielded`), the proposals of the examples for any fee (`proposalWithFee`), and a fixed context
with the dust action `addDustToFee` (`dustToFee`).

#### [`InputSelection/Examples/SweepFixtures.lean`](InputSelection/Examples/SweepFixtures.lean)

- The values that the example modules of sweeps use:
  - A fixed context with the guarantees (`sweepSearch`, `sweepSearch_guarantees`).
  - Lists with splits for no further note (`noSplits`).
  - The result of a request with one Ironwood note (`resultNotes`, `resultLists`, `resultBalance`).
  - Sweep plans for Ironwood with at most 4 logical actions (`planOf`), one with three dust notes
    (`threeNotes`, `threePlan`), and those with one note (`onePlan`).
  - A view with a sweep plan from its notes (`sweepView`, `viewList`, `viewPlan`).
  - A result with one Ironwood note of 47,500 and a list of two notes of 100 (`smallNotes`,
    `smallBalance`, `firstList`).

#### [`InputSelection/Examples/AllFundsFixtures.lean`](InputSelection/Examples/AllFundsFixtures.lean)

- The values that the example modules of all-funds requests use:
  - A fixed context (`allFunds`).
  - A fee rule with ten grace actions (`graceTen`).
  - A send-max beside other payouts (`sendMaxBeside`).
  - A send-max of notes (`sendMaxNotes`).
  - A shielding with the dust action, the fee rule and the threshold as arguments (`shieldAbove`),
    one with a fixed fee (`shieldP2pkh`).
  - A coinbase shielding (`shieldCoinbase`).
  - A send-max of outputs with a byte budget (`sendMaxOutputs`) and the counts of its outputs
    (`legacyCounts`).
  - A view with outputs alone (`viewOf`), one with two outputs of each of two classes
    (`fourOutputsView`).
  - Lists of written-out notes and of outputs from a view (`notesAndOutputs`).
  - Written-out lists of notes (`notesByValue`, `orchardAndIronwood`, `fiveNotes`,
    `threeOfFiveNotes`), the last two of a view with five notes (`fiveNotesView`) for the send-max
    of notes and for that with a smaller bundle limit (`sendMaxThree`).
  - A send-max with a ZIP 233 amount (`sendMaxZip233`).
  - A proposal for the comparison with a result (`allFundsProposal`).
  - The properties of the size estimate (`outputBytesLayout_validEstimate`,
    `outputBytesLayout_coversTransparentInputs`).

#### [`InputSelection/Examples/AllFundsFailureFixtures.lean`](InputSelection/Examples/AllFundsFailureFixtures.lean)

- The requests that the examples of all-funds requests without a proposal use:
  - A shielding with room for one output (`shieldRoomForOne`).
  - A send-max with a bound that excludes its first class (`noP2pkh`, `secondClassOnly`).
  - A coinbase shielding with a byte budget (`shieldCoinbaseWithin`).
  - A send-max with three other payments and a high marginal fee (`fourPayments`) with its lists
    (`feeErrorLists`).
  - A send-max of notes with the cap 0 of Sapling (`saplingCapZero`) with a view and its lists
    (`oneSaplingNote`, `oneSaplingNoteLists`).
- Reports of storage (`noReports`, `lockedReport`).

### Examples: Rules of a transaction

#### [`InputSelection/Examples/ClosureStates.lean`](InputSelection/Examples/ClosureStates.lean)

The order between the closure states under the consensus rules from NU5 until NU6.3, from NU6.3 and
from NU8, and examples of the rules of the first stage of closure, of the second stage of closure
and of the state "not active".

#### [`InputSelection/Examples/RuleV2Cases.lean`](InputSelection/Examples/RuleV2Cases.lean)

Examples of transactions for which rule V2 holds or does not hold, among them each form, an input
from outside a value pool in the first stage of closure of every input class, and the hypotheses of
form 2.

#### [`InputSelection/Examples/RuleV1Cases.lean`](InputSelection/Examples/RuleV1Cases.lean)

Results of rule V1 for one change output under each dust action, with and without a change memo, the
change thresholds, results for splits, and an example of rule V1 after rule V2.

#### [`InputSelection/Examples/AdmissibleCases.lean`](InputSelection/Examples/AdmissibleCases.lean)

Candidates on both sides of rules V3, V0, V2 and V1, admissible and sufficient candidates, and two
contexts with change only in a value pool in the first stage of closure, one with the guarantees and
one without them (`orchardSourceContext`), in which rule V2 fails for an input from outside that
value pool.

#### [`InputSelection/Examples/GuaranteeCases.lean`](InputSelection/Examples/GuaranteeCases.lean)

- Contexts that each break one guarantee of a context of the rules, with a payment in the second and
  in the first stage of closure.
- A context with a payment of the value zero in the first stage of closure, in which a candidate is
  admissible (`brokenZeroFirstStagePayment`).

#### [`InputSelection/Examples/BalanceCases.lean`](InputSelection/Examples/BalanceCases.lean)

Calls of `balanceInMode` that return each error, calls in which two tests fail, the amounts that the
errors carry at the boundary of the range, the value pool of the error `closedPoolDeposit`, which is
the same with a greater input total of that value pool, and results for one change output under each
dust action, two of them with a change memo, for a split and with a ZIP 233 amount.

#### [`InputSelection/Examples/ChangeModeBalanceCases.lean`](InputSelection/Examples/ChangeModeBalanceCases.lean)

- Calls of `balanceInMode` for a change mode without a change output, with a shielded, a P2PKH and a
  post-quantum successor and without a successor (`contextWith`, `noChangeThenPostQuantum`):
  - A candidate that pays exactly.
  - Surpluses that the wallet adds to the fee, and surpluses that it does not admit: where the fee
    plus the surplus equals the auxiliary fee, also with the dust cutoff 0, where it is one zatoshi
    less, at the dust cutoff of the successor (`standard`, `classThreshold`), and where the surplus
    equals the cap.
  - The fee argument (`fee`), and an auxiliary fee that is present (`aux`) or absent.
  - Each error, and rule V2 for a payment in a closed value pool and for a spend in a value pool
    that is not active.
- Calls of `balanceInMode` for a split in Orchard, for a split in Sapling with the whole amount
  beyond the least values in the first change output, for a P2SH change output and for a
  post-quantum change output.

#### [`InputSelection/Examples/ClosedPoolCases.lean`](InputSelection/Examples/ClosedPoolCases.lean)

- Closed value pools that hold no payment:
  - The payments and the outputs in a closed value pool.
  - Rule V2 at a value pool to which the change does not go and for change in an open value pool.
  - Rule V2 for change in a value pool in the first stage of closure, also without payouts and with
    the mode fee 0 (`freeOrchardContext`).
  - The value pool of the error `closedPoolDeposit`.
  - A request with its change in its only source value pool, in the first stage of closure, with the
    report "closed value pool" for a payment of the value zero, and with a result for one zatoshi
    more.
- The theorems about the report, about the minimum fee of its fee rule and about a result for lists
  that agree with a view (`ironwoodView`, `ironwoodView_agreesWith`).
- The attempt in the value pool of the payments, with its shielded change in that value pool, or in
  another one when the account cannot receive change there, and with rule V2 for every candidate
  with the source value pool of the attempt that passes rule V3 (`paymentPoolSearch`,
  `saplingChangeSearch` and `transparentOnlySearch`, each with its guarantees).

#### [`InputSelection/Examples/SourceSummaryCases.lean`](InputSelection/Examples/SourceSummaryCases.lean)

- Input classes with coinbase outputs and with post-quantum outputs.
- The source summaries of a candidate of notes, of the candidate of a list of notes for each value
  pool, and of candidates with one Ironwood note and one transparent input (`noteAndInput`).
- Candidates with the same source classes.
- Source summaries whose facts do not agree, which no candidate has.
- Candidates with and without the notes of Ironwood as their only source class.
- A context whose list depends on the coinbase outputs (`coinbaseContext`), in which two candidates
  have the same source value pools and differ in rule V3, with rule V3 as a function of the source
  summary.

#### [`InputSelection/Examples/SuccessorTableCases.lean`](InputSelection/Examples/SuccessorTableCases.lean)

- A change mode without a change output and its successor with one shielded change output, without a
  change memo: the result of rule V1 for the first of them that admits its surplus as a table
  (`tableResult`), checked over a range of surpluses and policy dust thresholds under each dust
  action, for two differences of the mode fees.
- A request that the wallet refuses under every dust action, because the change output would hold
  exactly 0 and the surplus without it is above the cap (`highFeePayment`), with its report also for
  a limit that the change output breaks.

### Examples: Layout, limits and fees

#### [`InputSelection/Examples/BundleFormCases.lean`](InputSelection/Examples/BundleFormCases.lean)

- The form of a bundle for each style, each closure state and an input from outside, and the numbers
  of a bundle with separate spends and outputs in the two forms.
- The Sapling bundle, the mode fee and the sum of the ZIP 218 numbers of a transaction with one
  Sapling note for each closure state of Sapling (`withSapling`, `valuesOf`), with another input for
  the states in which a transaction can spend the note, and without a Sapling note while Sapling is
  not active.
- The Orchard and Ironwood bundles, which are the same for each closure state of Orchard.
- The first Sapling spend beside Ironwood notes, by
  `BundleLayout.firstSpendActions_spendsAndOutputs_realOutputsOnly`.
- The form under rule V2, by `LayoutContext.layout_of_realOutputsOnly` and
  `LayoutContext.form_eq_padded_of_changePool`, and the spends and the outputs of a bundle by
  `LayoutContext.layout_outputs` and `LayoutContext.layout_outputs_of_ruleV2`.
- A mode fee that falls with the first input from outside Sapling.
- The caps for each closure state, and 299 Sapling notes that break the limit alone and not beside
  an Ironwood note.
- A Sapling output beside an input from outside, which rule V2 refuses.

#### [`InputSelection/Examples/LayoutCases.lean`](InputSelection/Examples/LayoutCases.lean)

- The styles of the bundles from NU5 until NU6.3 and from NU6.3.
- The layout of bundles of each style.
- The layout of a transaction that crosses value pools.
- The change of the logical actions with one more spend.
- Payments in a bundle with separate actions.
- Layouts that break one limit each and a layout within all limits, with the byte budget respected.
- The first limit that a layout breaks.
- A split that breaks the Sapling limit.
- The caps with the default limits.
- The empty bundle of a value pool that is not active.

#### [`InputSelection/Examples/TransparentFeeCases.lean`](InputSelection/Examples/TransparentFeeCases.lean)

- The input actions of six transparent parts from NU8 and before NU8.
- The output actions as the greater number.
- One, two and three P2PKH inputs with the grace actions hiding a rise and the floor attained at a
  count that is not a multiple of the divisor.
- The projection of the layout onto the transparent input classes.
- The first input of a transparent input class.
- One more input of a class of notes and of a transparent class.
- The surplus after the first input of a transparent class.
- The floors of the classes with the floor of a legacy class for every positive weight
  (`legacy_transparentInputFloor`).
- A bound of the floor from a bound of the mode fee.
- The attainment of the floor.

#### [`InputSelection/Examples/FeeCases.lean`](InputSelection/Examples/FeeCases.lean)

- The fees of the ZIP 317 rule with the marginal fees 5,000 and 1,000 and of a fixed rule.
- The minimum fee and the cap `maxSurplusToFee`.
- The cap of the standard rule against the cap of a fixed rule.
- A transparent part with three outputs.
- A transparent payment with the ephemeral output of ZIP 320 from the payouts to the fee
  (`zip320Context`).
- The mode fee for Ironwood spends with one and with two change outputs.
- The first spend of an empty bundle next to one more spend in a source value pool, with Sapling
  open and in the first stage of closure.
- A mode fee that falls with a first Ironwood spend.
- A rule with more grace actions than the padding of a bundle.
- The checked mode fee at the boundary of the range with `balanceInModeUnder`.
- An admissible candidate with `balanceInModeUnder`.
- One more note in a source value pool.

#### [`InputSelection/Examples/PaddingCases.lean`](InputSelection/Examples/PaddingCases.lean)

- The layout of an action bundle for the default padding and for the minimums 1, 4 and 0.
- An empty bundle that the padding requires with the fee and the ZIP 218 numbers of a transaction
  that has it.
- The logical actions that the first spend adds for each padding.
- An action bundle without a real output for two paddings.
- The cap of Ironwood under two paddings with a candidate at the cap.
- Counterexamples for theorems whose hypothesis on the padding is left out.
- The grace theorem with the minimum 0 and 1 grace action.
- The first spend of a required bundle under every fee rule, and a mode fee that falls with it.

#### [`InputSelection/Examples/PaddingSearchCases.lean`](InputSelection/Examples/PaddingSearchCases.lean)

A search of a request (`zip317Search`, `paddedSearch`) whose result differs under the minimum 4 for
Ironwood, and a request (`requiredNotActiveSearch`) whose layout would have a bundle of dummy
actions in Ironwood, which is not active, and which fails the check of the required bundles.

### Examples: Lower-bound modes and the most valuable notes

#### [`InputSelection/Examples/LowerBoundCases.lean`](InputSelection/Examples/LowerBoundCases.lean)

- Candidates with more value under the ZIP 317 rule with the closure states from NU8.
- Form 2 with more value in the only source value pool.
- Rule V2 with more value for a candidate that fails rule V0.
- No input from outside the value pool of the change for one note in the first stage of closure.
- Counterexamples for hypotheses of `sufficient_of_totals_le`.
- One more note in a source value pool under the ZIP 317 rule and under a fixed rule, also a note
  worth exactly the floor.
- One counterexample each for the fee rule and for the range in `sufficient_of_addNote`.
- One more note in the value pool of the change, in the first stage of closure.
- An admissible candidate that is not admissible with more value.

#### [`InputSelection/Examples/NoteCases.lean`](InputSelection/Examples/NoteCases.lean)

- Eligible notes in Sapling and Ironwood with notes of equal value (`twoPoolNotes`), these notes in
  the order in which storage lists the notes of one lock class most valuable first
  (`twoPoolByValue`).
- A test by `#guard` that `EligibleNotes.byValue` returns that order.
- Three selections with the same spend counts and their candidates.
- A selection with the same notes in another order.
- Two arrangements ordered most valuable first that differ in the order of notes of equal value.
- A sufficient selection and the candidate of the most valuable notes with the same spend counts.
- The test of a search and a spend count for which its converse direction fails without the bound on
  the spend counts.
- A selection with no note in a source value pool of the attempt.
- A spend count greater than the number of eligible notes.
- The all-notes candidate.
- One counterexample each for an admissible selection that is not sufficient, and for eligible notes
  worth more than `MAX_MONEY` in all.

#### [`InputSelection/Examples/SelectionCases.lean`](InputSelection/Examples/SelectionCases.lean)

- An attempt with the source value pool Ironwood, two eligible notes and two P2PKH outputs that
  every candidate of the attempt spends (`notesAndOutputs`):
  - The candidate of a selection.
  - The sum of its input totals.
  - The candidate with one more note.
  - The input totals of two selections in a transparent input class.
  - The most valuable note.
  - The bound `MAX_MONEY` on the total value for the two notes with one output worth `MAX_MONEY` in
    place of the two outputs, and for the two notes alone.

### Examples: Least counts and families

#### [`InputSelection/Examples/FamilyCases.lean`](InputSelection/Examples/FamilyCases.lean)

- The binary search on small ranges, for predicates kept upward, for a predicate that no count
  satisfies, for an empty range, for two predicates that are not kept upward, and for two predicates
  that agree on the range.
- The number of evaluations on a range of 300 counts.
- A family in the order of the positions and the family of the most valuable notes over the same
  eligible notes (`ageNotes`), the member with the count 0 and a member with a count above the
  length of the list, a family whose list holds the first notes of another list, and the least
  sufficient counts under a fixed fee.
- Under a limit on the sum of the ZIP 218 numbers and under a size bound of the partial size
  estimate, a sufficient selection within the limits, the member with the least sufficient count of
  the family of the most valuable notes within the limits, and the member with the least sufficient
  count of the other family outside them, so that no member of that family is sufficient and within
  the limits.
- A range that excludes the witness.
- A family under the standard ZIP 317 rule in which one more note raises the mode fee.
- A family whose checked mode fee is absent at its only count.

#### [`InputSelection/Examples/SearchStepCases.lean`](InputSelection/Examples/SearchStepCases.lean)

- The step of a binary search for a change mode without a change output and for one with a change
  output, on one Ironwood note for two Ironwood payments:
  - Inputs below the payouts and the mode fee.
  - Inputs that pay exactly.
  - A surplus that rule V1 refuses without a change output, for which the step returns `.ok true`.
  - Inputs that are sufficient with a change output.
  - A fee rule whose mode fee is not an amount (`unavailableFee`), for which the step returns the
    error of the fee rule for both change modes.
- The theorems of the step for the two kinds of change modes, instantiated.

#### [`InputSelection/Examples/CoveringCountCases.lean`](InputSelection/Examples/CoveringCountCases.lean)

- Requests that need notes of two value pools, with the lists of a change strategy and without a
  change memo.
- Most need a Sapling note and Ironwood notes (`twoPoolLists`), and those of `successorPayment` need
  a Sapling note and Orchard notes (`orchardLists`).
- Most examples show the least counts that the binary searches return.
- The examples:
  - Under `addDustToFee`, two requests in which one Ironwood note covers and its surplus becomes
    fee, where the least sufficient count with a change output is 2 (`largerPayments`, and
    `listedPayments` of the module `ExactPaymentFixtures`).
  - An exact payment, for an account that can receive change, for one that can receive none, and
    with a change threshold that is not an amount (`outOfRangePayment`).
  - A member that covers and that the wallet refuses, after which the search goes on.
  - A member whose inputs pay exactly for the change output of the successor, which the wallet
    evaluates only as the all-notes candidate, so that a further note makes the request fail
    (`successorPayment`).
  - A payment from a Sapling note and two Orchard notes with change in Ironwood, with the notes, the
    fee and the change of the result.
  - A least covering count of 2.
  - A member with the surplus 0 that does not cover.
  - The theorem about the result of a family, instantiated for an exact payment.

### Examples: Lists from storage

#### [`InputSelection/Examples/NoteListCases.lean`](InputSelection/Examples/NoteListCases.lean)

- The examples with the spendable notes `view` of the module `NoteListFixtures`:
  - The sorted qualifying set of each order, proved by the uniqueness of a list in an order and
    tested once by `#guard`.
  - A list ordered most valuable first that is not in the order `mostValuableFirst`.
  - A query with `maxValue`.
  - A result shorter than `maxNotes`.
  - The two queries of a search with a cap below, equal to and above the number of eligible notes,
    and the dust notes in their results.
  - A remainder without a total value, because its notes are worth more than `MAX_MONEY`, and a
    remainder with a total value whose sum with the value of the result exceeds `MAX_MONEY`, with
    the checked totals of these two note lists.
  - A query with the bound `maxNotes` equal to 0.
  - An oldest-first query without the bound of the floor, whose result holds dust notes in place of
    eligible notes.
  - Two queries that differ only in the order.
  - Two queries of a search whose remainders have no common note.
  - Two lock classes for which the two queries of a search have the same qualifying set.
  - Queries for disjoint lock classes.
  - The spendable notes without given positions and without the positions of a result.
  - A call with a repeated query.
  - The same notes in another order.
  - Eligible notes of an attempt from the eligible notes of a lock class.

#### [`InputSelection/Examples/BothClassAnswerCases.lean`](InputSelection/Examples/BothClassAnswerCases.lean)

- The examples of queries for both lock classes with the spendable notes `view` of the module
  `NoteListFixtures`:
  - The answer by value with a bound that cuts notes of both lock classes, with its remainder,
    against the function `NoteList.mergeLockClasses` of the answers for each lock class by `#guard`.
  - The bound 1.
  - The order by age with the admitted-locked lock class first.
  - The order least valuable first.
  - The list for the preferred lock class alone that the list for both lock classes does not
    determine.
  - A remainder whose total value is absent for both lock classes although it is present for each.
  - A remainder for both lock classes whose total value is absent although the total values of the
    remainders for each lock class add to exactly `MAX_MONEY`, because the note that the bound cuts
    off enters it.
  - The qualifying set of a query for one lock class as part of that for both.

#### [`InputSelection/Examples/AttemptListCases.lean`](InputSelection/Examples/AttemptListCases.lean)

- The examples with the view `view` of the module `AttemptListFixtures`:
  - The lock classes of the attempts of the policies.
  - The eligible notes of attempts under each choice of the preferred lock class.
  - The lists by value with the caps 3, 4, 6 and 8 and the lists by age with the caps 3 and 4, with
    the unlocked lock class first, and the list by value with the cap 3 and the list by age with the
    cap 4 also with the admitted-locked lock class first, with the ordered lists proved by the
    uniqueness of the order of the eligible notes of an attempt, and of the two notes worth 5,000
    the note of the preferred lock class first, also the admitted-locked note at the position 5
    before the unlocked note at the position 0.
  - An attempt with one lock class.
  - The most-valuable list with its dust notes and its eligible notes.
  - A family from the lists whose least sufficient count, computed from the lists alone, is the
    least sufficient count of the family of all eligible notes by value.
  - The note lists of the attempt with both lock classes as the notes of `NoteList.mergeLockClasses`
    of the answers for each lock class.
  - Runs by `#guard` of the functions of the wallet on the lists.

#### [`InputSelection/Examples/OutputViewCases.lean`](InputSelection/Examples/OutputViewCases.lean)

- A view with transparent outputs in both lock classes (`outputView`): the order of the outputs of a
  class, the lists of a search with a cap, the total value of the eligible outputs, and lists that
  agree with the view, also for given lock classes alone.
- The theorems about the sort of a list of outputs.

#### [`InputSelection/Examples/OutputListCases.lean`](InputSelection/Examples/OutputListCases.lean)

The view of the module `AttemptListFixtures`, and an attempt in which every candidate spends a P2PKH
output and a post-quantum output (`twoOutputs`): the total value of its eligible notes and outputs,
its all-notes candidate from the lists, the members of its families from the lists, and the least
sufficient count of the family by value with the outputs and without them.

#### [`InputSelection/Examples/RangeTestCases.lean`](InputSelection/Examples/RangeTestCases.lean)

- The examples with the view `view` of the module `AttemptListFixtures`:
  - The counts from the lists.
  - The numbers of the all-notes candidate above the caps.
  - Note lists of the attempt that hold every eligible note when the count equals the cap.
  - The test of the range passing, failing by the sum, failing by a remainder without a total value,
    and failing by the remainder of the list for both lock classes whose total value is absent
    although the totals for each lock class are present.
  - Lists that are not those of a view, for which the test for the lock classes of the policy alone
    passes and the test of the range fails, because the list for the preferred lock class alone has
    a remainder without a total value.
  - Lists that are not those of a view whose most-valuable lists the test of the range does not
    bound (`heavyMostValuableLists`).
  - A value pool with the cap 0, whose notes do not enter the test of the range.
  - One counterexample each for the hypotheses on the source value pools and on the lock classes of
    an attempt.
  - A value pool with eligible notes in the other lock class alone, whose note list of the attempt
    for the preferred lock class alone is empty.

### Examples: Transparent inputs and outputs

#### [`InputSelection/Examples/SpendableOutputCases.lean`](InputSelection/Examples/SpendableOutputCases.lean)

- A function on the input classes from one function on the value pools and one on the transparent
  input classes (`twoAndThree`), with its comparison and its sum.
- The numbers and the total values of the outputs of a list with two P2PKH outputs and one
  post-quantum output (`threeOutputs`).

#### [`InputSelection/Examples/ThresholdCases.lean`](InputSelection/Examples/ThresholdCases.lean)

- The relay dust thresholds of a P2PKH, a P2SH and a post-quantum change output.
- The input class of an input that spends a change output.
- One threshold of the caller for every change output.
- The default thresholds under the ZIP 317 rules from NU8 and before and under a fixed rule.
- One default threshold for an input size and rates that no one transaction has.
- Payments with a fixed fee under each dust action (`payUnder`):
  - A surplus of 500 with the default thresholds and with the threshold 1,000 of the caller
    (`defaultPolicy`, `payFromNote`).
  - A surplus below and at the relay dust threshold of P2PKH change with the default thresholds
    (`payFromOutput`).

#### [`InputSelection/Examples/TransparentChangeCases.lean`](InputSelection/Examples/TransparentChangeCases.lean)

- One P2PKH change output:
  - Rule V1 for the surplus 0, below, at and above the relay dust threshold, and at the policy dust
    threshold, for each dust action.
  - A surplus above the cap.
  - A change threshold above `MAX_MONEY`.
  - The layout and the mode fee with the change output counted (`twoPaymentsContext`).
  - Rule V3 for another change output.
  - Calls of `balanceInMode`.

#### [`InputSelection/Examples/TransparentRequestCases.lean`](InputSelection/Examples/TransparentRequestCases.lean)

- A fixed context with one P2PKH change output alone as its list of change modes, written by hand,
  with its guarantees (`transparentChangeSearch`):
  - A result with a transparent change output.
  - Reports "change would be dust" below the relay dust threshold and between it and the policy dust
    threshold with the outcome under `allowDustChange`.
  - A report without a change threshold.
  - The theorems on reports and proposals instantiated.
  - The same change mode alone in the list of the attempt in the value pool of the payments, when
    the account can receive change in no value pool.
- The condition of a sweep on the transparent part, for two lists that a change strategy does not
  give (`twoSizeSearch`, `mixedSearch`).

#### [`InputSelection/Examples/BudgetCases.lean`](InputSelection/Examples/BudgetCases.lean)

- The byte budget 300 with legacy classes of 100 and 150 bytes (`smallInputSize`, `smallLayout`,
  `budget300`): the caps 3 and 2, three inputs of 100 bytes within the limits, and two of 100 bytes
  with one of 150 bytes breaking the byte budget first.
- The cap 1,324 of a P2PKH input of version 7 under the default limits.
- A layout context with fixed other bytes (`otherBytes`) for the three cases of the size bound
  alone, the byte budget alone and both, with the size bound first.
- A cap that is not reached.
- The size estimate of `v7Layout` covers the transparent inputs
  (`v7Layout_coversTransparentInputs`), with the cap as an upper bound and a cap of 0.
- One more input of a transparent input class.
- The transparent input bytes as the spend counts grow, in two change modes.
- A candidate of notes with a transparent payment within the byte budget (`transparentPayContext`).
- The report "limit exceeded", whose limit is never the byte budget.

#### [`InputSelection/Examples/OutputSetCases.lean`](InputSelection/Examples/OutputSetCases.lean)

- The sets from outputs of 150, 200 and 150 bytes with a byte budget of 300 and with other budgets.
- The order over classes with equal values and with equal sizes, also for two size slots with the
  same input size.
- The sets with post-quantum outputs.
- A class with the cap 0.
- The theorems about the sets.

#### [`InputSelection/Examples/OutputRoundCases.lean`](InputSelection/Examples/OutputRoundCases.lean)

- The rounds of a request with legacy and post-quantum sources for two groups (`fiveOutputLists`,
  `roundFacts`), also when no legacy output fits the byte budget.
- The last round of each group, also without an attempt.
- A request with a transparent source and without one, for the same lists.
- The theorems about the rounds and the attempts.

#### [`InputSelection/Examples/OutputPaymentCases.lean`](InputSelection/Examples/OutputPaymentCases.lean)

- Payments with transparent inputs, each from a view:
  - A legacy set alone, the first or the second (`twoOutputView`).
  - The last legacy set with a note, also when notes alone would pay.
  - A set with post-quantum outputs (`postQuantumView`).
  - A set alone with a change memo and without one.
  - A coinbase output with a transparent payment and without one (`coinbaseView`).
  - A locked output and an unlocked note for two groups of lock classes (`lockedOutputView`).
  - A request without a result, although one output with the note would pay (`oneInputPayment`),
    without a change memo and with one.
  - A payment from a transparent output and one from a note, with each policy for transparent
    change.
  - The policy `requireTransparentChange` with a change memo and with coinbase outputs, which the
    wallet does not spend: the error when they are the only permitted sources, and three requests
    that other inputs pay.

#### [`InputSelection/Examples/OutputRangeCases.lean`](InputSelection/Examples/OutputRangeCases.lean)

- The test of the range for a note and transparent outputs that are worth more than `MAX_MONEY`
  together (`heavyView`, `twoOutputs`), and without a source class.
- The bound for the last first set of a group.

#### [`InputSelection/Examples/RoundCases.lean`](InputSelection/Examples/RoundCases.lean)

- The rounds of a request under two policies.
- The attempts of a round with a transparent output, with and without notes, and of a round without
  an output.
- The attempts of a list of rounds, each with the lock classes and the outputs of its round.
- The order of the rounds and of their attempts.

### Examples: The search

#### [`InputSelection/Examples/BaseListCases.lean`](InputSelection/Examples/BaseListCases.lean)

- The change mode of a successor.
- The list with given change modes with one change output, after a change mode without a change
  output and alone, also for no change mode with a change output.
- Lists with and without a change mode with a change output.
- The theorems about these lists instantiated.

#### [`InputSelection/Examples/ChangeStrategyCases.lean`](InputSelection/Examples/ChangeStrategyCases.lean)

- The value pools of the shielded change for both kinds of attempt, and without a source value pool,
  with an open and a closed fallback value pool.
- These value pools for each closure state of one value pool (`orchardIn`): with its notes as the
  only source class, beside another source value pool, and beside a transparent input of each class.
- The lists for both values of `startsWithoutChange`.
- The list of change modes in each case without a change memo, with the lists that are a change mode
  without a change output alone.
- The list with a change memo in each case, also without a change mode.
- The lists for a value pool in the first stage of closure.
- The post-quantum change output, also for an account that has none.
- The theorem of each case instantiated.
- The lists of a change strategy with another dust action.

#### [`InputSelection/Examples/ChangeStrategyFactCases.lean`](InputSelection/Examples/ChangeStrategyFactCases.lean)

- The theorems about the list of a change strategy instantiated, also for change in the first stage
  of closure beside another source class.
- The closure states from NU8 with a transaction that spends no note, for which the list has at most
  one shielded change mode.
- Requests with the lists of a change strategy:
  - The guarantees (`requestSearch_withStrategy_guarantees`).
  - Rule V3 for two candidates without notes that differ in the coinbase status of their input
    (`transparentSearch`).
  - No P2PKH change output for a post-quantum input with any change strategy.
  - A result for each policy.
  - A request of an account without a shielded receiver, which has a result with transparent change
    unless the policy is `shieldChange`.
  - A request with a change memo that fails the check of the change modes.

#### [`InputSelection/Examples/NoChangeCases.lean`](InputSelection/Examples/NoChangeCases.lean)

- A candidate with one P2PKH input, for a list with a change mode without a change output and one
  P2PKH change output: the evaluation with its records for each dust action (`evaluationOf`), and
  the report with these records (`reportOf`).
- A shielded successor for which the wallet admits the surplus in neither change mode, and one with
  the surplus above the cap.
- A later change mode with a lower mode fee than the successor.
- A list with a split between a change mode without a change output and its successor.
- A change mode without a change output as the only change mode.
- An auxiliary fee that is not available (`unavailableSearch`).
- The successors of a list.
- Rule V3 and sufficiency, and the hypothesis on a change output of `admissible_of_totals_le`.
- The theorems of `NoChangeFacts`, `ListWithSplits.successor_mem` and the mode fee of a successor
  instantiated (`contextOf`).
- The lists of change modes are for tests of the general functions.

#### [`InputSelection/Examples/AttemptCases.lean`](InputSelection/Examples/AttemptCases.lean)

- The caps and the value pools with queries when a value pool is not usable, not permitted, or has
  the cap 0.
- The attempts under each policy for locked notes with eligible notes in three value pools, and
  under some of the policies with eligible notes in one and in two value pools.
- Payouts in one value pool, also a payment of the value zero and a ZIP 233 amount, and payouts with
  a transparent payment, also one of the value zero, with an ephemeral output, or with no payment.
- Two attempts that differ only in their kind.
- A value pool that is a source value pool in the second group alone.
- An attempt of the first group with the kind `general` before the attempt of the second group in
  the value pool of the payments.

#### [`InputSelection/Examples/RequestSearchCases.lean`](InputSelection/Examples/RequestSearchCases.lean)

- The search over the attempts of rounds with transparent outputs that the examples write out:
  - The record of an attempt with an output and a note.
  - The records of an output alone, which stay before those of the attempts with notes of the same
    round, for the next group, and when a later round has another set, also when the change strategy
    lists no change mode for that round.
  - The record of a request as that of the first attempt that sets one.
  - A result of an output alone.

#### [`InputSelection/Examples/AttemptViewCases.lean`](InputSelection/Examples/AttemptViewCases.lean)

- The attempt in the value pool of the payments when the account cannot receive change there, with
  the change modes of a general attempt.
- Attempts that the wallet leaves out because the change strategy lists no change mode, while the
  other attempts of the group remain.
- A value pool with the cap 0.
- Rule V3 for a change strategy that lists only a split.
- The list of a view, by `SearchContext.mem_attempts_iff_of_agreesWith` and by `#guard`, with
  `SearchContext.totalValue_le_of_mem_attempts`.

#### [`InputSelection/Examples/EvaluationCases.lean`](InputSelection/Examples/EvaluationCases.lean)

- With the fixed context `evalSearch` and the attempt `ironwoodAttempt` of the module `Fixtures`,
  and a limit of 1 on the Sapling bundle (`saplingLimitOne` of the module `NoChangeFixtures`):
  evaluations in which the first listed change mode passes, the first fails the limit test or the
  balance test and the second passes, the first passes with a candidate that is admissible and not
  sufficient in it, no change mode passes with a record, a record is set and a later change mode
  passes, a given record is kept, and a given record of the other kind does not take the place of a
  record.
- Under a fee rule with the marginal fee `MAX_MONEY / 3` (`thirdRule` of the module `Fixtures`, and
  `thirdSearch`), the comparison of an evaluation, in which a change mode with an unavailable fee
  fails the limit test and a later change mode passes, with a step for that change mode, which
  returns the error.
- An evaluation that ends with that error.
- An evaluation without an error in which a listed change mode within the limits has an unavailable
  fee (`thirdIronwoodFirst`).
- A check that `evalSearch` does not have the guarantees.
- The binary search with errors on small ranges (`stepFrom`, `stepWithError`).
- The least count by value with errors of a family from written-out note lists (`threeIronwood`).

#### [`InputSelection/Examples/OneSourceCases.lean`](InputSelection/Examples/OneSourceCases.lean)

- Searches:
  - In which the first candidate by age passes.
  - In which no candidate by age passes and a candidate by value does, with a limit on the sum of
    the ZIP 218 numbers below the cap.
  - Under `accumulate` and `preferFewest` on the same notes, with an exact total, admissible and not
    sufficient, under `accumulate`.
  - In which `preferFewest` does not take the fewest notes among admissible candidates
    (`fewestPair`).
  - With no result and a record, and the same notes in both sequences, with a second evaluation of
    the same candidate that changes nothing and a run without the second occurrence.
  - One run within one attempt that ends with an error of the fee rule at a candidate by age and has
    a result under `preferFewest`, in a fixed context with the guarantees (`quarterRule`,
    `quarterModes`, `quarterSearch`, `quarterSearch_guarantees`).
  - With the cap binding, on lists with the remainders that a view gives (`capTwo`, `capped`).
  - Without the all-notes candidate below a limit on the sum (`globalThree`).
  - For the two kinds of attempt with different results.
  - With an exact total that is not the first notes of either order (`globalTwo`).

#### [`InputSelection/Examples/OneSourceModeCases.lean`](InputSelection/Examples/OneSourceModeCases.lean)

- A size estimate that falls when a spend is added (`bumpyEstimate`, `bumpyLayout`,
  `bumpyLayout_coversSpends`), under which the sequence ends before a sufficient candidate within
  the limits.
- An empty selection that is sufficient and within the limits while the search has no result
  (`emptyMemoSearch`).

#### [`InputSelection/Examples/SeveralSourceCases.lean`](InputSelection/Examples/SeveralSourceCases.lean)

- The number of notes of a candidate in each value pool (`noteCounts`) and attempts with two and
  three source value pools (`saplingIronwood`, `saplingOrchard`, `threePools`).
- Searches in which a smaller earlier count has a result when a greater one has none, under a limit
  on the sum of the ZIP 218 numbers, with a transparent payment with an output of 34 bytes
  (`transparentSearch`, `smallerLists`).
- A choice that the wallet leaves out, and a size estimate that falls when a spend is added, under
  which the test that leaves out a choice loses a candidate within the limits
  (`oneSpendBumpEstimate`, `bumpSearch`).
- Two listed change modes with different least counts in both orders of the strategy, in fixed
  contexts with the guarantees and for an attempt of the list (`twoModeSearch`, `twoModeLists`).
- A family by age whose least count breaks a limit while the family by value has a result, and the
  same notes under `accumulate` and `preferFewest` (`youngBigLists`).
- The all-notes candidate with an exact total as the result after no member passes (`exactLists`).
- An attempt with three source value pools and two earlier counts (`threeSearch`, `threeLists`).
- An error of the fee rule in a search for a least count of a change mode that breaks a limit, which
  ends the search before the wallet evaluates a member that would pass, with the record kept, in a
  fixed context with the guarantees and for an attempt of the list (`halfSearch`,
  `halfSearch_guarantees`, `bigLists`, `bigMember`).
- The search within any attempt for one and for two source value pools.

#### [`InputSelection/Examples/OutOfRangeCases.lean`](InputSelection/Examples/OutOfRangeCases.lean)

- A fixed context with the guarantees and a policy dust threshold above `MAX_MONEY`
  (`outOfRangeSettings`, `outOfRangeSearch`): the wallet makes no binary search, which would end
  with the error of the fee rule, and an exact payment passes in the evaluation of the all-notes
  candidate.
- For transparent change, no binary search under `reject` when its dust cutoff is above `MAX_MONEY`,
  and one under `allowDustChange` when its relay dust threshold is an amount.
- A binary search for a change mode without a change output, when no shielded change threshold is an
  amount.
- A change threshold that is an amount for a change mode with a sufficient candidate.

#### [`InputSelection/Examples/AttemptOutputCases.lean`](InputSelection/Examples/AttemptOutputCases.lean)

- An attempt whose candidates spend one P2PKH output (`withOutput`), with the input sizes of version
  7 (`sizedSearch`) and one Ironwood note: its source summary, the spend counts at the caps, the
  mode fee with the output and without it, the search within the attempt, which has a result with
  the output and none without it, and the search with the output alone (`outputAlone`).
- The attempts of a request without a transparent source, whose candidates spend no transparent
  output.
- The transparent outputs that the transaction of a proposal spends.

### Examples: The request and its report

#### [`InputSelection/Examples/NoChangeRequestCases.lean`](InputSelection/Examples/NoChangeRequestCases.lean)

- Requests with Ironwood notes, for a list with a change mode without a change output and one P2PKH
  change output:
  - An exact payment.
  - The reason "the surplus has no destination".
  - A surplus that goes to the fee.
  - The order of the two records (`recordsOf` of the module `NoChangeFixtures`).
  - A record before a result.
  - A change mode without a change output as the only change mode.
  - A search that goes on after an auxiliary fee that is not available, with a result and with a
    report.
  - A dust note that is no free input.
  - A sweep for an unswept proposal without a change output (`shieldedSearch`).
  - The reason "insufficient funds".
  - The theorems on the report and the proposal instantiated, one of them on the lists of a view
    (`dustView`, `dustViewLists`).
- The lists of change modes are for tests of the general functions.

#### [`InputSelection/Examples/RequestCheckCases.lean`](InputSelection/Examples/RequestCheckCases.lean)

- The check of the required bundles: two value pools that fail it, with the first in the pool order
  in the error (`twoFailSearch`).
- The order of the check after the check of the payments and before the check of the change modes.
- A padding that requires the Sapling bundle, which passes the check.
- The value pool that the errors of a payment in a closed value pool and in a value pool that is not
  usable hold (`paymentsIn`).
- The error of one check and of the first check that fails.
- The checks for every dust action.
- A required bundle in a usable value pool that the transaction does not otherwise use, whose result
  has the bundle in its fee and its layout (`orchardRequiredSearch`).
- For the lists of a view (`ironwoodView`), no bundle in the layout of a result in a value pool that
  is not usable (`SearchContext.runRequest_result_noBundle_of_notUsable`).

#### [`InputSelection/Examples/ExactPaymentCases.lean`](InputSelection/Examples/ExactPaymentCases.lean)

- Payments in Ironwood from Ironwood notes with the lists of a change strategy and without a change
  memo:
  - A note that pays exactly, for every policy for transparent change and every dust action
    (`fixedFeePayment`), and the same request with a change memo.
  - The first note alone when a further note is not necessary.
  - An account that can receive no change, and one that can receive transparent change alone, with
    each policy for transparent change, also beside a transparent input.
  - A payment with a higher mode fee with a change output (`twoPayments`), for notes that pay
    exactly without a change output and with one, and for a small surplus above each, under each
    dust action.
  - The notes that pay exactly with a change output, for a request with a change memo.
  - No change output worth 0 without a change memo.

#### [`InputSelection/Examples/StrategyReportCases.lean`](InputSelection/Examples/StrategyReportCases.lean)

- Reports "the surplus has no destination" for a list of a change strategy without a change output:
  - An account without a receiver for a change output, for every policy and dust action.
  - An account with a receiver for Ironwood change alone, with each policy.
  - A coinbase output.
- Two requests whose attempts have lists with and without a change output, with the record from an
  attempt without one (`orchardChangeNotes`, `orchardAndIronwoodNote`) and from the attempt with one
  (`twoLockClasses`).
- The theorems about the value in the report, instantiated.

#### [`InputSelection/Examples/PaymentReportCases.lean`](InputSelection/Examples/PaymentReportCases.lean)

- Payments of notes in Ironwood with the lists of a change strategy and without a change memo, for
  which the mode fee is higher with a change output than without one:
  - The outcome at each edge of the cases for one note, under each dust action, among them the
    reports "insufficient funds", "the surplus has no destination" and "change would be dust".
  - Two candidates with the same spend counts, of which the one with less value is admissible in a
    listed change mode and the one with more value in none.
  - A dust note, which is no free input of a payment without a change output and is one of a payment
    with a change output.

#### [`InputSelection/Examples/RecordLimitCases.lean`](InputSelection/Examples/RecordLimitCases.lean)

- The records of a search when a change output breaks a limit for a candidate, and the report.
- That evaluation gives no record of the surplus without a change output, and the wallet makes the
  all-notes calls only when it keeps no record of either kind.
- The examples:
  - One payment with a limit that the change output breaks (`limitedPayments`), with inputs that pay
    for the change output and with inputs that do not, without a change memo and with one, and the
    same payment within the limits, which has the record.
  - The record of an earlier candidate before a later candidate whose change output breaks a limit
    (`severalNotes`).
  - Two later change modes, of which one breaks a limit and the other fails by its value, also with
    a record of that other one (`twoLaterModes`).
  - An all-notes call that ends the reporting with the error of the fee rule
    (`unavailableChangeFee`).
  - The theorem about the change modes after that of a record, for one request.

#### [`InputSelection/Examples/OutputReportCases.lean`](InputSelection/Examples/OutputReportCases.lean)

- Reports for requests with transparent inputs, each from a view:
  - Each reason but "closed value pool", with a set that is not empty (`payment`).
  - A record of the first set of a group whose last set breaks a limit, of each kind, with the
    outcomes under the other dust actions and with another payment, also for a surplus below the
    relay dust threshold (`smallPaymentOf`, `smallPayment`, `recordView`, `withoutChange`).
  - Records of two sets, of one kind and of both.
  - A short set with a note over the size bound with Ironwood change, and an account that can
    receive change only in a value pool in the first stage of closure (`orchardChangePayment`,
    `orchardChangeView`), each without a change memo and with one. In the last case, the wallet
    makes no attempt.
  - The account of `orchardChangePayment` with the lists of its attempts for the policy
    `transparentChangeAllowed`, and the outcomes with each policy for transparent change.
  - A last set for which the list is a change mode without a change output alone
    (`noPostQuantumChange`, `noShieldedChange`), also with the post-quantum output in another group
    and with a record of the first set.
  - A set without a listed change mode for a request with a change memo, and a class with the cap 0,
    each without an all-notes call.
  - Two requests that have a result without their change memo.

#### [`InputSelection/Examples/TransparentPotentialCases.lean`](InputSelection/Examples/TransparentPotentialCases.lean)

- A request whose only sources are transparent classes (`aloneSearch`): its potential attempts, the
  check of the change modes, and the required amount without a pair for the input sizes that the
  wallet knows.
- The potential attempts of a request with and without a source class, and whether their source
  summaries have a transparent source class.
- The theorems about them.

#### [`InputSelection/Examples/MemoErrorCases.lean`](InputSelection/Examples/MemoErrorCases.lean)

- Requests of an account without shielded change, with P2PKH outputs as the only sources
  (`memoSearch`), with and without a change memo:
  - The error of the change memo.
  - The error of an earlier check.
  - The error of the change memo with the policy `requireTransparentChange` for an account that can
    receive change in every value pool.
  - The error of the coinbase outputs before it when they are the only permitted sources.
  - The error of the change modes for a request without a source.
- The lists of change modes for the two orders of the change memo and the change strategy.
- The theorems about these errors.

#### [`InputSelection/Examples/ReportAttemptCases.lean`](InputSelection/Examples/ReportAttemptCases.lean)

- The attempts of the report, as attempts of the list, and the pairs of the all-notes calls of a
  request.
- The candidate of an entry within the limits as a candidate that the wallet evaluated.

#### [`InputSelection/Examples/SearchCases.lean`](InputSelection/Examples/SearchCases.lean)

- The guarantees of the fixed context `requestSearch` of the module `Fixtures`, which has the fixed
  fee 10,000.
- Requests that each fail one of three checks (the usable value pools of the payments, the change
  modes, and the closed value pools), requests that fail two checks at once (`secondStageSearch`),
  requests with a payment of a positive value and of the value zero in the first stage of closure
  (`firstStageSearch`), and one that fails the test of the range (`overflowLists`).
- A search with a result in the first attempt (`oneIronwood`), with a result in a later attempt
  (`saplingIronwoodLists`), and with no result and a record that holds its attempt (`dustLists`).
- The potential attempts, and requests that pass the check of the change modes and have no attempt,
  without notes and with notes (`orchardOnlySearch`, `saplingOrchardLists`).
- A result of an attempt of the first group with two notes while the attempt of the kind
  `paymentPool` of the second group would have had a result with one note (`preferenceLists`).
- A request under each policy for locked notes (`policyLists`).
- The lists of a view, with completeness without an error and a run by `#guard` (`ironwoodView`,
  `view`, `view_agreesWith`).

#### [`InputSelection/Examples/TransparentCheckCases.lean`](InputSelection/Examples/TransparentCheckCases.lean)

- The checks about transparent outputs and transparent sources:
  - The boundary of the relay dust threshold for a P2PKH output, for a post-quantum output and for
    the ephemeral output of ZIP 320 (`paymentOf`).
  - A request with a transparent payment that permits coinbase outputs, alone and with other sources
    (`sourcesSearch`), and its transparent source classes.
  - The value pools of a request that names no ephemeral receiver.
  - A request that names ephemeral receivers, alone and with other receivers (`receiverSources`),
    with and without a permitted value pool.
  - The error of such a request with coinbase outputs as its only permitted transparent sources,
    with one receiver and with two.
  - The check of the change modes for one ephemeral receiver alone and for a request without a
    source.
  - A request in which given checks fail (`failing`, `errorsInOrder`), with the checks that fail
    when each error is the first (`passed`), and the error of the first check for each adjacent pair
    of the order.

#### [`InputSelection/Examples/FeeErrorCases.lean`](InputSelection/Examples/FeeErrorCases.lean)

- A search that ends with an error of the fee rule before an attempt that would have had a result,
  in the fixed context `errorMemoSearch` of the module `BoundaryFixtures`, which has the guarantees,
  on lists that agree with a view by `#guard` (`errorMemoSearch_guarantees`, `errorLists`,
  `errorView`).
- The same lists with the lock classes exchanged, for which no call of the searched attempts returns
  the error of the fee rule while a call of a later attempt does (`swappedErrorLists`,
  `swappedErrorView`, `swapped_searched_not_feeErrorCall`, with the attempt `generalSaplingBoth` of
  the module `BoundaryFixtures`).
- An attempt with one source value pool whose search has a result, so no call of it returns the
  error of the fee rule, while a search for a least count that the wallet never runs there would,
  with the fixed context `stepSearch` and the note lists `boundarySaplingLists` of the module
  `BoundaryFixtures` (`boundarySapling_not_feeErrorCall`).

#### [`InputSelection/Examples/ReportCases.lean`](InputSelection/Examples/ReportCases.lean)

- Fixed contexts with the guarantees (`dustSearch`, `limitSearch`, `excludeSearch`, `zip317Search`,
  `boundarySearch`, each with its guarantees), the limit 1 on the Orchard bundle
  (`orchardLimitOne`), and written-out note lists (`shortLists`, `orchardLists`,
  `smallIronwoodLists`, `splitLists`, `emptyLists`).
- A search without a result with a record, whose report is "change would be dust" while an all-notes
  call would end with the error of the fee rule, and the same note worth 2 less without a record,
  whose report is that error.
- One request with no result for each of the reasons "limit exceeded", "closed value pool" and
  "insufficient funds", with the entries of the calls.
- The choice from entries built by hand (`tooLowEntry`, `passingEntry`):
  - The least rank at the second entry, two entries of equal rank, an absent required amount after a
    present one, a list for which no reason applies, and the first entry that covers the payouts and
    breaks a limit after one that covers them within the limits (`manySpendsEntry`).
  - A surplus from an entry within the limits (`refusedEntry`).
- Requests with no attempt, with the least value over the potential attempts and with an absent
  required amount.
- A result and an error of the search through the function for a request with its report.

#### [`InputSelection/Examples/ReportClaimCases.lean`](InputSelection/Examples/ReportClaimCases.lean)

- Fixed contexts with the guarantees and the policy `exclude` (`ironwoodLimitSearch`, `fundsSearch`,
  `firstSpendSearch`, each with its guarantees, and `closedChangeSearch` of the module
  `RequestFixtures`), the limit 1 on the Ironwood bundle (`ironwoodLimitOne`), and written-out note
  lists.
- For each reason, a request with that report and the conclusion of its theorem on the concrete
  values:
  - "limit exceeded" with every entry that covers the payouts breaking a limit.
  - "closed value pool" with the change in the only source value pool, no payouts and the mode fee
    0, where a selection with fewer notes fails rule V2.
  - "insufficient funds" with no selection that passes rule V0, and a request with that report in
    which a selection without a note in a source value pool passes rule V0.
- A change mode with more change outputs in another value pool and a lower mode fee
  (`oneIronwoodNote`).

#### [`InputSelection/Examples/ReportDustCases.lean`](InputSelection/Examples/ReportDustCases.lean)

- Fixed contexts with the guarantees and the policy `exclude` (`dustIronwoodSearch`,
  `twoModeDustSearch`, `tightSearch`, `tightClosedSearch`, each with its guarantees).
- "change would be dust" with a result under the dust action `allowDustChange` alone
  (`dustAllowedSearch`, `tightAllowedSearch`), two change modes with the same values of the report
  (`twoModeDustSearch`), and no result when the closure states change as well.
- The theorems about a request with that dust action and about the failure without a reason,
  instantiated on the lists of a view (`dustView`, `dustView_agreesWith`).

### Examples: The proposal

#### [`InputSelection/Examples/TransparentOutputCases.lean`](InputSelection/Examples/TransparentOutputCases.lean)

- A proposal with two transparent payments and transparent change (`paymentsSearch`,
  `paymentsProposal`) with its transparent outputs, and the theorems about them instantiated.
- A candidate with a P2PKH coinbase input (`coinbaseSearch`), whose layout has no transparent output
  for every change strategy with a policy other than `requireTransparentChange`, and whose class is
  no source class with that policy.
- A request with transparent payments, for which the premise about the source class does not hold
  and the layout has transparent outputs.
- The theorem about a proposal that spends a coinbase output, instantiated.
- The theorems about the change of a proposal with each policy for transparent change, instantiated.

#### [`InputSelection/Examples/ProposalCases.lean`](InputSelection/Examples/ProposalCases.lean)

- Fixed contexts with the guarantees (`maxNoteSearch`, `limitTwoSearch`, `orderSearch`, each with
  its guarantees), change modes with splits (`saplingSplit`, `splitTwo`, `splitThree`,
  `splitFiveThousand`), and written-out note lists (`hundredLists`, `maxNoteLists`, `smallLists`).
- With the values `splitOutputs`, `splitOf`, `closedSourcesSearch`, `hundredOrchardLists`,
  `orchardAttempt` and `orchardSplitEleven` of the module `SplitFixtures`:
  - Lists that are lists with splits and lists that are not.
  - A result whose unswept proposal has two change outputs, and the same result with a split whose
    least values the surplus does not cover.
  - Two splits of one value pool, of which the first fails and the second passes.
  - One Ironwood note worth `MAX_MONEY`, where the wallet skips a split whose fee is not available
    while an evaluation over the same list ends with the error of the fee rule.
  - A split that breaks a limit.
  - A split with least values below the policy dust threshold, in a list with splits that does not
    satisfy the hypothesis on listing.
  - The change modes with one change output in another order, over which the choice ends with the
    error of the fee rule.
  - A full request with Sapling and Orchard in the first stage of closure whose result has one
    change output in Orchard, its only source value pool, and whose unswept proposal has two
    (`hundredOrchardCandidate`), with `SearchContext.chooseChangeMode_passes_split` and
    `SearchContext.withoutSplit_after_passesLimitTest` applied to it.
  - A list without the change mode of the result.

#### [`InputSelection/Examples/FurtherOutputCases.lean`](InputSelection/Examples/FurtherOutputCases.lean)

- A candidate with an Ironwood note and a further P2PKH output, which is an argument of the helper
  functions and no free input of a request, for the attempt in the value pool of the payments:
  - The kind of the attempt of the proposal, the list of change modes for that kind, where the two
    kinds have different lists for one source summary (`kindSearch`).
  - The balance of the candidate, and the further inputs of its proposal with their total value.

#### [`InputSelection/Examples/FreeOutputCases.lean`](InputSelection/Examples/FreeOutputCases.lean)

- The source classes of a request in the order in which the wallet goes through them, for five
  source classes (`manyClasses`), for other input sizes and for a transparent payment.
- The free outputs of a class.
- The theorems about them, instantiated.

#### [`InputSelection/Examples/FreeOutputRequestCases.lean`](InputSelection/Examples/FreeOutputRequestCases.lean)

- Requests with free transparent inputs, each from a view:
  - A free P2PKH output beside a P2PKH output of the result, and a further one that would raise the
    fee.
  - No free output for a result with P2PKH change and no transparent input.
  - An uneconomic coinbase output beside Ironwood change, and with the policy
    `requireTransparentChange`, under which the wallet does not read it.
  - The same for uneconomic outputs at the address of a post-quantum input.
  - The theorems about a changed proposal and about the transparent inputs of a proposal,
    instantiated.

#### [`InputSelection/Examples/FreeOutputFeeCases.lean`](InputSelection/Examples/FreeOutputFeeCases.lean)

- The tests that limit the number of the free transparent inputs, on requests from a view:
  - The shared rounding of the input bytes (`roundingSearch`).
  - An eligible output that would cost nothing and stays unspent.
  - The byte budget of a new candidate.
  - The cap of a class.
  - A class with the floor 0.
  - A change mode without a change output.
  - Change in a value pool in the first stage of closure, which no transparent input is beside.
  - Two outputs under `addDustToFee` where neither passes alone: the wallet adds both when they are
    in one class, and none when they are in two, because the wallet does not go back to the first
    class after the wallet has passed over the output of that class.

#### [`InputSelection/Examples/FreeOutputListCases.lean`](InputSelection/Examples/FreeOutputListCases.lean)

- The list of change modes for a free transparent input, on requests from a view:
  - Beside a coinbase input, an output that changes no fact of the source summary.
  - A first coinbase output for which the list has no change mode with a change output.
  - A split that the list for the new candidate does not hold (`twoOutputSplit`).
  - A choice of the change mode that returns no change mode for the result.

#### [`InputSelection/Examples/FreeOutputChoiceCases.lean`](InputSelection/Examples/FreeOutputChoiceCases.lean)

- The transparent outputs that the wallet adds as free inputs, on requests from a view:
  - None beside a transparent payment or the ephemeral output of a ZIP 320 payment alone.
  - One at the address of a transparent input, and none at another address.
  - No class with coinbase outputs for a request with a transparent payout, such as an ephemeral
    output.
  - The notes before the outputs, also where the other order would give another proposal, and one
    class after another.
  - The lock classes (`unlockedPreferred`), also with the ordered list of a class written out.

#### [`InputSelection/Examples/FreeOutputAddressCases.lean`](InputSelection/Examples/FreeOutputAddressCases.lean)

- The addresses of free transparent inputs:
  - An uneconomic output at another address that takes the last place of the list of its class.
  - Two lists of outputs with and without the same addresses.
  - The theorems on the addresses, the kind and the size of the free transparent inputs of a
    payment, instantiated.

#### [`InputSelection/Examples/ClassInputCases.lean`](InputSelection/Examples/ClassInputCases.lean)

- Two P2PKH outputs and two Ironwood notes as inputs of one input class (`twoOutputs`, `twoNotes`),
  which are arguments of the helper functions and no free inputs of a request: their number, their
  input class, a candidate after the wallet adds them, and its spend counts, also for an output of
  another class.
- The step of one input class for the two outputs, after which the attempt of the proposal has the
  kind `general`.

#### [`InputSelection/Examples/FreeInputCountCases.lean`](InputSelection/Examples/FreeInputCountCases.lean)

- Fixed contexts with the guarantees (`orchardSearch`, `orchardGraceSearch`, `orchardPadSearch`,
  `twoPoolSearch`, each with its guarantees) and written-out note lists.
- A bundle with separate actions with one spend and one change output, with no further spend under
  two grace actions and the free input under five grace actions or a padding with the minimum three.
- The hypothesis of `SearchContext.sameModeFee_iff_le_freeCount` that a count passes, and an
  instance.
- A transaction with 4, 3, 3 and 4 logical actions for 0 to 3 free inputs (`skipSearch`), for which
  the fee test passes at 0 and 3 alone, and a search that keeps no count where a search without the
  fee test at each count returns 2.
- One more spend in a bundle of each style, by the theorems of `BundleGrowth`, a bundle with
  separate actions with one real output and no spend, which has room for a spend, and the mode fee
  with a free input by `LayoutContext.modeFeeUnder_zip317_eq_iff`.
- Two value pools that share the grace actions, so that their order matters, with the procedure in
  the other order.

#### [`InputSelection/Examples/FreeInputListCases.lean`](InputSelection/Examples/FreeInputListCases.lean)

- Fixed contexts with the guarantees (`otherListSearch`, `requiredSearch`, `splitSearch`, each with
  its guarantees) and written-out note lists.
- A free input in a value pool that holds a payment and is no source, which becomes a source of an
  attempt of the kind `general`, with the net values of the value pools, and the same where the
  change strategy does not list the change mode for the larger set of source value pools.
- The dust notes of two lock classes from the one most-valuable list for both lock classes, by
  `#guard`: no dust note where the eligible notes of the two lock classes fill the list to the cap,
  and dust notes of both lock classes, of equal value, with the dust note of the preferred lock
  class first.
- The dust notes of lists that agree with a view, from the greatest value.
- A value pool whose bundle only the padding requires, in which the wallet does not look for free
  inputs.
- Lists with splits whose split the change strategy can list, for every kind and source summary,
  with the fee saved 0 for a split on the lists of a view (`splitView`), by
  `SearchContext.FreeInputsSound.feeSaved_eq_of_split`; also lists for which rule V3 holds for a
  split and the test of the list fails.
- A fixed fee rule with no dust note.

#### [`InputSelection/Examples/FreeInputRequestCases.lean`](InputSelection/Examples/FreeInputRequestCases.lean)

- Fixed contexts with the guarantees (`rejectSearch`, `addDustMemoSearch`, `limitDustMemoSearch`,
  `capMemoSearch`, `twoPoolDustMemoSearch`, each with its guarantees), written-out note lists and a
  view (`dustToFeeView`).
- Under `reject`, one free input that fails and two that pass.
- Under `addDustToFee` with a change memo, an unswept proposal that adds its surplus to the fee:
  with one free input the fee would be higher and the wallet does not keep it, and with two the
  surplus is at least the policy dust threshold and the wallet keeps them, with the fee saved in the
  change.
- The same on the lists of a view, by
  `SearchContext.FreeInputsSound.threshold_le_or_cap_lt_of_lt_feePaid`.
- The same with a limit that the two free inputs break, so the wallet keeps neither.
- A free input with which the surplus is above a cap below the policy dust threshold.
- Dust notes of two value pools with each of which alone the surplus stays below the policy dust
  threshold, which the wallet does not combine, and, where the dust note of one value pool alone
  brings the surplus to the threshold, the order of the value pools, on which the dust notes that
  the wallet spends depend.
- A free input beyond the range, without an error.
- A dust note of Ironwood that the wallet cannot add, for a full request with a split in Orchard,
  its only source value pool, in the first stage of closure: the mode fee with the note is the mode
  fee of the unswept proposal, but the change strategy does not list the split beside a note of
  Ironwood (`closedSourcesSearch` of the module `SplitFixtures`).

#### [`InputSelection/Examples/SweepStepCases.lean`](InputSelection/Examples/SweepStepCases.lean)

- Fixed contexts with the guarantees (`edgeMemoSearch`, `otherSearch`, each with its guarantees) and
  sweep plans.
- A sweep in which the wallet keeps three notes, with a higher fee.
- A list whose whole fails, because of the logical actions of the plan and because of an error of
  the fee rule, and whose shorter part passes.
- Two lists, of which the wallet keeps the first with fewer notes.
- A split in another value pool that the wallet does not keep (`splitOnTwo`).
- The theorems of the layout applied to these values.

#### [`InputSelection/Examples/SweepFeeCases.lean`](InputSelection/Examples/SweepFeeCases.lean)

- The two conditions on the fee of a sweep, with fixed contexts with the guarantees
  (`dustToFeeMemoSearch`, `lowDustSearch`, `allowSearch`, each with its guarantees):
  - A candidate with which the change would become fee under `addDustToFee` with a change memo,
    which the wallet does not keep.
  - The amount above the mode fee kept equal, kept lower, and failed by one note of a list whose two
    notes pass.
  - A candidate that fails only the condition on the amount above the mode fee.
  - A mode fee that falls, with a split that the change strategy can list (`splitWithoutSweep`).
  - Parts of a list that fail only the condition on the fee that the transaction pays
    (`allowSearch`, `sixOnesPlan`).
  - A mode fee that rises with no amount above it (`sixThousandsPlan`), which attains the bound on
    the rise of the mode fee.

#### [`InputSelection/Examples/SweepChangeCases.lean`](InputSelection/Examples/SweepChangeCases.lean)

- The change output of an outcome of a sweep, for requests without a change memo and with the lists
  of a change strategy:
  - Two notes that raise the mode fee by their value, and two notes that take their value and a part
    of the surplus as fee under `addDustToFee` (`dustToFeeSearch`), each without a change output,
    with every other condition satisfied, so that the wallet keeps the unswept proposal.
  - A swept note with which the transaction gains a change output in the managed value pool, where
    the unswept proposal has none.
  - The theorem that a proposal of a sweep with further notes has a change output, instantiated.

#### [`InputSelection/Examples/SweepNoteCases.lean`](InputSelection/Examples/SweepNoteCases.lean)

- A result with two source value pools, which gets free inputs.
- A sweep whose lists all fail, without free inputs.
- The two failures of storage on one fixed context (`noListPlan`).
- A swept eligible note.
- The lists of a view that fit the result.
- A plan whose managed value pool is not a source value pool of the result (`saplingPlan`).
- Lists without each fact of `SweepPlan.ListsValid`.

#### [`InputSelection/Examples/SweepRequestCases.lean`](InputSelection/Examples/SweepRequestCases.lean)

- The proposal of a request with a failure and with an error of the request (`excludeSweepSearch`,
  `notUsableSearch`).
- The choice over a list that is not a list with splits (`emptySplits`), after which the proposal is
  the one without lists with splits (`dustResultLists`).
- The proposal of a request on the lists of a view, with the theorems of soundness and the bound on
  its change.

#### [`InputSelection/Examples/SweepOutputCases.lean`](InputSelection/Examples/SweepOutputCases.lean)

- A sweep beside a P2PKH output that every candidate spends, on requests from a view (`sweptFor`)
  and once from the result: with a note of the plan, and with a plan that admits no note.
- An uneconomic P2PKH output that the wallet does not add with a plan that admits no note, that
  gives a sweep, or of which every part of the list fails (`failingView`), and adds without a sweep
  plan.
- A result with a P2PKH output and no note, for which the wallet does not sweep.
- No sweep with the policy `requireTransparentChange`, for a plan with a note that is no free input
  and for a plan with a dust note.
- The theorem that the proposal of a sweep has the transparent inputs of the result, instantiated.

### Examples: All-funds requests

#### [`InputSelection/Examples/ResidualCases.lean`](InputSelection/Examples/ResidualCases.lean)

- The payouts, the value of the change and the least residual for each kind of residual output, also
  under each dust action.
- The requests of the paths with their preconditions, source classes and bound.
- The residual below 0 and with a ZIP 233 amount.
- The residual after a first transparent input.
- The balance call and the admissibility of a shielding of 2,500 with the fee 2,000 under each dust
  action.
- The least residual, the change values and the admissibility of a shielding with a split into three
  change outputs.

#### [`InputSelection/Examples/AllFundsDeliveryCases.lean`](InputSelection/Examples/AllFundsDeliveryCases.lean)

- The balance of a candidate at its residual for a shielding under each dust action, for the bound
  of a coinbase shielding, and for input totals and a mode fee above `MAX_MONEY`.
- The theorems on the function, instantiated.
- The change and the fee of a proposal that answers a request.

#### [`InputSelection/Examples/TakenChoicesCases.lean`](InputSelection/Examples/TakenChoicesCases.lean)

The sets of sources of three keys in order, the taken choices when all inputs pass the test and when
they do not, a set without a taken choice, and the theorems about them, instantiated.

#### [`InputSelection/Examples/ChoiceOrderCases.lean`](InputSelection/Examples/ChoiceOrderCases.lean)

- The order of the choices of the notes of three value pools: pairs of choices with different
  sources and with the same sources, and with a first source in the choice with the smaller counts,
  also for notes and transparent inputs.
- The order of the taken choices.
- The laws of the order, instantiated.

#### [`InputSelection/Examples/ChoiceWorkCases.lean`](InputSelection/Examples/ChoiceWorkCases.lean)

- The useful lengths and the work for three keys: with greatest counts that are too large, with
  useful lengths of 0, with greatest counts that all pass the test, and without a key.
- The choices taken from a set with the counts up to the useful lengths.
- A test that a further source can turn to true (`fitsWithPadding`): the full choice of all keys
  passes, that of one key alone does not, and the work is more than the number of the sets.
- The theorems about them, instantiated.

#### [`InputSelection/Examples/AllFundsCases.lean`](InputSelection/Examples/AllFundsCases.lean)

- The named input classes and their lists.
- The selection when all inputs fit one transaction and when they do not, for two value pools of
  which the smaller set of sources wins, for two choices with the same residual, and for a coinbase
  shielding of the outputs of two classes with the counts 1, 2 and 0.
- A send-max to a transparent recipient under a spend policy that permits coinbase outputs alone.
- The errors of the selection.
- A greater residual with more inputs of one source.
- The theorems on the kept choice, instantiated.

#### [`InputSelection/Examples/AllFundsFirstGreatestCases.lean`](InputSelection/Examples/AllFundsFirstGreatestCases.lean)

- Two choices of transparent outputs with the greatest residual, of which the wallet keeps the one
  whose sources come first (`threeOutputs`).
- Two choices with different notes and the same residual.
- The theorems on the kept choice, instantiated.
- A selection that keeps no choice.

#### [`InputSelection/Examples/AllFundsViewCases.lean`](InputSelection/Examples/AllFundsViewCases.lean)

- The test of the range over all named input classes.
- The proposals of a send-max of notes and of outputs, of a shielding under each dust action and of
  a coinbase shielding.
- The theorems on the proposal, for a view with two outputs of which the byte budget admits one.

#### [`InputSelection/Examples/AllFundsFailureCases.lean`](InputSelection/Examples/AllFundsFailureCases.lean)

- The function for the inputs that one transaction can spend: a proposal and the missing value of a
  shielding under each dust action, the missing value with a ZIP 233 amount, with room for one of
  two outputs and above `MAX_MONEY`.
- The reasons without a choice, also for a value pool with the cap 0.
- The failed test of the range.
- An error of the fee rule after a choice with a fee.
- The theorems on the outcomes, instantiated.

#### [`InputSelection/Examples/EverythingCases.lean`](InputSelection/Examples/EverythingCases.lean)

- The reports of storage for two lists of outputs.
- The function for a request for everything with a proposal, a missing value, the bound of the
  request, the limits on the Ironwood bundle and on the transparent input bytes, a value pool with
  the cap 0, no eligible input with and without a reported input, inputs that do not qualify in each
  of the four reports, an output at an ephemeral receiver in a class that the spend policy permits
  or not, notes of a value pool that is not usable (`sendMaxFrom`, `notUsableReport`,
  `orchardReport`) that the spend policy permits or not, worth exactly the floor, in two value pools
  and beside another report, a spend policy that permits such a value pool alone, a failed test of
  the range and an error of the fee rule.
- The theorems on the outcomes, instantiated.

#### [`InputSelection/Examples/AllFundsPathCases.lean`](InputSelection/Examples/AllFundsPathCases.lean)

An all-funds request with a policy that admits locked inputs, the preference among two outputs of
equal value, a send-max of a note and a transparent output, a coinbase shielding from a fixed
context with the lists of a change strategy, for each policy for transparent change, and the first
transaction of a send-max to a recipient of ZIP 320, for two fees of the second transaction.

#### [`InputSelection/Examples/PostQuantumOutputCases.lean`](InputSelection/Examples/PostQuantumOutputCases.lean)

- Requests with a payout of 42 bytes, which stands for a post-quantum output:
  - A send-max of the notes of two value pools, of transparent outputs beside a coinbase output, and
    with a permitted value pool that is not usable (`sendMaxToPostQuantum`).
  - A payment from one Orchard note without a change output, and one with change, for each policy
    for transparent change and for an account whose transparent change output is a post-quantum
    output (`payFromOrchard`).
  - A send-max of all notes of another value pool, beside that payment.

#### [`InputSelection/Examples/AllFundsSplitCases.lean`](InputSelection/Examples/AllFundsSplitCases.lean)

- The split of the change of a shielding: a split that the wallet skips for the least value of the
  request, for a limit and for a fee above `MAX_MONEY`, and the split after it, which it takes.
- A split in another value pool and a split after the change mode of the request, which it does not
  take.
- A missing list.
- The division of the residual among the outputs.
- A send-max and a coinbase shielding.
- The theorems, instantiated.

#### [`InputSelection/Examples/AllFundsFreeInputCases.lean`](InputSelection/Examples/AllFundsFreeInputCases.lean)

- The free inputs of an all-funds request:
  - No transparent input beside a transparent payout alone.
  - An output at the address of a transparent input of the unswept proposal, and none at another
    address or of a class that the request does not name.
  - The dust note of the value pool of the residual output.
  - The bound of a coinbase shielding, and its free coinbase output for each policy for transparent
    change.
  - The range of the input totals, and both lock classes.
  - The theorems, instantiated.

#### [`InputSelection/Examples/AllFundsFinalCases.lean`](InputSelection/Examples/AllFundsFinalCases.lean)

- The two functions for a whole all-funds request:
  - A shielding with a split and then a free input that changes the value of every change output.
  - A split that the wallet does not try again after the free inputs.
  - A recipient of ZIP 320, whose ephemeral output grows, with a given fee of the second transaction
    and with one rule for both transactions.
  - A request for everything with a free input.
  - A transparent payout alone, without a free transparent input.
  - A missing value that uneconomic inputs would supply.
  - An eligible input that stays unspent beside a free input of another class.
  - Failures and errors, which stay the same.
  - The theorems, instantiated.

#### [`InputSelection/Examples/EphemeralReceiverCases.lean`](InputSelection/Examples/EphemeralReceiverCases.lean)

- Requests that name one ephemeral receiver, with a spend policy that permits value pools (`naming`,
  `pay`):
  - A transparent payment that the output at the receiver pays (`outputAndNote`, `outputAlone`),
    with Ironwood permitted and not usable, permitted and usable, and not permitted, and for an
    account that can receive change in Ironwood.
  - A payment that the output does not pay, although a note would.
  - An Ironwood payment with Ironwood change, to which the wallet adds no free note.
  - A send-max with lists from a view and with supplied reports that have notes (`sendMaxNaming`,
    `noteReports`), for everything and for the inputs that one transaction can spend.
  - The theorems, instantiated.
- Three of the examples also have a request that names one receiver that is not ephemeral, whose
  proposal or failure has the notes.

#### [`InputSelection/Examples/AllFundsWorkCases.lean`](InputSelection/Examples/AllFundsWorkCases.lean)

- A send-max of the outputs of two classes that do not all fit, with a work limit equal to its work,
  with a smaller one, and with one below the number of its sets of sources (`fourOutputs`).
- Requests whose inputs all fit.
- A class with a useful length below the length of its list.
- Useful lengths of 0, also in a set of one class.
- An error of the limit in the place of a reason.
- Requests with the work 0.
- Lists out of range.
- The theorems, instantiated.

### Examples: Amounts and general lemmas

#### [`InputSelection/Examples/Amounts.lean`](InputSelection/Examples/Amounts.lean)

Examples of `Zatoshis` at the boundary of the range.
