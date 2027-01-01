# Lean model of input selection

This directory holds a Lean 4 model of the rules that wallet input selection in
`zcash_client_backend` follows. The design of these rules is in `input-selection-design.md` in this
directory. The model states each of its rules in full, so a reader can read the model without that
document. No Lean file refers to the document. Where a sentence of this README differs from the
statement of a declaration in a Lean file, the statement of the declaration is right.

## Contents

- [Build](#build): the command that builds the model and checks its proofs and examples, and the
  program that answers cases in JSON.
- [How to navigate the model](#how-to-navigate-the-model): the layout of the directory, the
  conventions of the Lean files, a short route from a running example, a reading order, the main
  results, and how to find a declaration.
- [The model](#the-model): the description of the model, in these sections:
  - [Rules of a transaction](#rules-of-a-transaction): closure states, change modes, candidates, and
    rules V0 to V3.
  - [Layout, limits and fees](#layout-limits-and-fees): the bundles of a transaction, their limits,
    and the fee rules.
  - [Lower-bound modes and the most valuable notes](#lower-bound-modes-and-the-most-valuable-notes):
    when a sufficient candidate stays sufficient.
  - [Least counts and families](#least-counts-and-families): the binary search for the least
    sufficient number of notes.
  - [Lists from storage](#lists-from-storage): the queries of the wallet and their results.
  - [Transparent inputs and outputs](#transparent-inputs-and-outputs): the rounds of a search, with
    their sets of transparent outputs.
  - [The search](#the-search): the attempts, the evaluation of a candidate, and the search within an
    attempt.
  - [The request and its report](#the-request-and-its-report): the checks of a request, the search
    over the attempts, and the reasons of a failure.
  - [The proposal](#the-proposal): splits, free inputs, the sweep, and the proposal of a request.
  - [All-funds requests](#all-funds-requests): requests to spend all funds of the named input
    classes.
- [Given facts and omitted parts](#what-the-model-takes-as-given-and-what-it-leaves-out): facts that
  the wallet or storage must supply, and parts of a payment that the model does not have.
- [Correspondence with the released code](#correspondence-with-the-released-code): how the fee rules
  and the byte budget of the model compare with those of the released crates.
- [Examples](#examples): the example modules.

Three other documents belong to this README:

- [`modules.md`](modules.md): the description of each Lean file, grouped by the same parts.
- [`glossary.md`](glossary.md): the definition of each term, grouped by the same parts, with an
  alphabetical index.
- [`cases-format.md`](cases-format.md): the commands of the program `selection-cases`, and the JSON
  form of its cases and results.

## Build

Run `lake build --wfail` in this directory. The model needs Lean 4.35.0 (see `lean-toolchain`) and
has no dependencies. `lakefile.toml` sets `autoImplicit` and `relaxedAutoImplicit` to `false` and
`linter.missingDocs` to `true`.

The program `selection-cases` calls the function `balanceInMode` of the model on cases in JSON. With
the program, a person can compare the results of another implementation with the results of the
model. `lake build --wfail` does not build the program. Run `lake build selection-cases` to build
it. The link step uses a C compiler. When the link step fails with the default compiler, set the
environment variable `LEAN_CC` to the path of another C compiler, for example the one with which the
installed Lean was built.

The file of the program is `.lake/build/bin/selection-cases`. The program has two commands:

- `selection-cases run` reads a document with cases from the standard input, and writes a document
  with their results to the standard output.
- `selection-cases check <file>` compares the results of the cases in a file with the expected
  results in the file, and exits with the status 1 when a result differs.

The files in `cases/` have the cases from the examples of `balanceInMode`. These commands check the
cases:

```sh
.lake/build/bin/selection-cases check cases/balance.json
.lake/build/bin/selection-cases check cases/transparent-change.json
.lake/build/bin/selection-cases check cases/change-mode-balance.json
```

[`cases-format.md`](cases-format.md) describes the commands and the JSON form of a case and of a
result.

## How to navigate the model

### The layout of the directory

- [`InputSelection.lean`](InputSelection.lean) is the root module. It holds only imports, one for
  each model module. The order of the imports follows the model from the value pools to the
  all-funds requests.
- `InputSelection/` holds the model modules: the definitions, and the theorems about them.
- `InputSelection/Examples/` holds the example modules, of two kinds:
  - A **fixture module** has a name that ends in `Fixtures`. It holds values that several example
    modules use, for example sets of value pools.
  - Every other example module is a **case module**. Most names of case modules end in `Cases`. It
    holds examples for definitions and theorems of the model. Its imports and its header comment
    name the model modules or the subject that the examples are about. `RuleV2Cases.lean`, for
    example, is about rule V2 in `RuleV2.lean`.
- `SelectionCases/` holds the modules of the program `selection-cases`. These modules import modules
  of the model. No model module and no example module imports a module of the program.
- `cases/` holds cases with expected results for the program.
- `lakefile.toml` is the configuration of the build, and `lean-toolchain` names the version of Lean.

### Conventions of the Lean files

- **Namespace.** Every declaration of a model module is in the namespace `InputSelection`. This
  documentation leaves that prefix out. Many theorems about a type are in a further namespace with
  the name of the type, for example `SearchContext`, `Family` or `AllFundsRequest`. Each example
  module has its own namespace, for example `InputSelection.Examples.RuleV2Cases`.
- **Header comment.** Each module under `InputSelection/` has a comment after its imports, between
  `/-!` and `-/`. The comment says what the module defines, and often lists its main theorems.
- **Doc comments.** Each definition and each theorem has a doc comment. The doc comments of many
  long theorems have the parts "Hypotheses" and "Conclusion", in plain words.
- **Names of theorems.** The names of many theorems begin with their subject, for example
  `runRequest_result_sound` for the function `runRequest`. A name that ends in `_iff` states an
  equivalence. In a name with `_of_`, the text after `_of_` names one hypothesis or the case. The
  theorem `sufficient_of_addNote` concludes that a candidate is sufficient, and `addNote` names one
  of its hypotheses: the candidate is a sufficient one with one more note. The statement has the
  others.
- **Structures of facts.** Some theorems have a long conclusion. The model then defines a structure
  with one field for each fact, for example `SearchContext.LimitReportFacts`. The doc comment of
  each field states the fact.
- **Names that end in `?`.** A function with such a name returns an `Option`. The value `none` means
  that there is no value, for example because a sum exceeds `MAX_MONEY`.
- **Names of variables.** The same letters stand for the same things in most modules:
  - `sc` is the fixed context of a search (`SearchContext`), `lists` is the lists of the search
    (`SearchLists`), and `v` is the view of the wallet (`WalletView`);
  - `a` is an attempt (`Attempt`), `c` is a candidate (`Candidate`), and `m` is a change mode
    (`ChangeMode`);
  - `ctx` is the context of the rules (`RuleContext`), and `lctx` is the layout context
    (`LayoutContext`);
  - `q` is an all-funds request (`AllFundsRequest`).
- **Examples.** An example is an `example` with a proposition and its proof, or a `#guard` with a
  test. Lean checks both during the build, so an example that does not hold makes the build fail.

### A short route from a running example

This route begins with requests and the proposals that the wallet makes for them. It then goes to
the functions of the wallet, from the whole request to the search:

1. [`OutputPaymentCases.lean`](InputSelection/Examples/OutputPaymentCases.lean) holds examples of
   payments, each with a request, a view of the wallet and the outcome. In the first example, one
   transparent output pays alone, and for a greater payment two outputs pay. The outcome is the
   value of `proposalFor`, which
   [`OutputPaymentFixtures.lean`](InputSelection/Examples/OutputPaymentFixtures.lean) defines.
2. `SearchContext.proposeRequestFor` in
   [`StrategyRequest.lean`](InputSelection/StrategyRequest.lean) is the proposal of a request with a
   change strategy. The function `proposalFor` is this function for the lists of a view, without
   splits and without a sweep.
3. `SearchContext.proposeRequest` in [`RequestProposal.lean`](InputSelection/RequestProposal.lean)
   is the proposal of a request for a fixed context. With it, the wallet makes the proposal from the
   result of the search: the unswept proposal, and then the sweep or the free inputs.
4. `SearchContext.runRequestReport` in [`FailureReport.lean`](InputSelection/FailureReport.lean) is
   the function for a request with its report. An error of the request, a result and an error of the
   search stay as they are. When the search has no result, the wallet tries to make a report with a
   reason. The report itself can end with the error of the fee rule.
5. `SearchContext.runRequest` in [`Request.lean`](InputSelection/Request.lean) is the function for a
   request. With it, the wallet checks the request and the range, and searches the attempts if both
   pass.

From here, a reader can follow the search ([The search](#the-search)) or the proposal
([The proposal](#the-proposal)). For the other kind of request, begin with
[`AllFundsFinalCases.lean`](InputSelection/Examples/AllFundsFinalCases.lean). Its first example is a
shielding with a split and a free input.

An import of the root module `InputSelection` does not import the example modules. To use a
declaration of an example module, import that module by its own name.

### A reading order

This path is for a reader who prefers to begin with the definitions. It goes from the rules of a
transaction to the proposal of a request. For each module, read the header comment first, then the
definitions in the table. A reader can leave the proofs out.

| Step | Module | Main definitions | What to look at first |
|---|---|---|---|
| 1 | [`Closure.lean`](InputSelection/Closure.lean) | `Closure`, `PoolUsage`, `PoolClosures` | `Closure.Rule`: what each closure state permits in a value pool |
| 2 | [`Candidate.lean`](InputSelection/Candidate.lean) | `Candidate`, `Candidate.CountsAgree`, `Candidate.TotalsLe` | the two fields of `Candidate`: spend counts and input totals |
| 3 | [`Mode.lean`](InputSelection/Mode.lean) | `ChangeMode`, `Successor` | the constructors of `ChangeMode`, then `ChangeMode.IsSplit` |
| 4 | [`RuleContext.lean`](InputSelection/RuleContext.lean) | `RuleContext`, `RuleContext.Guarantees` | the fields of `RuleContext`, among them the closure states, the payouts and the settings of rule V1 |
| 5 | [`RuleV2.lean`](InputSelection/RuleV2.lean) | `RuleV2At`, `RuleV2`, `RuleV2Forms` | `RuleV2At`: the rule of the closure state in one value pool |
| 6 | [`RuleV1.lean`](InputSelection/RuleV1.lean) | `DustAction`, `ChangeSettings`, `ruleV1` | `ruleV1_one_eq`: the table of the rule for one shielded change output. The rule for transparent change is in [`TransparentRuleV1.lean`](InputSelection/TransparentRuleV1.lean) |
| 7 | [`Admissible.lean`](InputSelection/Admissible.lean) | `Admissible`, `Sufficient` | `Admissible`: all rules together. Rules V0 and V3 are in [`Surplus.lean`](InputSelection/Surplus.lean) |
| 8 | [`Balance.lean`](InputSelection/Balance.lean) | `balanceInMode`, `ModeError`, `TransactionBalance` | the doc comment of `balanceInMode`: the tests in their order, with the error of each |
| 9 | [`Layout.lean`](InputSelection/Layout.lean) | `TransactionLayout`, `LayoutContext`, `LayoutContext.layout` | `LayoutContext.layout`: the layout from a change mode and spend counts |
| 10 | [`Limits.lean`](InputSelection/Limits.lean) | `Limits`, `Limit`, `Limits.WithinLimits` | the fields of `Limits` |
| 11 | [`ModeFee.lean`](InputSelection/ModeFee.lean) | `LayoutContext.modeFeeUnder`, `LayoutContext.modeFeeUnder?` | `LayoutContext.modeFeeUnder`. The fee rules are in [`FeeRule.lean`](InputSelection/FeeRule.lean) |
| 12 | [`MostValuable.lean`](InputSelection/MostValuable.lean) | `MostValuableArrangement`, `MostValuableArrangement.mostValuable` | `MostValuableArrangement.dominance`. Lower-bound modes are in [`LowerBound.lean`](InputSelection/LowerBound.lean) |
| 13 | [`AttemptLists.lean`](InputSelection/AttemptLists.lean) | `SearchParams`, `SearchLists`, `WalletView.searchLists` | the fields of `SearchLists`: what the wallet holds after its queries. The view is in [`AttemptNotes.lean`](InputSelection/AttemptNotes.lean) |
| 14 | [`SearchContext.lean`](InputSelection/SearchContext.lean) | `SearchContext`, `SearchContext.Guarantees` | the fields of `SearchContext`: what every attempt of a search shares |
| 15 | [`Rounds.lean`](InputSelection/Rounds.lean), [`FurtherAttempts.lean`](InputSelection/FurtherAttempts.lean) and [`RequestAttempts.lean`](InputSelection/RequestAttempts.lean) | `Round`, `SearchContext.FurtherPool`, `SearchContext.attempts` | `SearchContext.attempts`: the attempts in the order in which the wallet makes them |
| 16 | [`Evaluation.lean`](InputSelection/Evaluation.lean) | `Evaluation`, `SearchContext.evaluate` | `SearchContext.evaluate`: the change modes that the wallet tests for one candidate |
| 17 | [`SeveralSourceAttempt.lean`](InputSelection/SeveralSourceAttempt.lean) | `SearchContext.severalSourceSearch`, `SearchContext.attemptSearch` | `SearchContext.attemptSearch`: the search within any attempt |
| 18 | [`Request.lean`](InputSelection/Request.lean) | `SearchContext.runRequest` | the header comment: the checks of a request in their order |
| 19 | [`FailureReport.lean`](InputSelection/FailureReport.lean) | `RequestOutcome`, `SearchContext.runRequestReport` | `SearchContext.runRequestReport`. The reasons (`FailureReason`) are in [`FailureReasons.lean`](InputSelection/FailureReasons.lean) |
| 20 | [`RequestProposal.lean`](InputSelection/RequestProposal.lean) | `SearchContext.finishProposal`, `SearchContext.proposeRequest` | `SearchContext.proposeRequest`: the function for the whole request |

After these modules, a reader can continue with all-funds requests:
[`AllFundsRequest.lean`](InputSelection/AllFundsRequest.lean) for the request, then
[`AllFundsMaxSpendable.lean`](InputSelection/AllFundsMaxSpendable.lean) and
[`AllFundsEverything.lean`](InputSelection/AllFundsEverything.lean) for the first proposals of its
two kinds. The functions for a whole request are in
[`AllFundsFinal.lean`](InputSelection/AllFundsFinal.lean): `AllFundsRequest.maxSpendableFinal` and
`AllFundsRequest.everythingFinal`.

On a first reading, a reader can skip these modules:

- the general lemmas, which are not about wallets: `CeilDiv`, `FunctionUpdate`, `InsertionSort`,
  `ListExcept`, `ListMinOn`, `ListNat`, `ListPerm`, `ListPrefix`, `ListSublists` and `ListSum`;
- the modules that hold mainly theorems about definitions of other modules: most of those whose
  names end in `Facts`, `Theorems`, `Errors`, `Sound` or `Complete`. The table of the main results
  names the theorems of these modules that matter most.

### The main results

Each row says what one theorem states, with its main hypotheses. The Lean file has the full
statement. The section [Hypotheses that many theorems share](#hypotheses-that-many-theorems-share)
explains the hypotheses that many of these theorems have.

| What the theorem says | Theorem | File |
|---|---|---|
| When the fee arguments agree with the fees of the context, `balanceInMode` returns a balance exactly when there is a fee and the candidate is admissible. | `balanceInMode_isOk_iff` | [`BalanceTheorems.lean`](InputSelection/BalanceTheorems.lean) |
| In a lower-bound mode, a sufficient candidate stays sufficient with more value in the value pools and the same spend counts. For both candidates, the spend counts and the input totals must agree (`Candidate.CountsAgree`). The input totals of the input classes without a value pool must stay the same, and the greater input totals must be at most `MAX_MONEY` in all. See [A sufficient candidate with more value](#a-sufficient-candidate-with-more-value). | `sufficient_of_totals_le` | [`LowerBound.lean`](InputSelection/LowerBound.lean) |
| In a lower-bound mode, under a fee rule, a sufficient candidate stays sufficient with one more note of a value pool from which it already spends a note. The spend counts and the input totals of the candidate must agree (`Candidate.CountsAgree`), the note must be worth at least the floor, and the input totals must then be at most `MAX_MONEY` in all. See [A sufficient candidate with more value](#a-sufficient-candidate-with-more-value). | `sufficient_of_addNote` | [`LowerBoundFacts.lean`](InputSelection/LowerBoundFacts.lean) |
| Let a selection be sufficient in a lower-bound mode. Then the most valuable notes with the same note counts are sufficient there too, and are within the limits exactly when the selection is. The eligible notes and the transparent outputs of the attempt must be worth at most `MAX_MONEY` in all. | `MostValuableArrangement.dominance` | [`MostValuable.lean`](InputSelection/MostValuable.lean) |
| Let a member of a family be sufficient and within the limits in a lower-bound mode, with a count in the range of the search. Then the binary search returns a count that is no greater, and the member with that count is sufficient and within the limits. The size estimate must not fall when the numbers of a layout grow (`LayoutContext.EstimateMonotone`). | `Family.leastCount_of_sufficient_withinLimits` | [`FamilyLeastCount.lean`](InputSelection/FamilyLeastCount.lean) |
| Let the binary search return a count, in a lower-bound mode. Then no member with a smaller positive count is sufficient. | `Family.not_sufficient_of_lt_leastCount` | [`FamilyLeastCount.lean`](InputSelection/FamilyLeastCount.lean) |
| A result of the function for a request is sound, for lists that agree with the view: its notes are eligible, its change mode is listed, and it is within the limits and admissible, with a balance that conserves the value. | `SearchContext.runRequest_result_sound` | [`RequestSound.lean`](InputSelection/RequestSound.lean) |
| The rule of the closure state of every value pool holds for the transaction of a result, under the guarantees and for lists that agree with the view. | `SearchContext.runRequest_result_closureRules` | [`RequestSound.lean`](InputSelection/RequestSound.lean) |
| Let some attempt of the request have a selection with a note in each source value pool, sufficient and within the limits in a change mode that is not a split. The change mode must be a lower-bound mode when the attempt has two or more source value pools. Then the function for a request returns a result or an error that ends the search. The request must pass its checks, and the first three shared hypotheses and the guarantees must hold. | `SearchContext.runRequest_ne_noResult` | [`RequestComplete.lean`](InputSelection/RequestComplete.lean) |
| Under the same hypotheses, the function returns a result when the checked mode fee is also present at the caps, for every attempt of the request and every change mode that the change strategy lists for it (`SearchContext.FeeAtCaps`). | `SearchContext.runRequest_result` | [`RequestComplete.lean`](InputSelection/RequestComplete.lean) |
| Let some selection of the eligible notes of one value pool in the first stage of closure, with the lock classes of a group of the policy, be sufficient and within the limits in a change mode that is not a split. Let the change of that change mode go to the value pool, so that the selection is not empty. Then the function for a request returns a result or an error that ends the search. The value pool must have queries, the request must pass its checks, and the first three shared hypotheses and the guarantees must hold. The theorem has no attempt as a hypothesis: the wallet makes an attempt with these notes alone. | `SearchContext.runRequest_ne_noResult_of_further` | [`FurtherAttemptSearch.lean`](InputSelection/FurtherAttemptSearch.lean) |
| Let the selection of the preceding row have the preferred lock class alone. When the search of the request (`SearchContext.search`) returns a result, its attempt has the preferred lock class alone. The theorem does not need the checks of the request. | `SearchContext.both_eq_false_of_further` | [`FurtherAttemptSearch.lean`](InputSelection/FurtherAttemptSearch.lean) |
| The only error that can end the search is the error of the fee rule, for lists that agree with the view. | `SearchContext.runRequest_error` | [`RequestErrors.lean`](InputSelection/RequestErrors.lean) |
| A failure always has a reason, for lists that agree with the view and a valid size estimate. | `SearchContext.runRequestReport_ne_failure_none` | [`ReportReasons.lean`](InputSelection/ReportReasons.lean) |
| The reason "limit exceeded": the wallet reads the first all-notes call that [covers the payouts](glossary.md#covers-the-payouts) and breaks a limit, and reports the first limit that its layout breaks. Every all-notes call with a change output that covers the payouts breaks a limit. | `SearchContext.runRequestReport_limitExceeded_facts` | [`ReportLimit.lean`](InputSelection/ReportLimit.lean) |
| The reason "closed value pool": no all-notes call [covers the payouts](glossary.md#covers-the-payouts), and the reported value pool is that of the first call that fails rule V2. | `SearchContext.runRequestReport_closedValuePool_facts` | [`ReportClosed.lean`](InputSelection/ReportClosed.lean) |
| The reason "insufficient funds": in every attempt of the report, no selection with a note in each source value pool passes rule V0 in a listed change mode that is not a split. | `SearchContext.runRequestReport_insufficientFunds_facts` | [`ReportFunds.lean`](InputSelection/ReportFunds.lean) |
| The reason "change would be dust": let the candidate of the record be sufficient with the dust action `allowDustChange`. Then the request with that dust action has a result or an error that ends the search. For two or more source value pools, the change mode must be a lower-bound mode. | `SearchContext.runRequestReport_changeWouldBeDust_facts` | [`ReportDust.lean`](InputSelection/ReportDust.lean) |
| The reason "the surplus has no destination": the reported surplus is that of a record without a change output, or that of an all-notes call. | `SearchContext.runRequestReport_surplusHasNoDestination_facts` | [`RecordFacts.lean`](InputSelection/RecordFacts.lean) |
| When the unswept proposal of a result has a change mode, it is a sound proposal, for lists that agree with the view. | `SearchContext.runRequest_unsweptProposal_sound` | [`ProposalSound.lean`](InputSelection/ProposalSound.lean) |
| Without a sweep, the proposal of a result is sound with free inputs when the unswept proposal has a change mode, under the guarantees and for lists that agree with the view. | `SearchContext.runRequest_finishProposal_sound_of_none` | [`RequestProposal.lean`](InputSelection/RequestProposal.lean) |
| With a sweep, the proposal of a result is a sound proposal with further inputs when the unswept proposal has a change mode, for lists that agree with the view and a sweep plan with valid lists. | `SearchContext.runRequest_finishProposal_sound_of_some` | [`RequestProposal.lean`](InputSelection/RequestProposal.lean) |
| The transaction of every proposal of a request pays at least the mode fee, and at most `maxSurplusToFee` above it, for lists that agree with the view. | `SearchContext.proposeRequest_feeFacts` | [`ProposalTests.lean`](InputSelection/ProposalTests.lean) |
| For the inputs that one transaction can spend, the function for the first proposal returns the proposal with the greatest residual, or a failure with one reason, or the error of the fee rule, under the assumptions of an all-funds request. | `AllFundsRequest.maxSpendable_cases` | [`AllFundsMaxSpendable.lean`](InputSelection/AllFundsMaxSpendable.lean) |
| A reported missing value is the least that is missing for a non-empty selection of eligible inputs within the limits, under the same assumptions. | `AllFundsRequest.of_maxSpendable_eq_valueMissing` | [`AllFundsMaxSpendable.lean`](InputSelection/AllFundsMaxSpendable.lean) |
| For everything, there is a first proposal exactly when three conditions hold, under the same assumptions: no report of storage names an input that is a cause for a failure (`AllFundsRequest.EveryInputQualifies`), there is an eligible input, and the candidate of all eligible inputs is admissible. A reported input worth at most the floor of its class is no such cause. | `AllFundsRequest.exists_everything_eq_result_iff` | [`AllFundsEverythingFacts.lean`](InputSelection/AllFundsEverythingFacts.lean) |
| For the inputs that one transaction can spend, the final proposal has the mode fee of the unswept proposal, and its residual is that of the unswept proposal plus the value of the free inputs, under the same assumptions. | `AllFundsRequest.maxSpendableFinal_isFinal` | [`AllFundsFinal.lean`](InputSelection/AllFundsFinal.lean) |
| For everything, the same holds for the final proposal, which also spends every eligible input, under the same assumptions. | `AllFundsRequest.everythingFinal_isFinal` | [`AllFundsFinal.lean`](InputSelection/AllFundsFinal.lean) |

These theorems have further hypotheses in common:

- The theorems about families have the bound of the theorem `MostValuableArrangement.dominance`: the
  eligible notes and the transparent outputs of the attempt are worth at most `MAX_MONEY` in all.
  They also need the mode fee under the fee rule, and a family of notes that are eligible at the
  floor of that fee rule.
- In the rows on the reasons, a call covers the payouts when its result is a balance or the error
  `changeBelowThreshold` (`AllNotesEntry.CoversPayouts`). A call that fails rule V2 does not cover
  them in this sense, also when rule V0 holds.
- The theorems about the five reasons are for lists that agree with the view. All but the one about
  "insufficient funds" need a valid size estimate. The two about "change would be dust" and "the
  surplus has no destination" also need the guarantees.

### Hypotheses that many theorems share

The Lean file has the full statement of each theorem, with every hypothesis. Many theorems have some
of these hypotheses:

- the lists agree with the view (`SearchLists.AgreesWith`, `SearchLists.AgreesFor`). The lists that
  the wallet holds are equal, where it made queries, to the lists of one view of the wallet. For
  each transparent source class, the number and the total value of the eligible outputs are also
  those of the view. Defined in [`AgreeingLists.lean`](InputSelection/AgreeingLists.lean).
- the lists pass the test of the range (`SearchContext.passesRange`). The wallet makes the test for
  each set of lock classes that the policy gives for attempts, also when the search has no attempt
  with that set. The total value of the eligible notes in these lock classes and the total value of
  the eligible transparent outputs are both present, and sum to at most `MAX_MONEY`. The second
  total covers all lock classes of the policy. See
  [Test of the range](glossary.md#test-of-the-range). Defined in
  [`OutputRange.lean`](InputSelection/OutputRange.lean).
- the size estimate is valid (`LayoutContext.ValidEstimate`). The estimate of the size of a
  transaction does not fall when the numbers of a layout grow, and for each value pool it is at
  least the number of spends times a positive size of a spend. The hypothesis alone does not require
  that the estimate covers the bytes of the transparent inputs. Defined in
  [`SizeEstimate.lean`](InputSelection/SizeEstimate.lean).
- the context of the rules has the mode fee under the fee rule (`RuleContext.HasModeFee`). The fee
  that the rules use is the fee of the fee rule for the layout of the transaction. Defined in
  [`ModeFeeContext.lean`](InputSelection/ModeFeeContext.lean).
- the fixed context has the guarantees (`SearchContext.Guarantees`). The guarantees are facts that
  the wallet must make sure of, for example that every value pool that holds a payment is usable.
  Some of the guarantees are about the change modes that the change strategy lists. Defined in
  [`SearchContext.lean`](InputSelection/SearchContext.lean).
- for an all-funds request, the assumptions of `AllFundsRequest.Assumptions` hold. They are the
  preconditions of the request, the agreement with the view, the test of the range for the request,
  and a valid size estimate. Two more are about transparent inputs. For each transparent input
  class, the size estimate is at least the input bytes of that class. An input of each source class
  has a positive size. Defined in [`AllFundsGreatest.lean`](InputSelection/AllFundsGreatest.lean).

### How to find something

- **A term.** Look in the index of [`glossary.md`](glossary.md). Each entry defines the term. Many
  entries also name the Lean declarations of their term.
- **A Lean file.** Look in [`modules.md`](modules.md), which describes each file under the heading
  of its part.
- **A declaration by its name.** Search the Lean files for the last part of the name. For
  `SearchContext.runRequest_result_sound`, run this command in this directory:

  ```sh
  grep -rn "runRequest_result_sound" InputSelection
  ```

  The full name is often not in the file: this file declares the theorem inside
  `namespace SearchContext`, under its short name.
- **The statement of a theorem.** Read the theorem and its doc comment in the Lean file. A
  `variable` line above the theorem can declare some of its arguments.
- **The statement with all its arguments.** Lean can print it. Run `lake build` first, and then this
  command in this directory:

  ```sh
  printf '%s\n' 'import InputSelection' \
    '#check @InputSelection.SearchContext.runRequest_result_sound' | lake env lean --stdin
  ```

  In place of `#check @`, the command `#print` shows the fields of a structure, and `#print axioms`
  shows the axioms on which a theorem depends.

## The model

The model consists of executable definitions and theorems about them.

The next ten sections describe the model, one section for each part. Each section begins with links
to the Lean files and the terms of its part. It then says what the part defines, and which facts the
model proves about it.

The theorems of this overview that compare the limits for different spend counts, or that use a cap,
are for a valid size estimate (`LayoutContext.ValidEstimate`).

## Rules of a transaction

[Lean files of this part](modules.md#rules-of-a-transaction) ·
[Terms of this part](glossary.md#rules-of-a-transaction)

This part covers:

- the closure states of the value pools;
- rule V2;
- the shielded change outputs or the transparent change output of a change mode;
- a change mode without a change output;
- rule V1;
- candidates and change modes;
- rules V3 and V0;
- and the conditions under which a candidate is admissible or sufficient in a change mode.

This part also covers the function `balanceInMode`, by which the wallet applies the rules to amounts
of type `Zatoshis`. The result of the function is the values of the change outputs and the fee that
the transaction pays, or the first test that fails.

## Layout, limits and fees

[Lean files of this part](modules.md#layout-limits-and-fees) ·
[Terms of this part](glossary.md#layout-limits-and-fees)

### The layout and the limits

This part covers:

- the layout of the shielded bundles of a transaction, with the padding that the caller passes for
  each action bundle;
- the limits that the wallet applies to the layout, among them the byte budget of the transparent
  inputs;
- the cap of a value pool and of a transparent input class;
- and the facts that the layout is a function of the change mode and the spend counts and that its
  numbers do not fall when the counts grow.

With the default padding of a builder for every value pool, the layout is the layout of a builder
with that padding (`BundleLayout.ofCounts_default`).

### The fee

This part also covers:

- the ZIP 317 rule and the fixed rule of the fee;
- the floor;
- the mode fee under a fee rule for the layout of a transaction;
- the mode fee as an amount of type `Zatoshis`;
- the function `balanceInModeUnder` with that amount as the fee argument of `balanceInMode`;
- and the laws of the mode fee: the mode fee does not fall when the counts grow, and one more spend
  in a source value pool costs at most the floor.

### The floor as the policy dust threshold

For a caller that sets no policy dust threshold, the wallet uses as the policy dust threshold of a
change output the floor of the input class of an input that spends the output, under every fee rule.
The fee rule states the floor, which is 0 under a fixed rule.

## Lower-bound modes and the most valuable notes

[Lean files of this part](modules.md#lower-bound-modes-and-the-most-valuable-notes) ·
[Terms of this part](glossary.md#lower-bound-modes-and-the-most-valuable-notes)

### A sufficient candidate with more value

This part covers lower-bound modes, and three theorems about a sufficient candidate in a lower-bound
mode.

- First, a sufficient candidate stays sufficient with more value and the same spend counts, under
  three conditions.
  - The spend counts and the input totals agree for both candidates (`Candidate.CountsAgree`).
  - The input totals of the input classes without a value pool stay the same.
  - The greater input totals are at most `MAX_MONEY` in all.
- Second, candidates with the same spend counts are within the limits together.
- Third, under a fee rule, a sufficient candidate whose spend counts and input totals agree stays
  sufficient with one more note in a source value pool, when the note is worth at least the floor
  and the input totals are then at most `MAX_MONEY` in all.

### The most valuable notes

This part also covers:

- notes;
- the eligible notes of an attempt;
- selections of eligible notes and the candidate of a selection;
- and the most valuable notes for given spend counts.

The candidate of the most valuable notes has the spend counts of the candidate of a selection and
input totals at least as great.

### The dominance of the most valuable notes

This part also covers the dominance of the most valuable notes. Let the eligible notes and the
transparent outputs that every candidate of the attempt spends be worth at most `MAX_MONEY` in all.
Then the candidate of the most valuable notes is sufficient in a lower-bound mode whenever the
candidate of a selection with the same spend counts is sufficient there.

## Least counts and families

[Lean files of this part](modules.md#least-counts-and-families) ·
[Terms of this part](glossary.md#least-counts-and-families)

This part covers a binary search for the least count of a range that satisfies a predicate, and the
families of candidates of an attempt with several source value pools. A member of a family holds
fixed notes of the earlier value pools and the first notes of a list of distinct eligible notes of
the last value pool.

### The least sufficient count of a family

The next claims have the same bound on the total value as
[the dominance of the most valuable notes](#the-dominance-of-the-most-valuable-notes).

- In a lower-bound mode, under a fee rule, a sufficient member with at least one note of the last
  value pool stays sufficient with a greater count.
- A member within the limits stays within the limits with a smaller count.

So the binary search returns the least sufficient count of a family.

For the family of the most valuable notes, the member with that count is within the limits whenever
a witness exists: a selection of the same eligible notes, sufficient in the same change mode and
within the limits there, with the earlier counts of the family, a count of the last value pool in
the range of the search, and the count 0 elsewhere.

## Lists from storage

[Lean files of this part](modules.md#lists-from-storage) ·
[Terms of this part](glossary.md#lists-from-storage)

### The queries for one value pool

This part covers the note lists that storage returns for one value pool:

- the lock classes;
- the spendable notes of a value pool in one view of the wallet;
- queries with their qualifying sets;
- the three orders of a note list;
- and the result of a query with its remainder.

A query names one lock class, or both with the preferred one named.

### The result of a query

The result for both lock classes is defined as a function of the results for each lock class: the
first notes, up to the bound, of the merge of the two results.

- In the merge for oldest first, every note of the preferred lock class comes before every note of
  the other lock class.
- In the merge for an order by value, the preferred lock class comes first among notes of equal
  value.

These facts hold for a result and its remainder:

- For one lock class, the qualifying set and the order determine the sorted qualifying set.
- For both lock classes, the sorted qualifying set depends also on the lock class of each note and
  on the preferred lock class.
- The sorted qualifying set and the bound `maxNotes` determine the result.
- The total value of a remainder is an amount, and is absent when it exceeds `MAX_MONEY`.
- A query and the same query in another order have the same qualifying set, and queries for disjoint
  lock classes have qualifying sets with no common position.
- Storage answers each query of a call from the spendable notes without the excluded positions of
  the call.

### The two queries of a search

This part also covers the two queries of a search for the lock classes of an attempt.

- The qualifying set of the oldest-first query is the list of the eligible notes.
- In the result of the most-valuable query, every eligible note comes before every dust note, and
  the result holds a dust note only when the lock classes have fewer eligible notes than the cap.

### The view and the lists of a search

This part also covers several value pools and the attempts of a search. The view of the wallet holds
the spendable notes of each value pool and the spendable transparent outputs. An attempt has the
preferred lock class alone, or both lock classes with the preferred lock class first, and its
eligible notes are built from the view.

After the call of a search, the wallet holds, for each value pool with queries and the lock classes
of each attempt of its policy, the oldest-first list and the most-valuable list. It also holds, for
each transparent source class, the list of the most valuable outputs for the lock classes of each
attempt, and the total value of the eligible outputs. That total value covers all lock classes of
the policy, and not only those of one attempt. The wallet also holds the number of the eligible
outputs of each class in the lock classes of the policy.

From the lists of notes and the parameters of the search alone, the wallet reads the lists of the
queries for the lock classes of an attempt, counts the eligible notes and adds their values, and
tests the range of the notes. With the transparent outputs that every candidate of the attempt
spends, it builds the numbers of the all-notes candidate and computes the members of its families.
For the probes and the least sufficient counts of the families, it also reads the rule context, the
layout context and the fee rule.

### The agreement of the lists with the view

These facts are about the lists of a search and the view:

- Each note list of the attempt is the first notes, up to the cap, of the eligible notes of the
  attempt in the order of the list.
- The test for the notes passes exactly when the eligible notes of the value pools with queries, in
  the lock classes of the policy, are worth at most `MAX_MONEY` in all.
- The families that the wallet builds from the note lists of the attempt have the members, the least
  sufficient counts and the evaluations of the families of all eligible notes, up to the cap.
- When the caps of the lists are the caps of the limits, a member of a family of all eligible notes
  that is within the limits holds no note beyond the lists.
- With its other arguments fixed, every function of the note lists depends only on the lists of the
  value pools and the lock classes that it covers, so the theorems hold for every value of the lists
  that agrees with the view where the wallet made queries.

## Transparent inputs and outputs

[Lean files of this part](modules.md#transparent-inputs-and-outputs) ·
[Terms of this part](glossary.md#transparent-inputs-and-outputs)

### The rounds of a search

This part covers the rounds of a search, with their sets of transparent outputs. The order of the
rounds of a group gives the order of its ordinary attempts, which are a part of
[the attempts of a search](#the-attempts-of-a-search).

- The groups of lock classes of the policy come in order.
- In each group, the wallet goes through its sets of transparent outputs, which grow: first the sets
  of legacy outputs, and then the sets that also have post-quantum outputs.

A round is one group with one set, and has at most two steps.

- In the first step, the wallet evaluates the set alone. A round with the empty set does not have
  this step.
- In the second step, the wallet makes the attempts of the round with notes. A round with a set of
  legacy outputs before the last such set does not have this step.

Two other sections are about transparent inputs and outputs:
[the facts that the model takes as given](#transparent-outputs-facts-that-the-model-takes-as-given),
and [the byte budget](#the-byte-budget).

## The search

[Lean files of this part](modules.md#the-search) ·
[Terms of this part](glossary.md#the-search)

### The fixed context and the change strategy

This part covers the fixed context of a search and its attempts. The fixed context holds what every
attempt of a search shares. The value pools with queries, the parameters of the call, and the
context of rules V0 to V3 for each kind of attempt are functions of the fixed context. The two kinds
are the attempt in the value pool of the payments, and every other attempt.

The list of change modes of a change strategy of the wallet for a payment is a function of its
settings, whether the caller gave a change memo, the closure states, the value pools in which the
account can receive change, the kind of the attempt and the source summary.

A fixed context can have these lists or any other lists. With these lists, it has the guarantees for
every change strategy, under the four guarantees that are not about a list.

### The attempts of a search

From the lists of the search and the fixed context alone, the wallet computes the attempts of a
search in their order. For each group of lock classes, in the order of the policy, these are the
attempts of the rounds of the group, in the order of
[the rounds of a search](#the-rounds-of-a-search), and then the further attempts of the group.

In a round with the empty set, the attempt in the value pool of the payments comes first among the
attempts with notes. The attempts whose source value pools are the first one, the first two, and so
on up to all, of the value pools of the group come after it, in the pool order. The value pools of
the group are the value pools with queries that have an eligible note in its lock classes.

The wallet makes no attempt for which the change strategy lists no change mode, and makes the other
attempts of the group. All these attempts are the ordinary attempts of the group.

After the ordinary attempts of a group, the wallet makes its further attempts. A further attempt
spends the notes of one value pool in the first stage of closure, and no other input. Beside another
source class, rule V2 bounds the value of the other inputs when the change goes to that value pool.
The notes of that value pool alone can pay where that bound rules out the change. The wallet makes
the attempt under four conditions on a value pool (`SearchContext.FurtherPool`), for each such value
pool in the pool order:

1. it is in the first stage of closure,
2. it is a value pool of the group,
3. for its notes alone, the change strategy lists a change mode whose change goes to it,
4. and no ordinary attempt of the group has its notes as the only source class.

Let the third condition hold, and let the request have no payment in `x`. Then the fourth condition
fails exactly when `x` is the first value pool of the group and the last first set of transparent
outputs is empty (`SearchContext.exists_ordinaryAttempt_single_iff`). Let `x` be in the first stage
of closure. For the lists of a change strategy of the wallet, the third condition then holds exactly
when the account can receive change in `x` and in no open value pool, and the policy is not
`requireTransparentChange` (`SearchContext.exists_mem_listedModes_withStrategy_iff`).

These facts hold for the list of the attempts:

- The list has no two equal attempts.
- For lists that agree with the view, an attempt is in the list exactly when it satisfies the
  conditions for an attempt in the view, or is a further attempt of a group of the policy.
- Let the lists agree with the view and pass the test of the range. Then the eligible notes of each
  attempt of the list, and the transparent outputs that every candidate of the attempt spends, are
  worth at most `MAX_MONEY` in all.
- With a valid size estimate, the spend count of a value pool in a layout within the limits is also
  at most the cap of the value pool.
- The theorem about the least count for an attempt still has further hypotheses, among them that the
  change mode is a lower-bound mode, and that a selection is sufficient in it and within the limits.

### The errors that end a search

This part also covers the evaluation of a candidate of an attempt, and the binary search with the
errors that end a search. The wallet ends a search when a call of the balance function returns the
error of the fee rule, and when an input total or the sum of the input totals exceeds `MAX_MONEY`.
Every other error of the balance function is a failed test, and the wallet goes on.

### The evaluation of a candidate and the records

In the evaluation of a candidate, the wallet goes through the change modes that the change strategy
lists for the attempt, and applies the limit test and then the balance test to each. The wallet
stops at the first change mode that passes both tests, and at the first call of the balance function
that ends the search.

The wallet has one record for the change modes with a change output, and one for the change modes
without a change output. Each is a record of the first candidate for which the wallet reaches such a
change mode, the change mode passes the limit test, and the call of the balance function returns the
error `changeBelowThreshold`. The record of a change mode without a change output has one more
condition: every change mode after it in the list passes the limit test for the candidate.

These facts hold for an evaluation:

- A passing evaluation returns the first listed change mode in which the candidate is within the
  limits and admissible, with the result of the balance function.
- A change mode that breaks a limit never ends the evaluation with an error.

### The binary search with errors

A step of a binary search calls the balance function without a limit test. The step returns an error
that ends the search, or a truth value.

- For a change mode with a change output, the truth value is whether the candidate is sufficient.
- For a change mode without one, it is whether rule V0 holds, also for a candidate that fails
  another rule.

The binary search with errors evaluates the step at the counts of the binary search without errors,
up to the first error, and returns that error. Without an error, the result is the least count of
the binary search without errors.

Let the lists agree with the view and pass the test of the range. Take a family of an attempt of the
list that varies the notes of one source value pool of the attempt. Let a member with at least one
of these notes be sufficient in a lower-bound mode. Then no step along the family for that change
mode returns an error.

### The search within an attempt with one source value pool

This part also covers the search within an attempt with one source value pool. The wallet runs over
a list of candidates in order. It stops at the first candidate that passes the evaluation and at the
first error, and for each kind of record it keeps the first record that an evaluation sets.

The claims of this section about eligible notes and about a result are for an attempt of the
request, and for lists that agree with the view.

The candidates of an attempt are these:

- In an attempt with one source value pool, the candidates hold the first notes of the list by age,
  and then the first notes of the list by value. Under the note selection `preferFewest`, the wallet
  takes only the second kind.
- In every ordinary attempt with notes, each candidate also spends the set of transparent outputs of
  its round. The candidates of a further attempt spend no transparent output.
- An attempt without a source value pool has one candidate, the set alone.

Each sequence ends at a bound: the first count at which every listed change mode breaks the limits,
or the length of the note list of the attempt.

Each candidate is a selection of eligible notes of the attempt, and a result is within the limits
and admissible in a listed change mode.

The claims that a search within an attempt returns a result or an error are for lists that agree
with the view and pass the test of the range. The claims are also for a fixed context with the
guarantees and a valid size estimate.

- Suppose that a selection with a note in the source value pool is sufficient and within the limits
  in a change mode that is not a split. Then the search returns a result or an error.
- A change mode with a change output is a lower-bound mode for an attempt unless its change goes to
  a value pool in the first stage of closure and another value pool is a source value pool of the
  attempt.

### The search within an attempt with several source value pools

This part also covers the search within an attempt with several source value pools, and the search
within any attempt. The last source value pool of an attempt in the pool order is its last value
pool, and the others are its earlier value pools.

The wallet goes through every choice of the counts of the earlier value pools, from the greatest
down, and leaves out a choice when every listed change mode breaks the limits with one note of the
last value pool. For each other choice, it takes the family by age and then the family by value, or
the family by value alone under `preferFewest`. For a family, it runs the binary search with errors
for each searched change mode: each listed change mode without a change output, and each listed
lower-bound mode whose change threshold is an amount. It then evaluates the members with the counts
found, in increasing order and each once.

For a change mode without a change output, the count is the least covering count: the least whose
member covers the payouts and the mode fee. A member that covers in some change mode covers in every
change mode without a change output.

The next two claims are for lists that agree with the view and pass the test of the range. They are
about a family that varies the notes of a source value pool of an attempt of the request.

- Let the change strategy list a change mode without a change output for the attempt, let some
  member cover in it, and let every binary search of the family end without an error. Then the
  wallet evaluates the member with the least covering count first.
- When that change mode is also the first listed one, and the member is admissible in it and within
  the limits, the member is the result of the family, and the wallet spends no further note.

The wallet can also refuse a member that covers, and it then goes on to the next count. An error of
one of these binary searches ends the search within the attempt.

After the choices, the wallet evaluates the all-notes candidate when every source value pool has at
most as many eligible notes as its cap.

These facts are about the search within an attempt of the request. The first two are for lists that
agree with the view. The second is also for lists that pass the test of the range and for a valid
size estimate. It needs no guarantees of the fixed context.

- Each candidate is a selection of eligible notes of the attempt, and a result is sound.
- Suppose that a selection with a note in each source value pool is sufficient and within the limits
  in a lower-bound mode that is not a split. Then the search returns a result or an error.
- When the search starts without a record, the wallet has after the search the first record that an
  evaluated candidate sets.

## The request and its report

[Lean files of this part](modules.md#the-request-and-its-report) ·
[Terms of this part](glossary.md#the-request-and-its-report)

### The checks of a request

This part covers the function that the wallet runs for a request, up to the end of the search over
the attempts. A potential attempt is a kind of attempt with a set of source value pools and a set of
transparent source classes, not both empty, without lock classes and without regard to eligible
notes and outputs.

Before the search, the wallet checks the request in order:

1. the request pays something: it has a payout, or a ZIP 233 amount of more than 0,
2. no value pool in the first or the second stage of closure holds a payment,
3. every value pool that holds a payment is usable,
4. every value pool whose bundle the padding of the caller requires is usable,
5. each transparent output among the payouts is worth at least its relay dust threshold,
6. coinbase outputs are not the only sources of a request with a transparent output among its
   payouts or of a payment for which the change strategy has the policy `requireTransparentChange`,
7. a request that names an ephemeral receiver names no other transparent receiver,
8. and the change strategy lists a change mode for some potential attempt.

The error of the request is the error of the first check that fails.

After the eight checks, the wallet applies the test of the range, to the notes and the transparent
outputs of the source classes together. A failed check is an error of the request, and so is a
failed test of the range.

### The search over the attempts

The wallet then searches the attempts in their order, and stops at the first attempt whose search
returns a result or ends with an error.

After a search without a result, the wallet has the first record of each kind of the whole search,
with the attempt whose search set it. That attempt can be of any group of lock classes. An ordinary
attempt can have any of the sets of transparent outputs of its group, alone or beside notes. A
further attempt has none.

### Ephemeral receivers and the routing of payments

A request that names an ephemeral receiver spends from that receiver alone: it has no value pool as
a source, and the lists of storage hold only outputs at the receiver. The model takes the lists as
given. The spend policy can permit a value pool, and that is no error. Such a request can still have
a payment in a value pool, and shielded change.

The wallet makes the first check, routes each payment to a receiver of the address of the payment,
and then makes the other checks. The two checks of the payments in the value pools pass for the
payments that it routed. The model has no routing and takes the payouts as given.

### The facts about a result

The claims about a sound result and about closure states are for lists that agree with the view.

- A result is sound for its attempt, and under the guarantees the rule of the closure state of every
  value pool holds for the transaction of the result.
- For lists that agree with the view, after the checks and the test of the range, only the error of
  the fee rule can end the search, and a call that the wallet made returns that error.
- A result comes from the first attempt whose search does not return "no result". So the search
  within every attempt with the preferred lock class alone returns no result when the result comes
  from an attempt with both lock classes.
- When the search over the earlier groups and the ordinary attempts of a group has a result or ends
  with an error, it is the search of the request. So the further attempts change no result of the
  attempts before them.

The model proves that the function returns a result or an error under these hypotheses:

- Let the lists agree with the view, let the fixed context have the guarantees, and let the size
  estimate be valid.
- Suppose that some attempt that the wallet makes has a selection with a note in each source value
  pool, sufficient and within the limits in a change mode that is not a split.
- Suppose also that the change mode is a lower-bound mode when the attempt has two or more source
  value pools.

Then the function returns a result or an error. When the request also passes the checks and the test
of the range, and the checked mode fee is present at the caps, the function returns a result.

### The report of a search without a result

This part also covers the report of a search without a result.

- With a record of a change mode with a change output, the wallet reports that the change would be
  dust, with the surplus of the record and the change threshold of its change mode.
- Otherwise, with a record of a change mode without a change output, the wallet reports that the
  surplus has no destination, with the surplus of the record, and with whether the change strategy
  lists a change mode with a change output for the attempt of the record.

Without a record, the wallet makes the all-notes calls. The attempts of the report are the attempts
with the last set of transparent outputs of each group: the set alone, and the attempts with notes
beside it. The further attempts of the group follow.

For each attempt of the report and each listed change mode that is not a split, it calls the balance
function for the all-notes candidate of the attempt, without a limit test. The first call that ends
the search ends the report with its error. Otherwise the wallet chooses the first reason that
applies to the calls.

Four reasons come from the calls.

1. For the first of the four, the wallet takes the first call that covers the payouts and whose
   all-notes candidate has a layout that breaks a limit, and reports the first limit that this
   layout breaks.
2. The second is that the surplus has no destination, with the surplus of the first call that
   returns the error `changeBelowThreshold`. The report then says that the change strategy lists a
   change mode with a change output for the attempt of that call. This is so for lists that agree
   with the view, under the guarantees and with a valid size estimate.
3. The third is the value pool of the first call that fails rule V2.
4. The fourth is insufficient funds, when every call fails rule V0, or when the wallet makes no
   call.

For insufficient funds with calls, the wallet reports the sum of the input totals and the required
amount of the call with the least excess of the required amount over the sum. A call without a
required amount comes after every call with one, and among equals the wallet takes the first call.

Without a call, the sum is 0, and the required amount is the least value of the payouts plus the
mode fee over the potential attempts of whose transparent classes the wallet knows the input size,
which can be 0. The amount is absent when there is no such value, and when the least value exceeds
`MAX_MONEY`.

For an error of the request, a result and an error that ends the search, the value of the function
for a request with its report is that error or result, unchanged. For a search without a result, the
function returns a failure with its reason, a failure with no reason, or the error of a call.

### The claims about a report

This part also covers the claims about the report of a search without a result. For lists that agree
with the view and pass the test of the range, the candidate of each entry of the all-notes calls is
the all-notes candidate of its attempt. The result of each entry is a balance, or one of the errors
`changeBelowThreshold`, `closedPoolDeposit` and `valueTooLow`.

The claims about each reason, in the sections below, are for lists that agree with the view. All but
those about "insufficient funds" are for a valid size estimate. Those about "change would be dust"
and "the surplus has no destination" also need the guarantees of the fixed context.

Let the size estimate also be valid (`LayoutContext.ValidEstimate`). When the search has no result
and no record, every entry with a change output that covers the payouts then breaks a limit. An
entry without a change output can cover the payouts within the limits: the wallet does not admit its
surplus, the list has a change mode without a change output, and a change mode after it breaks a
limit for the candidate.

For lists that agree with the view and a valid size estimate, the function for a request with its
report never returns a failure with no reason. After the checks and the test of the range, its only
error is the error of the fee rule.

### The reason "limit exceeded"

The entry of the reason "limit exceeded" is the first entry that covers the payouts and breaks a
limit. The transparent outputs of every attempt are within the byte budget, so the reported limit is
never the byte budget.

### The reason "closed value pool"

For the reason "closed value pool", under the guarantees, the change of the entry that the wallet
reads goes to the reported value pool. Let that value pool be the only source value pool. Then rule
V2 fails there for every selection with a note in each source value pool that passes rule V0.

Under the guarantees, such a call for the notes of one value pool alone, as in a further attempt, is
possible only when the payouts with the ZIP 233 amount plus the mode fee are 0
(`SearchContext.total_add_modeFee_eq_zero_of_closedPoolDeposit`).

### The reason "insufficient funds"

For the reason "insufficient funds", the claim is about every attempt of the report, with its
transparent outputs fixed: no selection with a note in each source value pool passes rule V0 in a
listed change mode that is not a split. The same holds for every split in the value pool of such a
change mode. A report of insufficient funds says nothing of an earlier set of a group.

### The reason "change would be dust"

For the reason "change would be dust", the facts are about the record of a change mode with a change
output: its attempt, its change mode, and its candidate, which the wallet evaluated.

- The candidate of the record is sufficient with the dust action `allowDustChange` when its change
  mode has one shielded change output, and the surplus is positive or the caller gave a change memo.
- It is also sufficient with that dust action when its change is transparent and the surplus is at
  least the relay dust threshold.

Then, with only that dust action changed (`SearchContext.withDustAction`), the function for a
request returns a result or an error that ends the search. For an attempt with two or more source
value pools, this claim has the hypothesis that the change mode of the record is a lower-bound mode.

With transparent change and a surplus below the relay dust threshold, the same candidate fails again
with that dust action. So does a candidate with one shielded change output, the surplus 0 and no
change memo. The report holds the surplus and the change threshold, and not which of these cases
holds.

### The reason "the surplus has no destination"

For the reason "the surplus has no destination", the candidate is that of the record, or the
all-notes candidate of the first entry whose surplus the wallet does not admit. Its change mode has
no change output, it is within the limits there, and the surplus is positive. The inputs of the
candidate are worth the payouts, plus the mode fee, plus that surplus.

- When the report comes from a record, every later change mode of the list is within the limits for
  the candidate, and rule V0 or rule V2 fails in each one with a change output.
- When the report comes from an entry, no entry covers the payouts and breaks a limit.

The report has whether the change strategy lists a change mode with a change output for the attempt
of the candidate. If it does not, its list is the change mode without a change output alone. For
another attempt of the same request, it can list one.

With a change strategy whose policy is `shieldChange`, the list has no change output when the
account can receive no shielded change for any attempt of the request. The report makes no claim
about another request.

## The proposal

[Lean files of this part](modules.md#the-proposal) ·
[Terms of this part](glossary.md#the-proposal)

### The lists with splits

This part covers the change mode of the proposal after the search has a result. A list with splits
is a list of change modes whose change modes that are not splits are the list of the attempt, in the
same order. A split is a change mode with two or more change outputs.

Directly before one change output in a value pool, the list can have splits in that value pool, in
decreasing number of change outputs. The change strategy lists such a list when it is asked for
splits.

A list with splits has no further condition on the least values of a split: each is positive by the
type of a split. The condition for listing a split is a separate one.

### The choice of the change mode

The wallet chooses the change mode for the candidate of the result over that list. It goes through
the list in order, applies the limit test and the balance test to each change mode, and takes the
first change mode that passes both, with its balance. The wallet skips a split whose fee the fee
rule does not give. Without a list from storage, the wallet keeps the change mode and the balance of
the result.

The outcome is the unswept proposal: the proposal before the wallet adds further inputs to it.

These facts hold for the choice. The first is for a fixed context with the guarantees, under which
the list of the attempt has no split. The value in it is the outcome of the evaluation: a change
mode with its balance, an error, or no change mode.

- Over the list of the attempt, the choice of the change mode has the value of the evaluation of the
  search.
- For every list with splits, the choice for the candidate of a result returns a change mode: the
  change mode of the result with its balance, or a split before it. The change mode with one change
  output in the same value pool comes after such a split. The change of the split can go to another
  value pool than the change of the result.

### The facts about the unswept proposal

These facts are for lists that agree with the view, and for an unswept proposal with a change mode.
The facts about closure states and about value pools that are not usable also need the guarantees of
the fixed context.

The unswept proposal is a sound proposal: its notes are a selection of eligible notes with a note in
each source value pool, and its candidate is within the limits and admissible in its change mode.
The value is conserved, and the change values and the fee of the balance are the values of rule V1.

- Without a change memo, no change output of a proposal is worth 0.
- Each change output of a split is worth at least its least value, and at least the policy dust
  threshold when the change strategy lists only splits that satisfy the condition for listing and
  the dust action is not `allowDustChange`.
- The rule of the closure state of every value pool holds for the unswept proposal, its layout has
  no bundle in a value pool that is not usable, and its fee is at least the mode fee.
- The fee exceeds the mode fee only in two cases, by at most `maxSurplusToFee`: with one shielded
  change output, a change memo and the dust action `addDustToFee`, or without a change output.

Under the conditions for a report "change would be dust"
([The claims about a report](#the-claims-about-a-report)), the next claim holds. It does not assume
that the unswept proposal has a change mode.

For the reason "change would be dust", let the candidate of the record be sufficient with the dust
action `allowDustChange`, and let the change mode of the record be a lower-bound mode when the
attempt has two or more source value pools. Then the request with that dust action has a result
whose unswept proposal has a change mode, when no call of its search returns the error of the fee
rule. The unswept proposal has a change mode without a list with splits, and with every list with
splits for the attempt of that result.

### The free inputs of a proposal

This part also covers the free inputs of a proposal.

- A dust note is a spendable note worth more than 0 and at most the floor.
- An uneconomic output is a spendable transparent output worth more than 0 and at most the floor of
  its class.
- A free input is a dust note or an uneconomic output that the wallet spends in addition to the
  inputs of the result, where the mode fee with the spend is at most the mode fee without it.

The wallet takes the dust notes of a value pool from its most-valuable list for the lock classes of
the attempt of the result, in the order of the list.

The wallet looks for free inputs in a value pool when the value pool is a source value pool of the
result, holds a payment or is the value pool of the change, when it is a value pool of the request,
and when its cap is at least 1. The wallet goes through these value pools in the pool order.

The wallet then goes through the transparent input classes that are source classes of the request:
the classes of the kinds that it spends before notes first, and within each part the class with the
smaller input first, and for equal sizes the class without coinbase outputs.

The free outputs of a class are its uneconomic outputs at the address of a transparent input of the
unswept proposal, from the list of the class for the lock classes of the attempt of the result, in
the order of the list. So the wallet adds no free transparent input to an unswept proposal without a
transparent input, also beside a transparent payout and with transparent change.

### The search for free inputs

For each value pool and each class, the wallet finds the greatest number of further spends in it for
which the fee rule returns a mode fee of at most the mode fee of the unswept proposal. It then goes
through the counts from that number down to 1. The mode fee does not fall with further spends, so
each of these counts has the mode fee of the unswept proposal.

Each candidate has the inputs of the proposal that the wallet kept from the steps before, and the
first inputs of this step. It keeps the first candidate with that many first dust notes, or first
free outputs, that passes the tests of a candidate with further inputs (the test of the range, the
test of the list of change modes for its source value pools and its transparent inputs, the limit
test and the balance call) and whose transaction pays at most the fee of the unswept proposal. The
wallet uses that fee as the bound in every step; with the fee that the kept proposal pays as the
bound, the searches are the same.

With a free note in a value pool that is no source, and with a free transparent input, the attempt
of the proposal has the kind `general`. The procedure has no error, and its value is the unswept
proposal or a proposal with free inputs.

### The facts about a proposal with free inputs

The next facts, and those on the proposal of a request, are for a fixed context with the guarantees
and for lists that agree with the view.

The proposal with free inputs of a result is sound with free inputs: a sound proposal with further
inputs, with the change mode and the mode fee of the unswept proposal, and a fee at most the fee of
the unswept proposal.

- Its notes in each value pool are the notes of the result followed by distinct dust notes.
- Its transparent inputs are those of the result followed by first free outputs of each class, in
  the order of the classes.
- Its candidate is within the limits and admissible in the change mode of the unswept proposal, with
  the mode fee of the unswept proposal. The change mode is that of the unswept proposal, which can
  differ from the change mode of the result.
- The transaction of the proposal with free inputs pays the fee of the unswept proposal when it has
  no free input, and exactly the mode fee when it has one. The fee falls only when the unswept
  proposal adds its surplus to the fee under `addDustToFee` and the surplus with the free inputs is
  at least the policy dust threshold or above the cap; the fee saved then goes to the change.
- Its change values sum to those of the unswept proposal plus the total value of the free inputs and
  the fee saved.
- The rule of the closure state of every value pool holds for it, and its layout has no bundle in a
  value pool that is not usable.

Write `D` for the total value of the free inputs, `D_x` for the value of the free notes in a value
pool `x`, and `S` for the fee saved. The net value of a value pool `x` other than that of the change
is lower by `D_x`, and the net value of the value pool of the change is higher by `D - D_x + S`. So
the net value of the value pool of the change stays the same only when all free inputs are in that
value pool and `S` is 0.

When the wallet passes over the inputs of a step, it does not try them again together with those of
a later step, also when both together would reach the policy dust threshold.

### The sweep

This part also covers the sweep and the proposal of a request. A note-management policy keeps the
notes of one value pool, the managed value pool, close to a target distribution of values. Its sweep
plan has a greatest number of logical actions of the bundle of the managed value pool, and lists of
notes of the managed value pool that the policy admits, in its order of preference.

In the model, the sweep plan and the lists with splits of each candidate are inputs. The theorems on
a sweep have a hypothesis on the lists of the plan (`SweepPlan.ListsValid`).

- Each note of a list is a spendable note of the managed value pool in a lock class of the attempt
  of the result.
- Each note is worth more than 0 and is no note of the result.
- No list has a note twice.

When storage gives no answer to the request to storage before the choice of the change mode, the
lists with splits are `none` and the wallet has no sweep plan; when storage gives no answer to a
query of a sweep, the sweep plan has no list.

The wallet sweeps exactly when it has a sweep plan, the managed value pool is the only source value
pool of the result, and the policy of the change strategy is not `requireTransparentChange`;
otherwise it adds free inputs. The result can have transparent inputs beside its one source value
pool, and the proposal of a sweep then has the same transparent inputs. When the result has
transparent inputs and no note, it has no source value pool, and the wallet does not sweep.

### The tests of a sweep

In a sweep, the wallet goes through the lists in order, and through the counts `j` of each list from
its length down to 1. For the candidate of the result with the first `j` notes of the list, it tests
the range, chooses the change mode again over the lists with splits of the candidate, tests that
this change mode has a change output, tests the conditions of the plan on the layout, and tests two
conditions on the fee.

The bundle of the managed value pool has at most the logical actions of the plan, every other bundle
has the spends and the real outputs of the unswept proposal, and the transparent part is that of the
unswept proposal; every other value pool then has the same number of change outputs as in the
unswept proposal, and every other bundle all its numbers.

The amount that a transaction pays above its mode fee is the fee that it pays less the mode fee of
its change mode for its spend counts.

- By the first condition on the fee, the transaction of the candidate pays at most as much above its
  mode fee as the transaction of the unswept proposal.
- By the second, the transaction of the candidate pays at most the fee that the transaction of the
  unswept proposal pays plus the total value of the notes of the sweep.

Neither condition implies the other.

A candidate passes when it passes these six tests. The wallet keeps the first candidate that passes,
and the wallet keeps the first list with such a candidate. Without one, the proposal is the unswept
proposal, and the wallet adds no free input.

### The facts about a proposal of a sweep

These facts are for lists that agree with the view, and for a sweep plan whose lists satisfy the
hypothesis `SweepPlan.ListsValid` of [the sweep](#the-sweep). The facts of the closure states also
need the guarantees of the fixed context.

- A proposal of a sweep with further notes has a change output, also when the unswept proposal has
  none.
- Every proposal of a sweep is a sound proposal with further inputs: within the limits, admissible,
  with conservation, rules V1, V2 and V3, the facts of the fee and of the closure states.
- The total value of the change outputs of the proposal of a sweep is at least that of the unswept
  proposal. The bound is on the total value, and not on the value of each change output.
- The change and the mode fee of the proposal of a sweep are together at least the change and the
  mode fee of the unswept proposal plus the value of the notes of the sweep. The mode fee can rise
  by more than that value, when the amount above the mode fee falls.

The rise of the mode fee has a bound of its own. When the wallet keeps a part of a list, the bundle
of the managed value pool has at most the logical actions of the plan, so the mode fee rises by at
most the floor of the fee rule for each logical action of the plan beyond those of that bundle in
the unswept proposal, and does not rise when that bundle already has at least the logical actions of
the plan. When the wallet keeps no part, the proposal is the unswept proposal, whose bundle can have
more logical actions than the plan.

### The proposal of a request

The facts of this section are for a fixed context with the guarantees and for lists that agree with
the view, as
[the facts about a proposal with free inputs](#the-facts-about-a-proposal-with-free-inputs) are. For
a proposal of a sweep, the soundness also needs a sweep plan whose lists satisfy
`SweepPlan.ListsValid` ([The sweep](#the-sweep)). That the function returns a proposal for a result
needs none of these conditions.

The proposal of a request has the outcome type of the function for a request with its report, with
the proposal of the result in place of the result. For a result, the function returns a proposal and
never an error: the unswept proposal, then the sweep or the free inputs.

When the choice of the change mode for the candidate of the result returns no change mode or an
error, which does not happen for lists with splits, the wallet keeps the change mode and the balance
of the result, and finishes the proposal as it does without lists with splits; that proposal is
sound too.

The fee and the surplus:

- When a proposal of a payment has no change output, the transaction pays the mode fee plus the
  whole surplus, and the proposal of the payment has no further input: no free input without a
  sweep, and no further note of a sweep.
- For every change mode, the transaction pays at most `maxSurplusToFee` above its mode fee.

Transparent outputs and the policy of the change strategy:

- When a proposal has transparent change, the change output is worth at least its relay dust
  threshold, and the transaction pays exactly the mode fee.
- No transparent output of a proposal is worth less than its relay dust threshold, neither a payout
  nor transparent change.
- With the change modes of a change strategy of the wallet, a proposal that spends a coinbase output
  has no transparent output, and transparent change of a proposal that spends a post-quantum output
  is a post-quantum output.
- With the policy `shieldChange`, no proposal has transparent change.
- With the policy `requireTransparentChange`, no proposal has shielded change, and none spends a
  coinbase output.
- With the policy `transparentChangeAllowed`, a proposal has transparent change only when the change
  strategy has no shielded change for it.

Transparent inputs:

- The transparent inputs of every proposal of a request are spendable outputs of the view in source
  classes of the request, and no two of them have the same outpoint.
- A proposal spends from the addresses of the transparent inputs of the result, and from no other
  address. So each free transparent input has the kind and the input size of a transparent input of
  the result, and none is the first post-quantum input.

Under the conditions for a report "change would be dust"
([The claims about a report](#the-claims-about-a-report)), the next claim holds. For the reason
"change would be dust" with transparent change, the request with the dust action `allowDustChange`
has a result when the surplus is at least the relay dust threshold and no call of its search returns
the error of the fee rule.

## All-funds requests

[Lean files of this part](modules.md#all-funds-requests) ·
[Terms of this part](glossary.md#all-funds-requests)

### The request and its residual output

This part covers all-funds requests. With an all-funds request, a caller asks the wallet to spend
all funds in the input classes that the request names. The request has one residual output: the
output that has the input totals less the other payouts, the ZIP 233 amount and the mode fee.

There are three paths.

- In a send-max, the residual output is the payment to the recipient, and for a recipient of ZIP 320
  the ephemeral output of the first transaction. The payment can be a transparent output of any
  size, for example of the size of a post-quantum output.
- In a shielding, the wallet spends transparent outputs alone, and the residual output is shielded
  change: first one change output, which the wallet can then split.
- In a coinbase shielding, the wallet spends coinbase outputs alone, at most as many as the count of
  the caller, and the residual output is a shielded payment to a given address.

### The least residual

The wallet can answer the request with a candidate that is within the limits and whose residual is
at least the least residual of the request. The least residual depends on no input. It is the
greatest of the numbers that apply: the least value of the path, the relay dust threshold of a
transparent residual output, and the cutoff from which one shielded change output has a positive
surplus whole under rule V1.

The residual output can also be a split into two or more shielded change outputs. The sum of the
least values of these outputs then applies in the place of that cutoff.

### The inputs that one transaction can spend

A caller can ask for the inputs that one transaction can spend. The wallet then goes through the
non-empty sets of the named input classes with a non-empty list. The list of a class is the eligible
inputs at the front of the list that storage returns for it.

For each set, it takes the choice with every input of the lists, when that choice is within the
limits. Otherwise it goes through the choices of positive counts of all classes of the set but the
last, and takes the greatest positive count of the last class within the limits, if there is one.

It keeps the taken choice with the greatest residual, and of the choices with the same residual the
first in the order of the choices (`CountChoices.Precedes`).

When the selection keeps a choice, no choice within the limits has a greater residual, and every
other one with the same residual comes later in this order (`AllFundsRequest.IsFirstGreatest`). This
includes the choices that the wallet does not take. The selection ends without an error and keeps no
choice exactly when no choice is within the limits
(`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`).

### A request for everything

A caller can also ask for everything. The wallet then makes no selection, and the one candidate has
every eligible input. The two functions make the same test of the range first, and a failed test is
an error of the request.

### The work limit

Before the selection of a request for the inputs that one transaction can spend, the wallet compares
the work of the selection with its work limit, and returns an error of the request when the work is
more (`AllFundsRequest.withWorkLimit`). A request for everything has no selection and no work limit.

The outcome that a wallet returns for the inputs that one transaction can spend is the outcome with
the limit: that of `AllFundsRequest.maxSpendable` with the limit for the first proposal, and that of
`AllFundsRequest.maxSpendableFinal` with the limit for the whole request.

An outcome with the limit that is `.ok` is the outcome without it
(`AllFundsRequest.withWorkLimit_eq_ok_iff`). A request can have a proposal without the limit, and
the error with it.

### The outcomes of the two functions

The next sentences are about the functions without the limit. After the test of the range, under
assumptions that the model states (`AllFundsRequest.Assumptions`), each function returns a proposal,
a failure with one reason, or the error of the fee rule.

For the inputs that one transaction can spend, the first proposal has the greatest residual of all
non-empty selections of eligible inputs of the view with which the wallet can answer the request.
When a value is missing, it is the least that is missing for a non-empty selection of eligible
inputs within the limits.

For everything, there is a proposal exactly when three conditions hold.

- No report of storage has an input worth more than the floor of its class.
- There is an eligible input.
- The candidate of all eligible inputs is admissible.

The reports are about inputs that the request cannot spend. One of them is about the notes in a
value pool that the spend policy permits and that is not usable. The notes of such a value pool are
no named input class.

A request that names an ephemeral receiver asks for no note, and the wallet does not read that
report for it. For the inputs that one transaction can spend, the wallet leaves these notes out and
does not read that report.

An input that storage reports and that is worth at most the floor of its class does not prevent a
proposal. A proposal for everything spends every eligible input of the request. It need not spend
every input of the wallet.

### The final proposal

The proposal of either function is the first proposal of the request. The wallet then makes two
steps.

When the residual output is change, the wallet can split it. It goes through a list of change modes
up to the change mode of the request, and takes the first split with which the inputs of the first
proposal are admissible (`AllFundsRequest.unswept`). A split has a mode fee that is at least as
high, so the residual does not rise. When the wallet takes no split, the first proposal stays as it
is. The result is the unswept proposal.

In the second step, the wallet adds free inputs, by the procedure of a payment
(`AllFundsRequest.withFreeInputs`). It takes them from the named input classes alone, and a free
transparent input is at the address of a transparent input of the unswept proposal. The mode fee
stays the same, and the value of the free inputs goes to the residual output. For a split, the
wallet divides the whole new residual among the change outputs, so the value of one output can fall,
and never below its least value.

The result is the final proposal, which the two functions for a whole request return
(`AllFundsRequest.maxSpendableFinal`, `AllFundsRequest.everythingFinal`).

- The final proposal spends from the addresses of the first proposal.
- A failure and an error stay as they are: uneconomic inputs do not supply a missing value.
- The final proposal is not claimed to have the greatest residual.

## What the model takes as given, and what it leaves out

### Transparent outputs: facts that the model takes as given

The model takes these facts about transparent outputs as given.

- The view of the wallet holds the spendable transparent outputs of each lock class, and no two of
  them have the same outpoint.
- Each output has an address and a coinbase status, and all outputs at one address have one kind and
  one input size (`OutputAddress`).
- A P2PKH input has the standard size, storage computes the size of a P2SH input from the redeem
  script of the address, and the wallet sets the size of a post-quantum input from the spending key
  of the receiver.

The wallet must make sure of two facts when it forms a view. One receiver has one address value, in
every list, in every lock class and for both coinbase statuses, and two receivers have two. So the
wallet has one input size for all outputs at a receiver.

The kind and the size slot of the address, with the coinbase status, are the transparent input class
of the output (`SpendableOutput.cls`). The class and the coinbase status are those that the wallet
has for the output, and the model has no test of them against the chain.

The size of an input of each class is a value of the layout context. The field
`TransparentSources.sizeKnown` holds the classes whose input size the wallet knows without an
output. The wallet must set it to `true` for both classes of the P2PKH size slot, one for each
coinbase status, and for no other class.

### Transparent outputs: parts that the model does not have

The model does not have these parts of a payment with transparent outputs.

- It has no storage: it does not say how storage finds the outputs of the view.
- A list of outputs has no remainder, and the wallet has the total value and the number of the
  eligible outputs of a class instead.
- The model has the first transaction of a ZIP 320 payment, and not the second.

### All-funds requests: facts that the model takes as given

The model takes these facts about an all-funds request as given.

- The lists from storage, and the number and the total value of the eligible inputs of each named
  input class, come from one view of the wallet. The wallet has the number and the total value also
  for a class with the cap 0.
- The lists from storage have the uneconomic inputs of a class behind its eligible inputs, when the
  cap leaves room.
- The list of change modes with splits is given too, or no list when storage gives no answer to the
  wallet. The wallet reads the list once, for the choice of the split. In the step with free inputs,
  the wallet keeps the split that it took, and does not read the list.

For a request for everything, storage reports the inputs that the request cannot spend from the same
view (`EverythingReports`). For a request that names all receivers of the account, some unspent
outputs at ephemeral receivers are in no report. Such a request does not ask for them, and can have
a proposal without them.

Storage must keep each unspent note or output in at most one of the four reports. The model does not
say how storage finds the inputs, and has no theorem that a report is complete or that the reports
have no common output.

For a recipient of ZIP 320, the fee of the second transaction and the size of its output are given.

The wallet makes the checks of the request before it calls a function of the model. The check that a
payment request pays something is not one of them: an all-funds request fixes one output that
receives what is left. The model has a part of them as a proposition, on which the theorems depend
(`AllFundsRequest.MeetsPreconditions`), and has no function that returns their errors.

Take a request that names no ephemeral receiver, and whose spend policy permits only value pools
that are not usable. The request can satisfy the proposition, and names no input class. For
everything, its reason is that inputs do not qualify when a reported note of such a value pool is
worth more than the floor of its class, and otherwise that there is no eligible input.

### All-funds requests: parts that the model does not have

The model does not have these parts of an all-funds request.

- It does not say how a change strategy makes the list of change modes with splits, or which upper
  bound on the change a policy for the notes of the wallet receives.
- It has no sweep for an all-funds request.
- It has no second transaction for a recipient of ZIP 320.
- It has no bound on the number of the tests of the limits in the selection. For `m` named classes
  with a non-empty list, there are `2^m - 1` non-empty sets. For a valid size estimate, the number
  of the choices that the wallet takes is at most the work of the selection
  (`AllFundsRequest.length_takenChoices_le_selectionWork`). The wallet compares that work with its
  work limit.

## Correspondence with the released code

### The fee rules

The fee rules of the model correspond to the released fee rules of `zcash_primitives` within limits.

- In the model, the fee is a function of a number of logical actions. Under the ZIP 317 rule, the
  logical actions of the transparent part are a function of the sizes of the inputs and outputs of
  the layout and of the rates of the rule, as under the released rule.
- The model computes the sizes, the actions and the fee in natural numbers. The released rule
  computes in bounded integers: `fee_required` returns an error for an input of unknown size, and
  when a sum of sizes or the fee leaves the range of its integer type.
- In the model, a rule can have any natural numbers as its parameters, also numbers with which the
  released code cannot construct a rule. `FeeRule::non_standard` refuses a zero `D` or `U`. The
  model admits them: with `D = 0` or `w = 0` the transparent part has no input action, and with
  `U = 0` no output action.

For every rule, the checked mode fee is absent exactly when the mode fee as a natural number exceeds
`MAX_MONEY`.

### The byte budget

The byte budget of the model is one test: the transparent input bytes of a layout, the sum over the
transparent input classes of the number of inputs times the size of an input of the class, are at
most the budget. The limits of the model (`Limits`) have none on the number of transparent inputs.
Only a coinbase shielding has a limit on that number: the count of the caller
(`PathBound.coinbaseInputs`).

The released wallet of `zcash_client_backend` computes the budget as the lesser of a share of a
block, 10 percent of `MAX_BLOCK_BYTES` by default, and the bytes that the size bound leaves beside
the frame and the outputs of a shielding transaction (`transparent_input_bytes`). From the budget it
computes a count: the budget divided by the standard size of a P2PKH input (`shielding_max_inputs`).

- For an ordinary transfer, the wallet limits the number of legacy inputs that it gathers to that
  count, and does not test the sum of their sizes against the budget. When the wallet adds
  post-quantum inputs to such a transfer, their byte limit is the budget less the estimated bytes of
  the legacy inputs at version 7, and 0 if those are more.
- For shielding, the wallet takes the lesser of the count and the limit that the caller names, and
  tests the bytes only when it tries post-quantum inputs (`fits_byte_budget`).
- For the transfer to a post-quantum receiver, the wallet takes the count from the default share of
  a block, and the byte limit of the legacy inputs from the bytes that the layout of that transfer
  leaves.

In the model, a candidate can have more inputs than that count when the sizes of its inputs sum to
at most the budget.

## Examples

The example modules hold examples that Lean checks during the build.
[`modules.md`](modules.md#examples) describes each of them.

These fixture modules hold the values that several example modules use:

- `InputSelection.Examples.Fixtures`
- `InputSelection.Examples.AllFundsFailureFixtures`
- `InputSelection.Examples.AllFundsFixtures`
- `InputSelection.Examples.AttemptFixtures`
- `InputSelection.Examples.AttemptListFixtures`
- `InputSelection.Examples.BoundaryFixtures`
- `InputSelection.Examples.ChangeStrategyFixtures`
- `InputSelection.Examples.ExactPaymentFixtures`
- `InputSelection.Examples.FreeOutputFixtures`
- `InputSelection.Examples.NoChangeFixtures`
- `InputSelection.Examples.NoteListFixtures`
- `InputSelection.Examples.OneSourceFixtures`
- `InputSelection.Examples.OutputPaymentFixtures`
- `InputSelection.Examples.OutputSetFixtures`
- `InputSelection.Examples.PaddingFixtures`
- `InputSelection.Examples.PoolSetFixtures`
- `InputSelection.Examples.RequestFixtures`
- `InputSelection.Examples.RoundFixtures`
- `InputSelection.Examples.SettingsFixtures`
- `InputSelection.Examples.SplitFixtures`
- `InputSelection.Examples.SweepFixtures`
- `InputSelection.Examples.TransparentFixtures`

The imports of the modules follow these rules:

- The only example modules that another example module imports are fixture modules.
- The example modules `Amounts`, `ChoiceWorkCases` and `TakenChoicesCases` import no fixture module.
  Every other example module that is no fixture module imports at least one.
- The root module `InputSelection` and the model modules import no example module.

`lake build` checks every example module, because the glob `InputSelection.*` of `lakefile.toml`
includes every module under `InputSelection/`.
