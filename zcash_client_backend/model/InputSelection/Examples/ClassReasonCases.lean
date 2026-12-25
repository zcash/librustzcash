import InputSelection.BalanceCall
import InputSelection.ClassOutcomes
import InputSelection.Examples.AllFundsFailureFixtures
import InputSelection.Examples.ClassRequestFixtures

/-!
# Examples for the outcomes of a request by class

A proposal of the second selection; proposals with an excess, one of them beside a call of the
ordinary balance function with another result; each reason for which a request by class has no
proposal, with its numbers; examples of the priority among the reasons; an instance in which neither
selection is within the limits and other notes would be; the errors; and the theorems on the
outcomes, instantiated. The root module `InputSelection` and the model modules import no example
module. `lake build` checks every example module.
-/

namespace InputSelection.Examples.ClassReasonCases

open InputSelection
open InputSelection.Examples.Fixtures (notesOf note zat listWith)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase fromNU8Rule)
open InputSelection.Examples.AllFundsFixtures (allFundsProposal)
open InputSelection.Examples.AllFundsFailureFixtures (noReports lockedReport oneSaplingNoteLists)
open InputSelection.Examples.SettingsFixtures (settingsWith)
open InputSelection.Examples.ClassRequestFixtures

/-! ## Proposals -/

/-- The proposal of the second selection. The first notes by age are worth the exact amount 30,000,
and pay too high a fee. The transaction has the one note of 30,000 and pays 20,000, and its output
has the value 10,000. -/
example :
    (worked .nothing).outcome noReports (workedLists .nothing []) =
      .ok (.result (allFundsProposal (notesOf [] [note 30_000 5] []) []
        (.noChangeOutput (some (.shielded .ironwood))) [] (zat 20_000))) := by
  decide

/-- The excess of two exact classes. A Sapling note and an Orchard note of 13,000 are worth 3,000
more than the exact amount 10,000 each. The excess 6,000 is at least the threshold 5,000, and goes
to one change output. For the exact amount 13,000 of Orchard, the excess is 3,000 and the wallet
refuses it. -/
example :
    let q := fun amount =>
      classRequest (.fixed 1_000) rejectFive (.exact 10_000) (.exact amount) .nothing
    let notes := notesOf [note 13_000 0] [note 13_000 0] []
    (q 10_000).outcome noReports (classLists (q 10_000) notes notes) =
        .ok (.result (allFundsProposal notes [] (.shielded .ironwood .one) [zat 6_000]
          (zat 1_000))) ∧
      (q 13_000).outcome noReports (classLists (q 13_000) notes notes) =
        .ok (.failure (some (.changeRefused 3_000 (.belowThreshold 5_000)))) := by
  decide

/-- A closed value pool of the change. With the excess 0 there is a proposal, without a value pool
of the change. With the excess 1 the wallet refuses the excess. -/
example :
    let q := withChangeClosure (exactThirty rejectFive) .firstStage
    let lists := fun value => exactThirtyLists [note value 0]
    q.outcome noReports (lists 30_000) =
        .ok (.result (allFundsProposal (notesOf [] [note 30_000 0] []) [] (.noChangeOutput none) []
          (zat 1_000))) ∧
      q.outcome noReports (lists 30_001) =
        .ok (.failure (some (.changeRefused 1 .changePoolClosed))) := by
  decide

/-- The excess 6,000 under `addDustToFee`, with the threshold 5,000 and the cap 20,000. The marginal
fee is 1,000. The proposal has a change output of 6,000 and the fee 6,000, and the output of the
request has the value 24,000. The ordinary balance function can add the excess to the fee. The call
without a change output, with the output of the request at the value 26,000, returns the fee
10,000. -/
example :
    let q := classRequest fromNU8Rule (settingsWith .addDustToFee 5_000 20_000) .nothing
      (.exact 30_000) .nothing
    let notes := notesOf [] [note 36_000 0] []
    q.outcome noReports (classLists q notes notes) =
        .ok (.result (allFundsProposal notes [] (.shielded .ironwood .one) [zat 6_000]
          (zat 6_000))) ∧
      (Candidate.ofNotes notes []).balanceCall q.context.layout q.context.feeRule (q.rules 24_000)
        (.shielded .ironwood .one) = .ok { changeValues := [zat 6_000], feePaid := zat 6_000 } ∧
      (Candidate.ofNotes notes []).balanceCall q.context.layout q.context.feeRule (q.rules 26_000)
        (.noChangeOutput (some (.shielded .ironwood))) =
          .ok { changeValues := [], feePaid := zat 10_000 } := by
  decide

/-! ## The reasons before the selections -/

/-- An input of a class with `everything` does not qualify, and the eligible notes of an exact class
are worth less than its amount. The reason is the first of the two. The same report has no effect
when the request takes what one transaction can spend of the legacy outputs, and the reason is then
the exact amount. -/
example :
    let q := fun mode =>
      classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) .nothing (.all mode)
    let notes := notesOf [] [note 6_000 0] []
    let outcome := fun mode =>
      (q mode).outcome (lockedReport [2_000]) (classLists (q mode) notes notes)
    outcome .everything = .ok (.failure (some (.allFunds (.inputsDoNotQualify
        [(.transparent p2pkh, { count := 1, total := 2_000, greatest := 2_000 })] [] [])))) ∧
      outcome .maxSpendable =
        .ok (.failure (some (.exactAmountMissing .orchard 6_000 30_000))) := by
  decide

/-- An exact amount that all eligible notes are not worth. Three notes of 6,000 are worth 18,000.
The cap of Orchard is 2, and the reason has the total over all eligible notes. When Sapling is also
short of its amount, the reason has Sapling, the first in the pool order. The second assertion is
about the order of the value pools within one reason. -/
example :
    let q := withLimits (exactThirty rejectFive) (bundleLimits 300 2 330)
    let two := withLimits
      (classRequest (.fixed 1_000) rejectFive (.exact 10_000) (.exact 30_000) .nothing)
      (bundleLimits 300 2 330)
    let lists := exactThirtyCapped (cappedList [note 6_000 0, note 6_000 1] 1 6_000)
    q.outcome noReports lists =
        .ok (.failure (some (.exactAmountMissing .orchard 18_000 30_000))) ∧
      two.outcome noReports lists =
        .ok (.failure (some (.exactAmountMissing .sapling 0 10_000))) := by
  decide

/-- A missing exact amount comes before an exact amount that needs more notes than the cap, also
when its value pool is the later one. Three Orchard notes of 12,000 are worth the amount 30,000, and
the cap of Orchard is 2. One Ironwood note of 6,000 is not worth the amount 10,000. The reason has
Ironwood. With a note of 10,000 in Ironwood, the reason has Orchard. -/
example :
    let q := withLimits
      (classRequest (.fixed 1_000) rejectFive .nothing (.exact 30_000) (.exact 10_000))
      (bundleLimits 300 2 330)
    let outcome := fun value =>
      let lists := fun
        | .sapling => listWith []
        | .orchard => cappedList [note 12_000 0, note 12_000 1] 1 12_000
        | .ironwood => listWith [note value 0]
      q.outcome noReports (listsOf lists lists)
    outcome 6_000 = .ok (.failure (some (.exactAmountMissing .ironwood 6_000 10_000))) ∧
      outcome 10_000 =
        .ok (.failure (some (.exactAmountOverCap .orchard (.bundle .orchard)))) := by
  decide

/-- The second and the third report of storage: a P2PKH output of 3,000 at an ephemeral receiver of
the account, and a coinbase output of 4,000. With `everything` for the legacy outputs, the reason
has both. With `maxSpendable`, the reports have no effect, and the request has a proposal. -/
example :
    let reports : EverythingReports := { noReports with
      ephemeral := fun t => .ofValues (if t = p2pkh then [3_000] else [])
      excluded := fun t => .ofValues 1_000 (if t = p2pkhCoinbase then [4_000] else []) }
    let q := fun mode =>
      classRequest fromNU8Rule rejectFive .nothing (.exact 30_000) .nothing (.all mode)
    let notes := notesOf [] [note 30_000 0] []
    let outcome := fun mode => (q mode).outcome reports (classLists (q mode) notes notes)
    outcome .everything = .ok (.failure (some (.allFunds (.inputsDoNotQualify []
        [(p2pkh, { count := 1, total := 3_000, greatest := 3_000 })]
        [(p2pkhCoinbase, { count := 1, total := 4_000 })])))) ∧
      outcome .maxSpendable = .ok (.result (allFundsProposal notes []
        (.noChangeOutput (some (.shielded .ironwood))) [] (zat 4_000))) := by
  decide

/-- No eligible input. The request takes everything of Sapling and of the legacy outputs. The only
Sapling note is worth 1,000, the floor of its class. With an input that does not qualify, the reason
is that input. -/
example :
    let q := classRequest fromNU8Rule rejectFive (.all .everything) .nothing .nothing
      (.all .everything)
    let lists := classLists q (fun _ => []) (notesOf [note 1_000 0] [] [])
    q.outcome noReports lists = .ok (.failure (some (.allFunds .noEligibleInput))) ∧
      q.outcome (lockedReport [2_000]) lists = .ok (.failure (some (.allFunds (.inputsDoNotQualify
        [(.transparent p2pkh, { count := 1, total := 2_000, greatest := 2_000 })] [] [])))) := by
  decide

/-! ## The reasons of the second selection -/

/-- An exact amount that needs more notes than one transaction holds. With the cap 2 of Orchard, the
two most valuable of three notes of 12,000 are worth 24,000. With the cap 0, the list of Orchard is
empty, and one note of 32,000 is eligible. The layout of one note more than the cap breaks the limit
of the Orchard bundle in both cases. -/
example :
    let q := fun limit => withLimits (exactThirty rejectFive) (bundleLimits 300 limit 330)
    (q 2).params.cap .orchard = 2 ∧ (q 0).params.cap .orchard = 0 ∧
      (q 2).outcome noReports
          (exactThirtyCapped (cappedList [note 12_000 0, note 12_000 1] 1 12_000)) =
        .ok (.failure (some (.exactAmountOverCap .orchard (.bundle .orchard)))) ∧
      (q 0).outcome noReports (exactThirtyCapped (cappedList [] 1 32_000)) =
        .ok (.failure (some (.exactAmountOverCap .orchard (.bundle .orchard)))) := by
  decide

/-- The exact amount of Orchard needs more notes than its cap, so there are no notes of the exact
classes and no excess. The Sapling note is worth 1 more than its amount. With notes for Orchard
without an excess, the wallet would refuse the excess of 1. The reason is the amount beyond the
cap. -/
example :
    let q := withLimits (classRequest (.fixed 1_000) rejectFive (.exact 10_000) (.exact 30_000)
      .nothing) (bundleLimits 300 2 330)
    let lists := fun
      | .sapling => listWith [note 10_001 0]
      | .orchard => cappedList [note 12_000 0, note 12_000 1] 1 12_000
      | .ironwood => listWith []
    q.outcome noReports (listsOf lists lists) =
      .ok (.failure (some (.exactAmountOverCap .orchard (.bundle .orchard)))) := by
  decide

/-- The wallet refuses an excess of 1: because it is less than the threshold, or because the account
cannot receive change. When the value pool of the change is also closed, the cause is that it is
closed. -/
example :
    let q := exactThirty rejectFive
    let lists := exactThirtyLists [note 30_001 0]
    q.outcome noReports lists = .ok (.failure (some (.changeRefused 1 (.belowThreshold 5_000)))) ∧
      (withoutChangeReceiver q).outcome noReports lists =
        .ok (.failure (some (.changeRefused 1 .cannotReceiveChange))) ∧
      (withChangeClosure (withoutChangeReceiver q) .secondStage).outcome noReports lists =
        .ok (.failure (some (.changeRefused 1 .changePoolClosed))) := by
  decide

/-- A value pool of the change that is not active, not usable, and in which the account cannot
receive change. The request does not name the value pool, and passes its checks. The wallet refuses
the excess of 1, and the cause is that the account cannot receive change. -/
example :
    let base := withChangeClosure (withoutChangeReceiver (exactThirty rejectFive)) .notActive
    let q := { base with context := { base.context with
      usable := fun x => decide (x ≠ Pool.ironwood) } }
    q.checkError? = none ∧ q.outcome noReports (exactThirtyLists [note 30_001 0]) =
      .ok (.failure (some (.changeRefused 1 .cannotReceiveChange))) := by
  decide

/-- The threshold in the reason is a natural number, and can exceed `MAX_MONEY`. No change output
can have that value. The wallet refuses the excess of 1. -/
example :
    (exactThirty (settingsWith .reject (MAX_MONEY + 1) 20_000)).outcome noReports
        (exactThirtyLists [note 30_001 0]) =
      .ok (.failure (some (.changeRefused 1 (.belowThreshold (MAX_MONEY + 1))))) := by
  decide

/-- The fixed inputs break a limit alone. The cap of Sapling is 0, and the request takes everything
of Sapling, which has one note of 30,000. The fixed fee `MAX_MONEY` would leave a negative value to
the output. The wallet tests the limits first, and does not call the fee rule. The reason is the
limit. Beside an exact amount with an excess that the wallet refuses, the reason is the excess. -/
example :
    let q := fun orchard => withLimits
      (classRequest (.fixed MAX_MONEY) rejectFive (.all .everything) orchard .nothing)
      (bundleLimits 0 330 330)
    let lists := fun
      | .sapling => cappedList [] 1 30_000
      | .orchard => listWith [note 30_001 0]
      | .ironwood => listWith []
    (q .nothing).outcome noReports oneSaplingNoteLists =
        .ok (.failure (some (.allFunds (.limitExceeded (.bundle .sapling))))) ∧
      (q (.exact 30_000)).outcome noReports (listsOf lists lists) =
        .ok (.failure (some (.changeRefused 1 (.belowThreshold 5_000)))) := by
  decide

/-- Without fixed inputs and without a choice, the layout of one input breaks the limit. The cap of
Sapling is 0 and its list is empty, and the wallet has the number 1 of eligible notes. -/
example :
    let q := withLimits
      (classRequest fromNU8Rule rejectFive (.all .maxSpendable) .nothing .nothing)
      (bundleLimits 0 330 330)
    q.outcome noReports oneSaplingNoteLists =
      .ok (.failure (some (.allFunds (.limitExceeded (.bundle .sapling))))) := by
  decide

/-- The output has less than its least value of 57. The marginal fee is 1,000, and the transaction
of one Orchard note pays 4,000. The exact amount 4,057 leaves 57 to the output. The exact amount
4,056 leaves 56, and 1 is missing. The exact amount 1,500 would leave -2,500, and 2,557 are
missing. -/
example :
    let outcome := fun amount =>
      let q := classRequest fromNU8Rule rejectFive .nothing (.exact amount) .nothing
      let notes := notesOf [] [note amount 0] []
      q.outcome noReports (classLists q notes notes)
    outcome 4_057 = .ok (.result (allFundsProposal (notesOf [] [note 4_057 0] []) []
        (.noChangeOutput (some (.shielded .ironwood))) [] (zat 4_000))) ∧
      outcome 4_056 = .ok (.failure (some (.allFunds (.valueMissing 1)))) ∧
      outcome 1_500 = .ok (.failure (some (.allFunds (.valueMissing 2_557)))) := by
  decide

/-! ## What the two selections do not find -/

/-- The wallet makes two selections alone, and does not try the notes of one with the inputs of the
other. The Ironwood bundle has at most one action, so no transaction can have a change output there.
The exact amount is 30,000 of Orchard, with an older note of 30,000 and a younger note of 35,000.
The cap of Sapling is 2, and three Sapling notes are eligible.

The first selection has the older Orchard note and all three Sapling notes, and breaks the limit of
the Sapling bundle. The second selection has the younger Orchard note, whose excess 5,000 goes to a
change output, and breaks the limit of the Ironwood bundle. The request ends with that reason. The
older Orchard note with the two most valuable Sapling notes would be within the limits, and would
leave 46,000 to the output. -/
example :
    let q := withLimits
      (classRequest (.fixed 1_000) rejectFive (.all .maxSpendable) (.exact 30_000) .nothing)
      (bundleLimits 4 330 1)
    let lists := fun orchard => fun
      | .sapling => cappedList [note 9_000 0, note 8_000 1] 1 7_000
      | .orchard => listWith orchard
      | .ironwood => listWith []
    let all := listsOf (lists [note 30_000 0, note 35_000 1]) (lists [note 35_000 1, note 30_000 0])
    let older : SelectedInputs :=
      { exactNotes := notesOf [] [note 30_000 0] []
        use := { mode := .noChangeOutput (some (.shielded .ironwood)), changeValues := []
                 addedToFee := 0 }
        counts := InputSelection.Examples.Fixtures.countsOf 2 0 0 }
    q.params.cap .sapling = 2 ∧
      q.outcome noReports all =
        .ok (.failure (some (.allFunds (.limitExceeded (.bundle .ironwood))))) ∧
      (q.residualContext older.exactNotes older.use.mode).withinLimits
        (q.candidateOf all older).counts = true ∧
      q.valueOf all older = 46_000 := by
  decide

/-! ## The errors -/

/-- A limit before the fee rule. The exact amount is `MAX_MONEY`, one note is worth it, and the
Orchard bundle has at most one action. The layout has two actions there, and breaks the limit. The
mode fee of the layout exceeds `MAX_MONEY`, and the wallet does not compute it. The reason is the
limit, and not the error of the fee rule. No wallet has such a note. -/
example :
    let q := withLimits
      (classRequest (.zip317 (MAX_MONEY / 2) 2 .standardFromNU8) rejectFive .nothing
        (.exact MAX_MONEY) .nothing) (bundleLimits 300 1 330)
    let notes := notesOf [] [note MAX_MONEY 0] []
    q.outcome noReports (classLists q notes notes) =
        .ok (.failure (some (.allFunds (.limitExceeded (.bundle .orchard))))) ∧
      MAX_MONEY < (q.residualContext notes (.noChangeOutput (some (.shielded .ironwood)))).modeFee
        (Candidate.ofNotes notes []).counts := by
  decide

/-- An error of the fee rule in the second selection is the outcome of the function. -/
example :
    highMarginalFee.outcome noReports highMarginalFeeLists = .ok (.error .feeUnavailable) := by
  decide

/-- The errors before the stages: an exact amount of the legacy outputs, and a failed test of the
range. The two Orchard notes of `MAX_MONEY` are together above the range. No wallet has such
notes. -/
example :
    let q := exactThirty rejectFive
    let lists := exactThirtyLists [note MAX_MONEY 0, note MAX_MONEY 1]
    { q with legacy := .exact 1 }.outcome noReports lists = .error .exactLegacyAmount ∧
      q.outcome noReports lists = .error (.request .inputsOutOfRange) := by
  decide

/-! ## The theorems -/

/-- Under the assumptions, let the statement of a reason hold. Then the function returns the failure
with that reason, and the statement of a reason holds exactly for that reason. Both parts are the
equivalence `ClassRequest.outcome_eq_failure_iff`. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (reason reason' : ClassReason)
    (h : q.ClassStates reports lists reason) :
    q.outcome reports lists = .ok (.failure (some reason)) ∧
      (q.ClassStates reports lists reason' ↔ reason' = reason) := by
  have hout := (ClassRequest.outcome_eq_failure_iff ha reason).mpr h
  refine ⟨hout, (ClassRequest.outcome_eq_failure_iff ha reason').symm.trans ?_⟩
  rw [hout, Except.ok.injEq, ProposalOutcome.failure.injEq, Option.some.injEq]
  exact eq_comm

/-- Under the assumptions, no failure of the function is without a reason, by
`ClassRequest.outcome_cases`. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) : q.outcome reports lists ≠ .ok (.failure none) := by
  intro h
  rcases ClassRequest.outcome_cases ha reports with ⟨⟨_, hout⟩, _⟩ | ⟨_, hout, _⟩ | ⟨hout, _⟩ <;>
    nomatch hout.symm.trans h

/-- A request by class has no failure for the bound of a request on the spend counts: the statement
of that reason never holds. -/
example (q : ClassRequest) (lists : SearchLists) (reports : EverythingReports) :
    ¬ q.ClassStates reports lists (.allFunds .outsidePathBound) :=
  fun h => nomatch h

/-- Under the assumptions, every proposal of the function is that of selected inputs whose values
sum to the value of the output, the change and the fee. The output has at least its least value. -/
example (q : ClassRequest) (lists : SearchLists) (v : WalletView) (ha : q.Assumptions lists v)
    (reports : EverythingReports) (P : Proposal) (h : q.outcome reports lists = .ok (.result P)) :
    ∃ s, q.proposal? lists s = some P ∧ (q.leastValue : Int) ≤ q.valueOf lists s ∧
      (sumClasses (q.candidateOf lists s).totals : Int) =
        q.valueOf lists s + s.use.changeValues.sum + q.paid lists s := by
  rcases ClassRequest.outcome_cases_states ha reports with
    ⟨s, _, hout, hs, hle, hP⟩ | ⟨_, hout, _⟩ | hout
  · cases hout.symm.trans h
    exact ⟨s, hP, hle, hs.sumClasses_totals_eq⟩
  · nomatch hout.symm.trans h
  · nomatch hout.symm.trans h

end InputSelection.Examples.ClassReasonCases
