import InputSelection.RequestProposal
import InputSelection.Examples.Fixtures

/-!
# Values that the example modules of sweeps use

A fixed context with the ZIP 317 rule with the marginal fee 1,000 and 2 grace actions
(`sweepSearch`, with its guarantees), lists with splits for no further note (`noSplits`), the result
of a request with one Ironwood note of 50,000 (`resultNotes`, `resultLists`, `resultBalance`), sweep
plans with at most 4 logical actions (`planOf`), with three dust notes (`threeNotes`, `threePlan`)
and with one note (`onePlan`), a view of the sweep with a sweep plan from its notes (`sweepView`,
`viewList`, `viewPlan`), and the result of a request with one Ironwood note of 47,500 with a list of
two notes of 100 (`smallNotes`, `smallBalance`, `firstList`). The managed value pool of every sweep
plan is Ironwood. Under the ZIP 317 rule with the marginal fee 1,000 and 2 grace actions, the floor
is 1,000, and an Ironwood bundle with `s` spends and two real outputs has `max s 2` logical actions.
The modules `SweepStepCases`, `SweepFeeCases`, `SweepChangeCases`, `SweepNoteCases`,
`PaymentReportCases`, `RecordLimitCases`, `CoveringCountCases`, `SweepRequestCases`,
`TransparentRequestCases`, `NoChangeRequestCases`, `OutputPaymentFixtures`, `FreeOutputListCases`
and `SweepOutputCases` use these values. The root module `InputSelection` and the model modules
import no example module. -/

namespace InputSelection.Examples.SweepFixtures

open InputSelection
open InputSelection.Examples.Fixtures (zat note unlockedLists notesOf requestSearch)

/-- The fixed context `requestSearch` of the module `Fixtures` with the ZIP 317 rule with the
marginal fee 1,000 and 2 grace actions. The request pays 40,000 in Ironwood, the dust action is
`reject` with the policy dust threshold 5,000, and the change strategy lists one change output in
Ironwood for every attempt. -/
def sweepSearch : SearchContext := { requestSearch with
    feeRule := .zip317 1_000 2 .standardFromNU8 }

/-- The fixed context `sweepSearch` has the guarantees, by `decide`. -/
theorem sweepSearch_guarantees : sweepSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  baseLists := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- Lists with splits for no further note: the function returns `none` for every list of further
notes, and the change strategy lists its change modes that are not splits for every candidate
(`SearchContext.modesFor`). With a sweep plan, storage gave an answer to the request to storage
before the choice of the change mode, so this function does not stand for a failed read: it returns
the base list of the change strategy for every candidate. -/
def noSplits : List Note → Option (AttemptKind → SourceSummary → List ChangeMode) := fun _ => none

/-- `SearchContext.SplitsFor` holds for `noSplits e`, for every list `e` of further notes:
`noSplits e` is `none`. -/
theorem noSplits_splitsFor (sc : SearchContext) : ∀ e, sc.SplitsFor (noSplits e) :=
  fun _ _ h => nomatch h

/-- The notes of the result: one Ironwood note of 50,000. -/
def resultNotes : Pool → List Note := notesOf [] [] [note 50_000 0]

/-- One unlocked Ironwood note of 50,000. -/
def resultLists : SearchLists := unlockedLists resultNotes resultNotes

/-- The balance of the result and of the unswept proposal: the change 8,000 and the fee 2,000. -/
def resultBalance : TransactionBalance := { changeValues := [zat 8_000], feePaid := zat 2_000 }

/-- Three Ironwood dust notes of 600, 700 and 800, each worth no more than the floor 1,000. -/
def threeNotes : List Note := [note 600 1, note 700 2, note 800 3]

/-- A sweep plan for Ironwood with at most 4 logical actions and the lists `lists`. -/
def planOf (lists : List (List Note)) : SweepPlan :=
  { pool := .ironwood, maxActions := 4, lists := lists }

/-- A sweep plan with the list `threeNotes` and at most 4 logical actions. -/
def threePlan : SweepPlan := planOf [threeNotes]

/-- The sweep plan for Ironwood with at most 4 logical actions and one list of one note of
`value`. -/
def onePlan (value : Nat) : SweepPlan := planOf [[note value 1]]

/-- The view of the sweep: unlocked Ironwood notes of 50,000, 2,000, 600, 700 and 800, and no note
in Sapling and Orchard. -/
def sweepView : WalletView where
  notes
    | .ironwood =>
      { notes := fun
          | .unlocked => [note 50_000 0, note 2_000 1, note 600 2, note 700 3, note 800 4]
          | .admittedLocked => []
        distinctPositions := by decide }
    | _ => { notes := fun _ => [], distinctPositions := by decide }

/-- A list of the view: the dust notes of 600, 700 and 800. -/
def viewList : List Note := [note 600 2, note 700 3, note 800 4]

/-- A sweep plan with the list `viewList` and at most 4 logical actions. -/
def viewPlan : SweepPlan := planOf [viewList]

/-- The notes of the result: one Ironwood note of 47,500. -/
def smallNotes : Pool → List Note := notesOf [] [] [note 47_500 0]

/-- The balance of the result for `smallNotes` under `reject`, under `addDustToFee` and under
`allowDustChange` with the policy dust threshold 5,000: the change 5,500 and the fee 2,000. -/
def smallBalance : TransactionBalance := { changeValues := [zat 5_500], feePaid := zat 2_000 }

/-- Two Ironwood notes of 100 each. -/
def firstList : List Note := [note 100 1, note 100 2]

end InputSelection.Examples.SweepFixtures
