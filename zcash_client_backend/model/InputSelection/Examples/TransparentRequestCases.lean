import InputSelection.TransparentProposal
import InputSelection.Examples.Fixtures
import InputSelection.Examples.TransparentFixtures
import InputSelection.Examples.SweepFixtures

/-!
# Examples for requests with transparent change

Requests with notes in Ironwood. Most requests have one transparent payment and a change strategy
that lists transparent change alone. One request has its payment in Ironwood, and one change
strategy lists shielded change before transparent change. The examples are: a search of notes whose
result has a transparent change output; reports "change would be dust" with a surplus of 0, below
the relay dust threshold, and between that threshold and the policy dust threshold, each with the
outcome of the request under `allowDustChange`; a report without a change threshold; the theorem on
the transparent change output of a proposal, instantiated; transparent change for the attempt in the
value pool of the payments; and the condition of a sweep on the transparent part, for two lists that
no change strategy of the wallet gives.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.TransparentRequestCases

open InputSelection
open InputSelection.Examples.Fixtures
  (zat note unlockedLists notesOf requestSearch payIronwood ironwoodOne)
open InputSelection.Examples.TransparentFixtures
  (p2pkhMode p2pkhChange pqChange v7Layout fromNU8Rule)
open InputSelection.Examples.SweepFixtures (noSplits)

/-- The attempt of the kind `general` in Ironwood with the unlocked lock class alone. -/
def generalIronwood : Attempt := { payIronwood with kind := .general }

/-- The fixed context `requestSearch` with one transparent payment of 40,000 with an output of 34
bytes, the policy `exclude`, the layout context `v7Layout`, the standard ZIP 317 rule from NU8, an
account that can receive shielded change in no value pool, and a change strategy that lists one
P2PKH change output for every attempt. The dust action is `reject`, with the policy dust threshold
5,000 for every change output. -/
def transparentChangeSearch : SearchContext :=
  { requestSearch with
    payouts :=
      { payments := fun _ => []
        transparentPayments := [{ value := 40_000, size := p2pkhOutputSize }]
        ephemeralOutput := none
        zip233Amount := 0 }
    policy := .exclude
    layout := v7Layout
    feeRule := fromNU8Rule
    canReceiveChange := fun _ => false
    changeModes := fun _ _ => [p2pkhMode] }

/-- The fixed context `transparentChangeSearch` has the guarantees, by `decide`. -/
theorem transparentChangeSearch_guarantees : transparentChangeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- One unlocked Ironwood note of the value `value`. -/
def oneNote (value : Nat) : SearchLists :=
  unlockedLists (notesOf [] [] [note value 0]) (notesOf [] [] [note value 0])

/-- The proposal with one Ironwood note of `value`, one P2PKH change output of `change`, and the fee
4,000. -/
def proposalWith (value : Nat) (change : Zatoshis) : Proposal :=
  { attempt := generalIronwood, notes := notesOf [] [] [note value 0], changeMode := p2pkhMode
    balance := { changeValues := [change], feePaid := zat 4_000 } }

/-- A result with a transparent change output. The transaction has two logical actions in Ironwood
and two transparent output actions, the payment and the change, so the mode fee is 4,000. The note
of 49,000 pays the payment, the fee, and a change output of 5,000, the policy dust threshold. -/
example :
    transparentChangeSearch.proposeRequest (oneNote 49_000) noSplits none =
      .ok (.result (proposalWith 49_000 (zat 5_000))) := by
  decide

/-- Change would be dust, below the relay dust threshold 54. The note of 44,000 leaves the surplus
0, and the note of 44,053 leaves the surplus 53. Each report has the change threshold 5,000. Under
`allowDustChange` the request has no result either, and the report has the change threshold 54. The
proof is `decide +kernel`, because plain `decide` reaches the maximum recursion depth. -/
example :
    transparentChangeSearch.runRequestReport (oneNote 44_000) =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 5_000))))) ∧
      transparentChangeSearch.runRequestReport (oneNote 44_053) =
        .ok (.failure (some (.changeWouldBeDust (zat 53) (some (zat 5_000))))) ∧
      (transparentChangeSearch.withDustAction .allowDustChange).runRequestReport (oneNote 44_000) =
        .ok (.failure (some (.changeWouldBeDust (zat 0) (some (zat 54))))) ∧
      (transparentChangeSearch.withDustAction .allowDustChange).runRequestReport (oneNote 44_053) =
        .ok (.failure (some (.changeWouldBeDust (zat 53) (some (zat 54))))) := by
  decide +kernel

/-- Change would be dust, between the relay dust threshold 54 and the policy dust threshold 5,000.
The notes of 44,054 and 46,000 leave the surpluses 54 and 2,000. Under `allowDustChange` each
request has a result, with a change output of the whole surplus. The proof is `decide +kernel`,
because plain `decide` reaches the maximum recursion depth. -/
example :
    transparentChangeSearch.runRequestReport (oneNote 44_054) =
        .ok (.failure (some (.changeWouldBeDust (zat 54) (some (zat 5_000))))) ∧
      transparentChangeSearch.runRequestReport (oneNote 46_000) =
        .ok (.failure (some (.changeWouldBeDust (zat 2_000) (some (zat 5_000))))) ∧
      (transparentChangeSearch.withDustAction .allowDustChange).proposeRequest (oneNote 44_054)
        noSplits none = .ok (.result (proposalWith 44_054 (zat 54))) ∧
      (transparentChangeSearch.withDustAction .allowDustChange).proposeRequest (oneNote 46_000)
        noSplits none = .ok (.result (proposalWith 46_000 (zat 2_000))) := by
  decide +kernel

/-- A report without a change threshold. With the policy dust threshold `MAX_MONEY + 1`, the change
threshold is not an amount, and the report "change would be dust" has the surplus 5,000 and no
change threshold. -/
example :
    { transparentChangeSearch with
        settings := { transparentChangeSearch.settings with
          dustPolicy := { action := .reject, dustThreshold := MAX_MONEY + 1 } } }.runRequestReport
        (oneNote 49_000) =
      .ok (.failure (some (.changeWouldBeDust (zat 5_000) none))) := by
  decide

/-- A result under `allowDustChange`, by
`SearchContext.DustReportFacts.proposeRequest_result_transparent`: for a record with the P2PKH
change output, a report with a surplus of at least 54 is enough when the fee rule returns no error.
-/
example {lists : SearchLists} {v : WalletView} {run : SearchRun} {rec : AttemptRecord}
    {surplus : Zatoshis} {threshold : Option Zatoshis}
    (hfacts : transparentChangeSearch.DustReportFacts lists v run rec surplus threshold)
    (hm : rec.record.changeMode = p2pkhMode) (hle : 54 ≤ surplus.val)
    (hnofee : ∀ a ∈ (transparentChangeSearch.withDustAction .allowDustChange).searched lists,
      ¬ (transparentChangeSearch.withDustAction .allowDustChange).FeeErrorCall lists a) :
    ∃ P, (transparentChangeSearch.withDustAction .allowDustChange).proposeRequest lists noSplits
      none = .ok (.result P) :=
  hfacts.proposeRequest_result_transparent hm hle hnofee noSplits none

/-- Every proposal with the P2PKH change output has one change output of at least 54, by
`SearchContext.proposeRequest_transparentChange`, for every dust action and every sweep plan. -/
example {lists : SearchLists} {v : WalletView} (action : DustAction) (sweep? : Option SweepPlan)
    {P : Proposal} (hagree : lists.AgreesWith v transparentChangeSearch.params)
    (h : (transparentChangeSearch.withDustAction action).proposeRequest lists noSplits sweep? =
      .ok (.result P)) (hm : P.changeMode = p2pkhMode) :
    ∃ value, P.balance.changeValues = [value] ∧ 54 ≤ value.val :=
  (SearchContext.proposeRequest_transparentChange
    (sc := transparentChangeSearch.withDustAction action) hagree h hm).1

/-! ## Transparent change for the attempt in the value pool of the payments -/

/-- The fixed context `transparentChangeSearch` with one payment of 40,000 in Ironwood and no
transparent payment. -/
def ironwoodPaymentSearch : SearchContext :=
  { transparentChangeSearch with payouts := requestSearch.payouts }

/-- The fixed context `ironwoodPaymentSearch` has the guarantees, by `decide`. -/
theorem ironwoodPaymentSearch_guarantees : ironwoodPaymentSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The attempt in the value pool of the payments with transparent change alone. The account cannot
receive change in Ironwood, so the list of this attempt is the list of the attempt of the kind
`general`. The transaction has two logical actions in Ironwood and one transparent output action, so
the mode fee is 3,000. The note of 48,000 pays the payment, the fee, and a change output of 5,000.
-/
example :
    ironwoodPaymentSearch.proposeRequest (oneNote 48_000) noSplits none =
      .ok (.result
        { attempt := payIronwood, notes := notesOf [] [] [note 48_000 0], changeMode := p2pkhMode
          balance := { changeValues := [zat 5_000], feePaid := zat 3_000 } }) := by
  decide

/-! ## The condition of a sweep on the transparent part -/

/-- The fixed context `transparentChangeSearch` with the fixed fee 4,000, and a change strategy that
lists one post-quantum change output and then one P2PKH change output. The policy dust threshold is
5,100 for the post-quantum class, and 5,000 for every other change output. A change strategy of the
wallet lists at most one transparent change mode, so it gives no such list. The guarantees of a
fixed context do not exclude the list. -/
def twoSizeSearch : SearchContext :=
  { transparentChangeSearch with
    settings := { transparentChangeSearch.settings with
      dustPolicy :=
        { action := .reject
          dustThreshold := 5_000
          transparentDustThreshold := fun t => if t.kind = .postQuantum then 5_100 else 5_000 } }
    feeRule := .fixed 4_000
    changeModes := fun _ _ => [.transparent pqChange, p2pkhMode] }

/-- The fixed context `twoSizeSearch` has the guarantees, by `decide`: the guarantees do not exclude
a list with two transparent change modes. -/
theorem twoSizeSearch_guarantees : twoSizeSearch.Guarantees where
  rules := fun k => by cases k <;> decide
  noListedSplit := fun k => by cases k <;> decide
  paymentPoolChange := by decide
  paymentPoolFallback := by decide

/-- The sweep plan for Ironwood with one list of one note of `value`. -/
def onePlan (value : Nat) : SweepPlan :=
  { pool := .ironwood, maxActions := 4, lists := [[note value 1]] }

/-- A test of the condition of a sweep on the transparent part, for an arbitrary list of change
modes. The example shows no cost of a list that a change strategy of the wallet gives. The result
has the P2PKH change output of 5,000. With a further note of 50, the choice returns that change
output again, and the wallet keeps the note. With a further note of 200, the surplus 5,200 reaches
the threshold of the post-quantum change output, so the choice returns a change output of 42 bytes
in the place of 34. The transparent parts of the layouts then differ, the candidate fails the
conditions of the plan on the layout, and the proposal is the unswept proposal. -/
example :
    twoSizeSearch.proposeRequest (oneNote 49_000) noSplits (some (onePlan 50)) =
        .ok (.result
          { proposalWith 49_000 (zat 5_050) with
            notes := notesOf [] [] [note 49_000 0, note 50 1] }) ∧
      (twoSizeSearch.chooseChangeMode generalIronwood
          (Candidate.ofNotes (notesOf [] [] [note 49_000 0, note 200 1]))
          [.transparent pqChange, p2pkhMode]) =
        .passes (.transparent pqChange)
          { changeValues := [zat 5_200], feePaid := zat 4_000 } ∧
      twoSizeSearch.proposeRequest (oneNote 49_000) noSplits (some (onePlan 200)) =
        .ok (.result (proposalWith 49_000 (zat 5_000))) := by
  decide

/-- The fixed context `transparentChangeSearch` with the fixed fee 4,000, the account able to
receive change in every value pool, and a change strategy that lists one change output in Ironwood
and then one P2PKH change output. The policy dust threshold is 5,100 for shielded change, and 5,000
for transparent change. No change strategy of the wallet gives such a list: it lists transparent
change only when it lists no shielded change. -/
def mixedSearch : SearchContext :=
  { transparentChangeSearch with
    settings := { transparentChangeSearch.settings with
      dustPolicy :=
        { action := .reject
          dustThreshold := 5_100
          transparentDustThreshold := fun _ => 5_000 } }
    canReceiveChange := requestSearch.canReceiveChange
    feeRule := .fixed 4_000
    changeModes := fun _ _ => [ironwoodOne, p2pkhMode] }

/-- The same condition for a list with one shielded and one transparent change mode. The result has
the P2PKH change output of 5,000. With a further note of 200, the choice returns the change output
in Ironwood, and the layout has no transparent change output. The conditions of the plan on the
layout fail, and the proposal is the unswept proposal. -/
example :
    mixedSearch.chooseChangeMode generalIronwood
        (Candidate.ofNotes (notesOf [] [] [note 49_000 0, note 200 1])) [ironwoodOne, p2pkhMode] =
        .passes ironwoodOne { changeValues := [zat 5_200], feePaid := zat 4_000 } ∧
      mixedSearch.proposeRequest (oneNote 49_000) noSplits (some (onePlan 200)) =
        .ok (.result (proposalWith 49_000 (zat 5_000))) := by
  decide

end InputSelection.Examples.TransparentRequestCases
