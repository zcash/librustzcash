import InputSelection.SearchOrder
import InputSelection.Examples.OutputPaymentFixtures

/-!
# Examples for the further attempts

Requests whose result or report comes from a further attempt: an attempt with the notes of one value
pool in the first stage of closure alone, after the ordinary attempts of its group of lock classes.

* a payment whose transparent output and note together fail rule V2, and whose note alone pays;
* a payment for which the record of a further attempt gives the report;
* a request without a transparent source, with the value pool of the change after another value pool
  in the pool order;
* a further attempt of the first group before an attempt of the second group that would pay;
* the theorems about the further attempts of a group, instantiated.

The fee is the fixed fee 1,000, and Sapling and Orchard are in the first stage of closure. Each view
gives the lists of the search (`WalletView.searchLists`). These lists use `List.mergeSort`, which
does not reduce under plain `decide`, so the proofs are `decide +kernel`. For the example with both
lock classes, `#guard` runs the function, because `List.merge` does not reduce under `decide`.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module. -/

namespace InputSelection.Examples.FurtherAttemptCases

open InputSelection
open InputSelection.Examples.Fixtures
  (note notesOf zat saplingOne orchardOne unlockedAlone unlockedFirst)
open InputSelection.Examples.TransparentFixtures (p2pkh output)
open InputSelection.Examples.ChangeStrategyFixtures (strategyWith)
open InputSelection.Examples.OutputPaymentFixtures

/-! ## A transparent source beside the notes -/

/-- A transparent payment of 20,000, with P2PKH outputs and notes as sources, for an account that
can receive shielded change in Sapling alone. With the fee 1,000, the payment needs 21,000. -/
def saplingChangePayment : SearchContext :=
  { outputPayment (transparentPayoutOf 20_000) [p2pkh] with
    canReceiveChange := PoolSet.single .sapling }

/-- The view with a Sapling note of `n` and an unlocked P2PKH output of 30,000. -/
def noteAndOutput (n : Nat) : WalletView :=
  viewWith .sapling [note n 0] [output p2pkh 30_000 0]
    (hnotes := (by decide : ([0] : List Nat).Nodup))

/-- The proposal of a further attempt for the unlocked class alone, with the notes `notes` of the
value pool `x`, the change mode `m`, one change output of `change` and the fee 1,000. -/
def furtherProposal (x : Pool) (notes : Pool → List Note) (m : ChangeMode) (change : Zatoshis) :
    Proposal :=
  { attempt := .further unlockedAlone x, notes := notes, changeMode := m
    balance := { changeValues := [change], feePaid := zat 1_000 } }

/-- The note alone pays. The P2PKH output alone leaves 9,000, and no value pool can take its change.
The output and the note of 50,000 leave 59,000, and Sapling change of 59,000 fails rule V2: the
output is worth more than the payment and the fee. So the ordinary attempts have no result. The
further attempt spends the note alone, with Sapling change of 29,000. -/
example :
    let s := strategyWith .shieldChange
    let v := noteAndOutput 50_000
    let lists := listsFor saplingChangePayment s v
    let sc := saplingChangePayment.withStrategy s
    (sc.searchFrom lists (sc.ordinaryAttempts lists unlockedAlone)).outcome = .noResult ∧
      sc.furtherAttempts lists unlockedAlone = [.further unlockedAlone .sapling] ∧
      proposalFor saplingChangePayment s v =
        .ok (.result
          (furtherProposal .sapling (notesOf [note 50_000 0] [] []) saplingOne (zat 29_000))) := by
  decide +kernel

/-- The report from a record of a further attempt. Under `reject`, the output alone leaves 9,000
without a destination. The note of 21,500 alone leaves 500, and Sapling change of 500 is below the
policy dust threshold 1,000. The record with a change output comes first in the choice of the
reason, so the report is "change would be dust" with the surplus 500. Under `allowDustChange`, the
request has a proposal with Sapling change of 500. -/
example :
    let s := strategyWith .shieldChange
    let v := noteAndOutput 21_500
    proposalFor (saplingChangePayment.withDustAction .reject) s v =
        .ok (.failure (some (.changeWouldBeDust (zat 500) (some (zat 1_000))))) ∧
      proposalFor saplingChangePayment s v =
        .ok (.result
          (furtherProposal .sapling (notesOf [note 21_500 0] [] []) saplingOne (zat 500))) := by
  decide +kernel

/-! ## Another value pool first in the pool order -/

/-- A payment of 40,000 in Ironwood from notes alone, for an account that can receive change in
Orchard alone. With the fee 1,000, the payment needs 41,000. -/
def orchardChangeNotes : SearchContext :=
  { outputPayment (ironwoodPayoutOf 40_000) [] with canReceiveChange := PoolSet.single .orchard }

/-- The notes of one value pool: the unlocked notes `unlocked` and the admitted-locked notes
`locked`. The argument `h` is the proof that no two notes have the same position. -/
def spendable (unlocked locked : List Note)
    (h : Note.DistinctPositions (unlocked ++ locked) := by decide) : SpendableNotes :=
  { notes := fun
      | .unlocked => unlocked
      | .admittedLocked => locked
    distinctPositions := h }

/-- The view with an unlocked Sapling note of 70,000, an unlocked Orchard note of 60,000, and the
admitted-locked Ironwood notes `locked`. -/
def threePoolView (locked : SpendableNotes) : WalletView where
  notes
    | .sapling => spendable [note 70_000 0] []
    | .orchard => spendable [note 60_000 1] []
    | .ironwood => locked

/-- A request without a transparent source. The ordinary attempts have Sapling alone, and Sapling
and Orchard, as their source value pools. The Sapling note alone leaves 29,000, and no value pool
can take its change. Orchard change of 89,000 for both notes fails rule V2, because the Sapling note
is worth more than the payment and the fee. The further attempt spends the Orchard note alone, with
Orchard change of 19,000. -/
example :
    let s := strategyWith .shieldChange
    let v := threePoolView (spendable [] [])
    let sc := orchardChangeNotes.withStrategy s
    let lists := listsFor orchardChangeNotes s v
    (sc.ordinaryAttempts lists unlockedAlone).map (fun a => a.sources.members) =
        [[.sapling], [.sapling, .orchard]] ∧
      (sc.searchFrom lists (sc.ordinaryAttempts lists unlockedAlone)).outcome = .noResult ∧
      proposalFor orchardChangeNotes s v =
        .ok (.result
          (furtherProposal .orchard (notesOf [] [note 60_000 1] []) orchardOne (zat 19_000))) := by
  decide +kernel

/-! ## Two groups of lock classes -/

/-- The fixed context `orchardChangeNotes` with the policy `preferUnlocked`, which has two groups.
-/
def twoGroups : SearchContext := { orchardChangeNotes with policy := .preferUnlocked }

/-- The view `threePoolView` with an admitted-locked Ironwood note of 41,000. -/
def lockedIronwoodView : WalletView := threePoolView (spendable [] [note 41_000 2])

/- A further attempt of the first group comes before the attempts of the second group. In the second
group, the locked Ironwood note of 41,000 pays exactly, in the value pool of the payment. The
further attempt of the first group spends the Orchard note, so the proposal spends no locked note.
The first value is the outcome of the ordinary attempts of the second group alone: the attempt, its
Ironwood notes and its change values. -/
#guard
  let s := strategyWith .shieldChange
  let sc := twoGroups.withStrategy s
  let lists := listsFor twoGroups s lockedIronwoodView
  (match (sc.searchFrom lists (sc.ordinaryAttempts lists unlockedFirst)).outcome with
    | .result a notes _ b => a.kind == .paymentPool && notes .ironwood == [note 41_000 2] &&
        b.changeValues == []
    | _ => false) &&
  proposalFor twoGroups s lockedIronwoodView ==
    .ok (.result
      (furtherProposal .orchard (notesOf [] [note 60_000 1] []) orchardOne (zat 19_000)))

/-! ## The theorems about the further attempts -/

/-- With every value pool open, no group has a further attempt, for all lists, by
`SearchContext.furtherAttempts_eq_nil`. -/
example (lists : SearchLists) (L : AttemptLocks) :
    { orchardChangeNotes with closures := fun _ => .notClosed }.furtherAttempts lists L = [] :=
  SearchContext.furtherAttempts_eq_nil (by decide) lists L

/-- When the result comes from a further attempt, every ordinary attempt of its group had no result,
by `SearchContext.search_result_further`. -/
example {sc : SearchContext} {lists : SearchLists} {L : AttemptLocks} {x : Pool}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : (sc.search lists).outcome = .result (.further L x) notes m b)
    (hL : L ∈ sc.policy.attemptLocks) (hfur : .further L x ∈ sc.furtherAttempts lists L) :
    ∀ a ∈ sc.ordinaryAttempts lists L, sc.attemptOutcome lists a = .noResult := fun a ha =>
  have hlocks := SearchContext.locks_of_mem_ordinaryAttempts ha
  SearchContext.search_result_further h hfur
    ((sc.mem_attempts_iff_group lists a).mpr ⟨L, hL, .inl ha⟩) (hlocks.symm ▸ ha) hlocks

end InputSelection.Examples.FurtherAttemptCases
