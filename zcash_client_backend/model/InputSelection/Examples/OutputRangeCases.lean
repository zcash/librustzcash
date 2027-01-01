import InputSelection.OutputRange
import InputSelection.Examples.OutputSetFixtures

/-!
# Examples for the test of the range with transparent outputs

A view with one note and two transparent outputs whose values exceed `MAX_MONEY` together: the test
for the notes passes, and the test of the range of the request does not. Without the second output,
the test passes. The module also has the theorems about the test, instantiated.

The root module `InputSelection` and the model modules import no example module. `lake build` checks
every example module.
-/

namespace InputSelection.Examples.OutputRangeCases

open InputSelection
open InputSelection.Examples.Fixtures (note requestSearch unlockedAlone unlockedFirst)
open InputSelection.Examples.TransparentFixtures (p2pkh output)
open InputSelection.Examples.OutputSetFixtures

/-- A view with one unlocked Ironwood note worth `MAX_MONEY - 50_000`, and the unlocked transparent
outputs `outputs`. The argument `h` is a proof that no outpoint occurs twice in `outputs`. -/
def heavyView (outputs : List SpendableOutput)
    (h : ((outputs ++ []).map SpendableOutput.outpoint).Nodup := by decide) : WalletView where
  notes
    | .ironwood =>
      { notes := fun
          | .unlocked => [note (MAX_MONEY - 50_000) 0]
          | .admittedLocked => []
        distinctPositions := by decide }
    | _ => { notes := fun _ => [], distinctPositions := by decide }
  outputs
    | .unlocked => outputs
    | .admittedLocked => []
  outpoints_nodup := h

/-- P2PKH outputs worth 30,000 and 20,001. -/
def twoOutputs : List SpendableOutput := [output p2pkh 30_000 0, output p2pkh 20_001 1]

/-- With both outputs, the notes and the outputs are worth `MAX_MONEY + 1` together, so the test of
the range fails, by `SearchContext.passesRange_iff_of_agreesWith`. The test for the notes alone
passes. With the first output alone, the test of the range passes. With the byte budget of 150, a
set has at most one output, and the total counts both outputs. -/
example :
    let sc := outputSearch [p2pkh] 150
    sc.passesRange ((heavyView twoOutputs).searchLists sc.params) = false ∧
      ((heavyView twoOutputs).searchLists sc.params).passesRange sc.params = true ∧
      sc.passesRange ((heavyView [output p2pkh 30_000 0]).searchLists sc.params) = true := by
  refine ⟨Bool.eq_false_iff.mpr fun h => ?_, (WalletView.passesRange_iff _ _).mpr (by decide),
    (SearchContext.passesRange_iff_of_agreesWith (WalletView.searchLists_agreesWith _ _)).mpr
      (by decide)⟩
  exact absurd ((SearchContext.passesRange_iff_of_agreesWith
    (WalletView.searchLists_agreesWith _ _)).mp h) (by decide)

/-- A request that permits no P2PKH output does not count it: the test for `requestSearch` is the
test for the notes, by `SearchContext.passesRange_of_no_sources`. -/
example (lists : SearchLists) :
    requestSearch.passesRange lists = lists.passesRange requestSearch.params :=
  SearchContext.passesRange_of_no_sources (fun _ => rfl) lists

/-- When the test passes for lists that agree with a view, the outputs of the last first set of a
group and the eligible notes of an attempt of the group are worth at most `MAX_MONEY` together, by
`SearchContext.totalValue_le_of_passesRange`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} {L : AttemptLocks} {U : PoolSet}
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (hU : ∀ x, U x = true → sc.queried x = true) (hL : L ∈ sc.policy.attemptLocks) :
    (v.attemptEligible sc.params.floor U L (sc.lastFirstSet lists L)).totalValue ≤ MAX_MONEY :=
  SearchContext.totalValue_le_of_passesRange hagree hpass hU hL
    (sc.isOutputSet_lastFirstSet lists L)

/-- When the test passes, the test for the notes passes, by `SearchContext.notes_of_passesRange`.
For lists that agree with a view, the total value of the outputs is that of the eligible outputs of
the source classes, by `SearchContext.eq_of_outputsTotal?_of_agreesWith`, and the outputs of the
last first set of a group are worth at most this total, by `SearchContext.IsOutputSet.valueSum_le`.
-/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView} {L : AttemptLocks} {total : Nat}
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (hL : L ∈ sc.policy.attemptLocks) (h : sc.outputsTotal? lists = some total) :
    lists.passesRange sc.params = true ∧
      SpendableOutput.valueSum (sc.lastFirstSet lists L) ≤
        (sc.sourceClassList.map fun t =>
          v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t).sum :=
  ⟨SearchContext.notes_of_passesRange hpass,
    SearchContext.eq_of_outputsTotal?_of_agreesWith hagree h ▸
      (sc.isOutputSet_lastFirstSet lists L).valueSum_le hagree hL h⟩

/-- The total value of the outputs is present for the first view, by
`SearchContext.outputsTotal?_isSome_of_agreesWith`. The P2PKH class is its only source class, by
`SearchContext.mem_sourceClassList_iff`. -/
example :
    let sc := outputSearch [p2pkh] 300
    (sc.outputsTotal? ((heavyView twoOutputs).searchLists sc.params)).isSome = true ∧
      ∀ t ∈ sc.sourceClassList, t = p2pkh :=
  ⟨SearchContext.outputsTotal?_isSome_of_agreesWith (WalletView.searchLists_agreesWith _ _)
      (by decide),
    fun t ht => by
      have h := ((SearchContext.isSourceClass_eq_true_iff _ t).mp
        ((SearchContext.mem_sourceClassList_iff _ t).mp ht)).1
      exact List.mem_singleton.mp (of_decide_eq_true h)⟩

/-- The eligible outputs of a class in the unlocked class alone are worth at most those in both lock
classes, by `WalletView.outputTotal_le_largestLocks`. -/
example (v : WalletView) (floor : Nat) (t : TransparentClass) :
    v.outputTotal floor unlockedAlone t ≤ v.outputTotal floor unlockedFirst t :=
  v.outputTotal_le_largestLocks floor (p := .preferUnlocked) (by decide) t

/-- The total value of lists of outputs: of two lists in sequence, of a list in another order, of a
part of a list, and of one list for each of several numbers. By `SpendableOutput.valueSum_append`,
`SpendableOutput.valueSum_eq_of_perm`, `SpendableOutput.valueSum_le_of_sublist` and
`SpendableOutput.valueSum_flatMap`. -/
example (l l' : List SpendableOutput) (f : Nat → List SpendableOutput) :
    SpendableOutput.valueSum (l ++ l') = SpendableOutput.valueSum (l' ++ l) ∧
      SpendableOutput.valueSum l ≤ SpendableOutput.valueSum l + SpendableOutput.valueSum l' ∧
      SpendableOutput.valueSum ([0, 1].flatMap f) =
        SpendableOutput.valueSum (f 0) + (SpendableOutput.valueSum (f 1) + 0) :=
  ⟨SpendableOutput.valueSum_eq_of_perm List.perm_append_comm,
    SpendableOutput.valueSum_append l l' ▸
      SpendableOutput.valueSum_le_of_sublist (List.sublist_append_left l l'),
    SpendableOutput.valueSum_flatMap f [0, 1]⟩

end InputSelection.Examples.OutputRangeCases
