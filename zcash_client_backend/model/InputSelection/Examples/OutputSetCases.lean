import InputSelection.Examples.OutputSetFixtures

/-!
# Examples for the sets of transparent outputs

The sets that the wallet forms from three outputs of 150, 200 and 150 bytes with a byte budget of
300 and other budgets; the order over the classes for outputs of equal value, with other and with
equal sizes; the sets with post-quantum outputs after the legacy outputs; a class with the cap 0;
and the theorems about the sets, instantiated.

The lists of this module are written by hand, for the lock classes of every attempt. The root module
`InputSelection` and the model modules import no example module. `lake build` checks every example
module.
-/

namespace InputSelection.Examples.OutputSetCases

open InputSelection
open InputSelection.Examples.Fixtures (unlockedAlone requestSearch)
open InputSelection.Examples.TransparentFixtures (p2pkh p2pkhCoinbase otherLegacy pqSingle output)
open InputSelection.Examples.OutputSetFixtures

/-! ## The byte budget -/

/-- With a byte budget of 300, the wallet adds the first output, passes over the second, which does
not fit beside the first, and adds the third. So it forms two sets: the first output, and the first
with the third. With a budget of 350, the second output fits and the third does not. With 500, all
three fit. With 149, no output fits, so there is no first set, and the last first set is empty. -/
example :
    let sets := fun budget =>
      (outputSearch [p2pkh, otherLegacy] budget).firstSets (outputLists threeOutputs) unlockedAlone
    outpointsOf (sets 300) = [[1], [1, 3]] ∧ outpointsOf (sets 350) = [[1], [1, 2]] ∧
      outpointsOf (sets 500) = [[1], [1, 2], [1, 2, 3]] ∧ sets 149 = [] ∧
      (outputSearch [p2pkh, otherLegacy] 149).lastFirstSet
        (outputLists threeOutputs) unlockedAlone =
        [] := by
  decide

/-- When the spend policy permits P2PKH outputs alone, the output of the other class is in no set,
also when a list holds it. -/
example :
    outpointsOf ((outputSearch [p2pkh] 500).firstSets (outputLists threeOutputs) unlockedAlone) =
      [[1], [1, 3]] := by
  decide

/-! ## The order over the classes -/

/-- Outputs of equal value in three classes. The outputs with inputs of 150 bytes come before the
one with an input of 200 bytes. Of the two classes with 150 bytes, the class without coinbase
outputs comes first. The outpoints do not decide between two classes. The payouts of `requestSearch`
have no transparent output, so the coinbase class is a source class. -/
example :
    ((outputSearch [p2pkh, p2pkhCoinbase, otherLegacy] 1_000).eligibleOutputs
        (outputLists
          [output otherLegacy 9_000 1, output p2pkhCoinbase 9_000 2, output p2pkh 9_000 3])
        unlockedAlone TransparentKind.beforeNotes).map SpendableOutput.outpoint =
      [3, 2, 1] := by
  decide

/-- Two legacy size slots with the same input size of 150 bytes. For outputs of equal value, the
class of the slot 1 without coinbase outputs comes before the class of the slot 0 with coinbase
outputs, although it comes later in `TransparentClass.all`. A set that has room for two inputs has
the two outputs that are not coinbase outputs. -/
example :
    let sc :=
      { outputSearch [p2pkh, p2pkhCoinbase, otherLegacy] 300 with
        layout := { sizes150And200 with inputSize := fun _ _ => 150 } }
    let lists := outputLists
      [output otherLegacy 9_000 1, output p2pkhCoinbase 9_000 2, output p2pkh 9_000 3]
    (sc.eligibleOutputs lists unlockedAlone TransparentKind.beforeNotes).map
        SpendableOutput.outpoint = [3, 1, 2] ∧
      outpointsOf (sc.firstSets lists unlockedAlone) = [[3], [3, 1]] := by
  decide

/-- Within one class, the order of the list decides between outputs of equal value. -/
example :
    ((outputSearch [p2pkh] 1_000).eligibleOutputs
        (outputLists [output p2pkh 9_000 5, output p2pkh 9_000 4]) unlockedAlone
        TransparentKind.beforeNotes).map SpendableOutput.outpoint = [5, 4] := by
  decide

/-- The eligible outputs come in the order of the comparison, by
`SearchContext.eligibleOutputs_pairwise`. So no output is worth less than an output after it. -/
example (lists : SearchLists) :
    ((outputSearch [p2pkh, otherLegacy] 300).eligibleOutputs lists unlockedAlone
      TransparentKind.beforeNotes).Pairwise fun o p => p.value ≤ o.value :=
  (SearchContext.eligibleOutputs_pairwise ..).imp fun h =>
    (of_decide_eq_true h).elim Nat.le_of_lt fun h => Nat.le_of_eq h.1

/-! ## Post-quantum outputs -/

/-- Post-quantum outputs come after the legacy outputs, whatever their value. The byte budget of 400
is for the whole set: beside the two legacy outputs of 150 bytes each, one post-quantum output of
100 bytes fits. Without a legacy source, the later sets start from the empty set. -/
example :
    let outputs := output pqSingle 90_000 7 :: output pqSingle 80_000 8 :: threeOutputs
    let both := outputSearch [p2pkh, pqSingle] 400
    let alone := outputSearch [pqSingle] 400
    outpointsOf (both.firstSets (outputLists outputs) unlockedAlone) = [[1], [1, 3]] ∧
      outpointsOf (both.laterSets (outputLists outputs) unlockedAlone) = [[1, 3, 7]] ∧
      alone.firstSets (outputLists outputs) unlockedAlone = [] ∧
      outpointsOf (alone.laterSets (outputLists outputs) unlockedAlone) = [[7], [7, 8]] := by
  decide

/-! ## A class with the cap 0 -/

/-- With a byte budget of 180, the cap of the class with 200 bytes is 0, and the cap of P2PKH
outputs is 1. The lists of a view then hold no output of the first class, so no set has one,
although the total value of the class is present. -/
example :
    let sc := outputSearch [p2pkh, otherLegacy] 180
    let v : WalletView :=
      { notes := fun _ => { notes := fun _ => [], distinctPositions := by decide }
        outputs := fun | .unlocked => threeOutputs | .admittedLocked => []
        outpoints_nodup := by decide }
    let lists := v.searchLists sc.params
    sc.params.outputCap otherLegacy = 0 ∧ sc.params.outputCap p2pkh = 1 ∧
      lists.outputs unlockedAlone otherLegacy = [] ∧ lists.outputTotal? otherLegacy = some 20_000 ∧
      outpointsOf (sc.firstSets lists unlockedAlone) = [[1]] := by
  decide

/-! ## The theorems about the sets -/

/-- Each set is the set at the start followed by some outputs of the list, by
`SpendableOutput.of_mem_growingSets`; the sets grow strictly, by
`SpendableOutput.growingSets_pairwise`; and a set has at most two inputs of 150 bytes within 300
bytes, by `SpendableOutput.countIn_le_of_inputBytes_le`. -/
example (l : List SpendableOutput) :
    let sets := SpendableOutput.growingSets sizes150And200.classSize 300 [] l
    (∀ X ∈ sets, X.Sublist l ∧ SpendableOutput.countIn X p2pkh ≤ 2) ∧
      sets.Pairwise fun X Y => X.length < Y.length := by
  refine ⟨fun X hX => ?_, (SpendableOutput.growingSets_pairwise _ _ _ _).imp ?_⟩
  · obtain ⟨s, hs, _, hXs, hle⟩ := SpendableOutput.of_mem_growingSets hX
    rw [List.nil_append] at hXs
    exact ⟨hXs ▸ hs, SpendableOutput.countIn_le_of_inputBytes_le (t := p2pkh) hle (by decide)⟩
  · intro X Y ⟨s, hs, hY⟩
    rw [hY, List.length_append]
    have := List.length_pos_iff.mpr hs
    omega

/-- For lists that agree with a view, each output of a first or a later set has a source class, is
worth more than the floor of its class, and is an unlocked output of the view; and no outpoint
occurs twice in the set. By `SearchContext.IsOutputSet.of_mem`, `SearchContext.IsOutputSet.mem_view`
and `SearchContext.IsOutputSet.outpoints_nodup`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView}
    (hagree : lists.AgreesWith v sc.params) (hL : unlockedAlone ∈ sc.policy.attemptLocks)
    {X : List SpendableOutput}
    (hX : X ∈ sc.firstSets lists unlockedAlone ∨ X ∈ sc.laterSets lists unlockedAlone) :
    (∀ o ∈ X, sc.isSourceClass o.cls = true ∧ sc.params.outputFloor o.cls < o.value ∧
        o ∈ v.outputs .unlocked) ∧
      (X.map SpendableOutput.outpoint).Nodup := by
  have h : sc.IsOutputSet lists unlockedAlone X :=
    hX.elim SearchContext.isOutputSet_of_mem_firstSets SearchContext.isOutputSet_of_mem_laterSets
  refine ⟨fun o ho => ?_, h.outpoints_nodup hagree hL⟩
  obtain ⟨hs, _, hfloor⟩ := h.of_mem ho
  obtain ⟨c, hc, hmem⟩ := h.mem_view hagree hL ho
  exact ⟨hs, hfloor, (List.mem_singleton.mp hc : c = .unlocked) ▸ hmem⟩

/-- Of each two classes, one may come before the other, and the comparison is transitive, by
`SearchContext.classBefore_total` and `SearchContext.classBefore_trans`. -/
example (sc : SearchContext) (t u w : TransparentClass) :
    (sc.classBefore t u = true ∨ sc.classBefore u t = true) ∧
      (sc.classBefore t u = true → sc.classBefore u w = true → sc.classBefore t w = true) :=
  ⟨sc.classBefore_total t u, sc.classBefore_trans t u w⟩

/-- Of each two outputs, one may come before the other, and the comparison is transitive, by
`SearchContext.outputBefore_total` and `SearchContext.outputBefore_trans`. -/
example (sc : SearchContext) (o p q : SpendableOutput) :
    (sc.outputBefore o p = true ∨ sc.outputBefore p o = true) ∧
      (sc.outputBefore o p = true → sc.outputBefore p q = true → sc.outputBefore o q = true) :=
  ⟨sc.outputBefore_total o p, sc.outputBefore_trans o p q⟩

/-- An output that is not worth more than the floor of its class is not eligible, by
`SearchContext.mem_eligibleOutputs_iff`. For a request without a transparent source, no output is
eligible, by `SearchContext.eligibleOutputs_of_no_sources`. -/
example (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (keep : TransparentKind → Bool) (o : SpendableOutput)
    (h : o.value ≤ sc.params.outputFloor o.cls) :
    o ∉ sc.eligibleOutputs lists L keep ∧ requestSearch.eligibleOutputs lists L keep = [] :=
  ⟨fun ho => Nat.not_lt.mpr h ((sc.mem_eligibleOutputs_iff lists L keep o).mp ho).2.2,
    SearchContext.eligibleOutputs_of_no_sources (fun _ => rfl) lists L keep⟩

/-- The last first set is empty or one of the first sets, by
`SearchContext.lastFirstSet_eq_nil_or_mem`, and its outputs come in the order of the eligible
outputs, by `SearchContext.lastFirstSet_sublist`. -/
example (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks)
    (h : sc.firstSets lists L = []) :
    sc.lastFirstSet lists L = [] ∧
      (sc.lastFirstSet lists L).Pairwise fun o p => sc.outputBefore o p = true :=
  ⟨(sc.lastFirstSet_eq_nil_or_mem lists L).resolve_right (h ▸ List.not_mem_nil),
    (sc.eligibleOutputs_pairwise lists L _).sublist (sc.lastFirstSet_sublist lists L)⟩

/-- For lists that agree with a view, the list of a source class holds outputs of the view, by
`SearchContext.outputs_sublist_of_agreesWith`; and two outputs of the view in the unlocked class
alone have different outpoints, by `WalletView.outpoints_pairwise`. -/
example {sc : SearchContext} {lists : SearchLists} {v : WalletView}
    (hagree : lists.AgreesWith v sc.params) (hL : unlockedAlone ∈ sc.policy.attemptLocks)
    (ht : sc.isSourceClass p2pkh = true) :
    (∀ o ∈ lists.outputs unlockedAlone p2pkh, o ∈ v.outputsFor unlockedAlone p2pkh) ∧
      List.Pairwise (fun o p => o.outpoint ≠ p.outpoint) (v.outputs .unlocked ++ []) :=
  ⟨fun _ ho => (SearchContext.outputs_sublist_of_agreesWith hagree hL ht).subset ho,
    v.outpoints_pairwise unlockedAlone⟩

/-- The last first set and the empty set are sets of transparent outputs of a group, by
`SearchContext.isOutputSet_lastFirstSet` and `SearchContext.isOutputSet_nil`. -/
example (sc : SearchContext) (lists : SearchLists) (L : AttemptLocks) :
    sc.IsOutputSet lists L (sc.lastFirstSet lists L) ∧ sc.IsOutputSet lists L [] :=
  ⟨sc.isOutputSet_lastFirstSet lists L, sc.isOutputSet_nil lists L⟩

/-- The request of `requestSearch` permits no transparent source, so it has no set for any lists, by
`SearchContext.firstSets_of_no_sources`, `SearchContext.lastFirstSet_of_no_sources` and
`SearchContext.laterSets_of_no_sources`. -/
example (lists : SearchLists) (L : AttemptLocks) :
    requestSearch.firstSets lists L = [] ∧ requestSearch.lastFirstSet lists L = [] ∧
      requestSearch.laterSets lists L = [] :=
  have h : ∀ t, requestSearch.isSourceClass t = false := fun _ => rfl
  ⟨SearchContext.firstSets_of_no_sources h lists L,
    SearchContext.lastFirstSet_of_no_sources h lists L,
    SearchContext.laterSets_of_no_sources h lists L⟩

end InputSelection.Examples.OutputSetCases
