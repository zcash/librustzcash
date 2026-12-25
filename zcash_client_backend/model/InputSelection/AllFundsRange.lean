import InputSelection.AllFundsView

/-!
# The test of the range of an all-funds request

The wallet makes one test of the range for an all-funds request, before the selection
(`AllFundsRequest.passesRange`). It adds the total values of the eligible inputs of all named input
classes, also of a class with the cap 0, in all lock classes of the policy together. The test passes
when every total is present and the sum is at most `MAX_MONEY`. The test for a payment covers the
value pools with queries alone, once for each set of lock classes of the attempts
(`SearchContext.passesRange`).

A test of each choice alone would not be enough: the input totals of the most valuable inputs can
exceed `MAX_MONEY` when those of other inputs do not.

For lists that agree with the view, the input totals of every choice of counts in named input
classes sum to at most `MAX_MONEY` when the test passes
(`AllFundsRequest.sumClasses_candidateOf_le_maxMoney`). So the test of the range of one choice in
its price (`AllFundsRequest.price`) then never fails.

No theorem of this module depends on the preconditions of the request. No definition or theorem of
this module names a particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- The total value of the eligible inputs of an input class, in all lock classes of the policy
together. The argument `q` is the request, `lists` is the lists, and the last argument is the input
class. The result is `none` when the lists hold no total. -/
def eligibleTotal? (q : AllFundsRequest) (lists : SearchLists) : InputClass → Option Nat :=
  InputClass.ofParts (lists.eligibleTotal? q.locks) lists.outputTotal?

/-- The total value of the eligible inputs of all named input classes. The argument `q` is the
request, and `lists` is the lists. The result is `none` when the total of one class is absent. -/
def rangeTotal? (q : AllFundsRequest) (lists : SearchLists) : Option Nat :=
  ListSum.sumOption? (q.eligibleTotal? lists) q.classes

/-- The test of the range of a request. The argument `q` is the request, and `lists` is the lists.
The result is `true` when the total value of the eligible inputs of all named input classes is
present and at most `MAX_MONEY`. -/
def passesRange (q : AllFundsRequest) (lists : SearchLists) : Bool :=
  match q.rangeTotal? lists with
  | some total => decide (total ≤ MAX_MONEY)
  | none => false

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-- The test passes exactly when the total of every named input class is present and the totals sum
to at most `MAX_MONEY`. -/
theorem passesRange_eq_true_iff (q : AllFundsRequest) (lists : SearchLists) :
    q.passesRange lists = true ↔
      (∀ k ∈ q.classes, (q.eligibleTotal? lists k).isSome = true) ∧
        (q.classes.map fun k => (q.eligibleTotal? lists k).getD 0).sum ≤ MAX_MONEY := by
  unfold passesRange
  cases h : q.rangeTotal? lists with
  | some total =>
    obtain ⟨hsome, hsum⟩ := ListSum.sumOption?_eq_some_iff.mp h
    rw [hsum]
    exact decide_eq_true_iff.trans (and_iff_right hsome).symm
  | none =>
    exact ⟨fun h' => (nomatch h'), fun h' =>
      nomatch h.symm.trans (ListSum.sumOption?_eq_some_iff.mpr ⟨h'.1, rfl⟩)⟩

/-- The total value of a named input class, from the view. Let the lists agree with the view, and
let them hold the total value `total` for the named input class `k`. Then `total` is the value of
the eligible notes of the view for a value pool, and of the eligible outputs of the view for a
transparent input class, in the lock classes of the policy. The notes and the outputs are in the
order of the lists. -/
theorem eq_of_eligibleTotal? (hagree : lists.AgreesFor v q.params [q.locks]) (k : InputClass) :
    k ∈ q.classes → ∀ total, q.eligibleTotal? lists k = some total →
      total = InputClass.ofParts
        (fun x => Note.valueSum ((v x).orderWhere .mostValuableFirst q.locks fun note =>
          decide (q.params.floor < note.value)))
        (fun t => SpendableOutput.valueSum ((v.outputsFor q.locks t).filter fun o =>
          decide (q.params.outputFloor t < o.value))) k := by
  refine InputClass.of_notes_of_transparent (P := fun k => k ∈ q.classes → ∀ total,
    q.eligibleTotal? lists k = some total → total = InputClass.ofParts _ _ k)
    (fun x hk total htotal => ?_) (fun t hk total htotal => ?_) k
  · have hx := (q.notes_mem_classes_iff x).mp hk
    have htotal : lists.eligibleTotal? q.locks x = some total := htotal
    rw [SearchLists.eligibleTotal?_congr hagree.notes hx (List.mem_singleton_self _)] at htotal
    rw [WalletView.eq_of_eligibleTotal?_searchLists (U := q.namedPool) hx htotal,
      WalletView.attemptEligible_notes, WalletView.attemptNotes_of_source (U := q.namedPool) hx]
    exact (Note.valueSum_eq_of_perm ((v x).orderWhere_perm .mostValuableFirst q.locks _)).symm
  · have htotal : lists.outputTotal? t = some total := htotal
    rw [hagree.totals t ((q.transparent_mem_classes_iff t).mp hk)] at htotal
    unfold WalletView.searchLists at htotal
    dsimp only at htotal
    split at htotal
    next => exact (Option.some.inj htotal).symm
    next => nomatch htotal

/-- The values of the list of a named input class sum to at most the total value of the eligible
inputs of the class, for lists that agree with the view and hold the total. -/
theorem sum_values_le (hagree : lists.AgreesFor v q.params [q.locks]) (k : InputClass) :
    k ∈ q.classes → ∀ total, q.eligibleTotal? lists k = some total →
      (q.values lists k).sum ≤ total := by
  refine InputClass.of_notes_of_transparent (P := fun k => k ∈ q.classes → ∀ total,
    q.eligibleTotal? lists k = some total → (q.values lists k).sum ≤ total)
    (fun x hk total htotal => ?_) (fun t hk total htotal => ?_) k
  · rw [eq_of_eligibleTotal? hagree _ hk total htotal]
    show ((lists.eligibleByValue q.params q.locks x).map Note.value).sum ≤ _
    rw [eligibleByValue_eq hagree ((q.notes_mem_classes_iff x).mp hk)]
    exact ListNat.sum_le_sum_of_sublist ((List.take_sublist _ _).map _)
  · rw [eq_of_eligibleTotal? hagree _ hk total htotal]
    show SpendableOutput.valueSum ((q.contextWith 0).eligibleOutputsIn lists q.locks t) ≤ _
    rw [eligibleOutputsIn_eq hagree ((q.transparent_mem_classes_iff t).mp hk)]
    exact SpendableOutput.valueSum_le_of_sublist (List.take_sublist _ _)

/-- The input totals of every choice are within the range. Let the lists agree with the view and
pass the test of the range of the request. Let `counts` have inputs of named input classes alone.
Then the input totals of the candidate of `counts` sum to at most `MAX_MONEY`. -/
theorem sumClasses_candidateOf_le_maxMoney (hagree : lists.AgreesFor v q.params [q.locks])
    (hpass : q.passesRange lists = true) {counts : SpendCounts}
    (hclasses : ∀ k, 0 < counts k → k ∈ q.classes) :
    sumClasses (q.candidateOf lists counts).totals ≤ MAX_MONEY := by
  obtain ⟨hsome, hle⟩ := (q.passesRange_eq_true_iff lists).mp hpass
  refine Nat.le_trans (ListSum.sum_map_le_of_nodup_of_pos InputClass.all_nodup
    (fun k _ hpos => hclasses k ?_) fun k hk => ?_) hle
  · refine Nat.pos_of_ne_zero fun hzero => ?_
    have htotal : ((q.values lists k).take (counts k)).sum = 0 := by
      rw [hzero]
      rfl
    exact Nat.lt_irrefl 0 (Nat.lt_of_lt_of_eq hpos htotal)
  · obtain ⟨total, htotal⟩ := Option.isSome_iff_exists.mp (hsome k hk)
    rw [htotal]
    exact Nat.le_trans (ListNat.sum_le_sum_of_sublist (List.take_sublist _ _))
      (sum_values_le hagree k hk total htotal)

end AllFundsRequest

end InputSelection
