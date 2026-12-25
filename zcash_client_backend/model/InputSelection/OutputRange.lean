import InputSelection.OutputSets

/-!
# The test of the range of a request

This module defines the test of the range of a request (`SearchContext.passesRange`). For each set
of lock classes of the attempts, the wallet adds the total value of the eligible notes that the test
for notes covers (`SearchLists.rangeTotal?`) and the total value of the eligible transparent outputs
of the source classes (`SearchContext.outputsTotal?`). The test passes when each of these sums is at
most `MAX_MONEY`. The total value of the outputs covers all lock classes of the policy, and is the
same for each set of lock classes.

The module holds these theorems:

* the test for notes passes when the test of the range of the request passes
  (`SearchContext.notes_of_passesRange`), and the two are the same test for a request without a
  source class (`SearchContext.passesRange_of_no_sources`);
* for lists that agree with the view, the test passes exactly when the eligible notes and the
  eligible outputs of the source classes, in the lock classes of the policy, are worth at most
  `MAX_MONEY` together (`SearchContext.passesRange_iff_of_agreesWith`);
* for such lists, the outputs of a set of a group are worth at most the total value of the test
  (`SearchContext.IsOutputSet.valueSum_le`); when the test passes, the eligible notes of an attempt
  and the outputs of a set of its group are worth at most `MAX_MONEY` together
  (`SearchContext.totalValue_le_of_passesRange`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- The eligible outputs of a class in the lock classes of an attempt of a policy are worth at most
those in the lock classes of the policy. -/
theorem WalletView.outputTotal_le_largestLocks (v : WalletView) (floor : Nat)
    {p : LockedInputPolicy} {L : AttemptLocks} (hL : L ∈ p.attemptLocks) (t : TransparentClass) :
    v.outputTotal floor L t ≤ v.outputTotal floor p.largestLocks t := by
  obtain ⟨hpreferred, hboth⟩ := (p.mem_attemptLocks_iff L).mp hL
  have hclasses : L.classes.Sublist p.largestLocks.classes := by
    cases hb : L.both with
    | true =>
      rw [AttemptLocks.classes_of_both hb, AttemptLocks.classes_of_both (hboth hb), hpreferred]
      exact List.Sublist.refl _
    | false =>
      rw [AttemptLocks.classes_of_not_both hb, hpreferred]
      exact List.singleton_sublist.mpr (AttemptLocks.preferred_mem_classes _)
  have hflat : ∀ {l l' : List LockClass}, l.Sublist l' →
      (l.flatMap v.outputs).Sublist (l'.flatMap v.outputs) := by
    intro l l' h
    induction h with
    | slnil => exact List.Sublist.refl _
    | cons c _ ih => exact ih.trans (List.sublist_append_right _ _)
    | cons_cons c _ ih => exact (List.Sublist.refl _).append ih
  unfold outputTotal
  rw [SpendableOutput.valueSum_eq_of_perm ((v.outputsFor_perm L t).filter _),
    SpendableOutput.valueSum_eq_of_perm ((v.outputsFor_perm _ t).filter _)]
  exact SpendableOutput.valueSum_le_of_sublist (((hflat hclasses).filter _).filter _)

namespace SearchContext

/-! ## The test -/

/-- The source classes of a request, as a list. The argument `sc` is the fixed context. The result
holds each transparent input class `t` with `sc.isSourceClass t = true`, in the order of
`TransparentClass.all`. -/
def sourceClassList (sc : SearchContext) : List TransparentClass :=
  TransparentClass.all.filter sc.isSourceClass

/-- A transparent input class is in `sc.sourceClassList` exactly when it is a source class. -/
theorem mem_sourceClassList_iff (sc : SearchContext) (t : TransparentClass) :
    t ∈ sc.sourceClassList ↔ sc.isSourceClass t = true :=
  List.mem_filter.trans (and_iff_right (TransparentClass.mem_all t))

/-- The total value of the eligible transparent outputs of the source classes. The argument `sc` is
the fixed context, and `lists` is the lists of the search. The result is the sum of
`lists.outputTotal? t` over the source classes `t`, and `none` when one of these totals is absent.
-/
def outputsTotal? (sc : SearchContext) (lists : SearchLists) : Option Nat :=
  if ∀ t ∈ sc.sourceClassList, (lists.outputTotal? t).isSome = true then
    some (sc.sourceClassList.map fun t => (lists.outputTotal? t).getD 0).sum
  else none

/-- The test of the range of a request. The argument `sc` is the fixed context, and `lists` is the
lists of the search. The result is `true` when for each set of lock classes `L` of the attempts of
the policy, the total value of the notes `lists.rangeTotal? sc.params L` and the total value of the
outputs `sc.outputsTotal? lists` are present, and their sum is at most `MAX_MONEY`. -/
def passesRange (sc : SearchContext) (lists : SearchLists) : Bool :=
  sc.policy.attemptLocks.all fun L =>
    match lists.rangeTotal? sc.params L, sc.outputsTotal? lists with
    | some notes, some outputs => decide (notes + outputs ≤ MAX_MONEY)
    | _, _ => false

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}

/-- The test of the range passes exactly when for each set of lock classes of the attempts, the two
total values are present and their sum is at most `MAX_MONEY`. -/
theorem passesRange_eq_true_iff (sc : SearchContext) (lists : SearchLists) :
    sc.passesRange lists = true ↔ ∀ L ∈ sc.policy.attemptLocks,
      ∃ notes outputs, lists.rangeTotal? sc.params L = some notes ∧
        sc.outputsTotal? lists = some outputs ∧ notes + outputs ≤ MAX_MONEY := by
  rw [passesRange, List.all_eq_true]
  refine forall_congr' fun L => forall_congr' fun _ => ?_
  cases lists.rangeTotal? sc.params L with
  | none => exact ⟨fun h => (nomatch h), fun ⟨_, _, h, _⟩ => (nomatch h)⟩
  | some notes =>
    cases sc.outputsTotal? lists with
    | none => exact ⟨fun h => (nomatch h), fun ⟨_, _, _, h, _⟩ => (nomatch h)⟩
    | some outputs =>
      constructor
      · intro h
        exact ⟨notes, outputs, rfl, rfl, of_decide_eq_true h⟩
      · intro ⟨_, _, hn, ho, hle⟩
        cases hn
        cases ho
        exact decide_eq_true hle

/-- When the test of the range of the request passes, the test for the notes passes. -/
theorem notes_of_passesRange (h : sc.passesRange lists = true) :
    lists.passesRange sc.params = true := by
  refine (lists.passesRange_eq_true_iff sc.params).mpr fun L hL => ?_
  obtain ⟨notes, outputs, hn, _, hle⟩ := (sc.passesRange_eq_true_iff lists).mp h L hL
  exact (lists.rangeWithin_eq_true_iff sc.params L).mpr ⟨notes, hn, by omega⟩

/-- Without a source class, the test of the range of the request is the test for the notes. -/
theorem passesRange_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.passesRange lists = lists.passesRange sc.params := by
  have hsource : sc.sourceClassList = [] :=
    List.filter_eq_nil_iff.mpr fun t _ => Bool.eq_false_iff.mp (h t)
  have htotal : sc.outputsTotal? lists = some 0 := by
    unfold outputsTotal?
    rw [hsource]
    rfl
  refine Bool.eq_iff_iff.mpr ⟨notes_of_passesRange, fun hpass => ?_⟩
  refine (sc.passesRange_eq_true_iff lists).mpr fun L hL => ?_
  obtain ⟨notes, hn, hle⟩ := (lists.rangeWithin_eq_true_iff sc.params L).mp
    ((lists.passesRange_eq_true_iff sc.params).mp hpass L hL)
  exact ⟨notes, 0, hn, htotal, hle⟩

/-! ## The test for lists that agree with the view -/

/-- For lists that agree with the view, the total value of the outputs is the total value of the
eligible outputs of the source classes in the lock classes of the policy, when it is present. -/
theorem eq_of_outputsTotal?_of_agreesWith (hagree : lists.AgreesWith v sc.params) {total : Nat}
    (h : sc.outputsTotal? lists = some total) :
    total = (sc.sourceClassList.map fun t =>
      v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t).sum := by
  unfold outputsTotal? at h
  split at h
  next hall =>
    rw [← Option.some.inj h]
    refine congrArg List.sum (List.map_congr_left fun t ht => ?_)
    have hsome := hall t ht
    rw [hagree.totals t ((sc.mem_sourceClassList_iff t).mp ht)] at hsome ⊢
    unfold WalletView.searchLists at hsome ⊢
    dsimp only at hsome ⊢
    split at hsome
    next hle => rw [ite_eq_left hle]; rfl
    next => nomatch hsome
  next => nomatch h

/-- For lists that agree with the view, the total value of the outputs is present when the eligible
outputs of the source classes in the lock classes of the policy are worth at most `MAX_MONEY`. -/
theorem outputsTotal?_isSome_of_agreesWith (hagree : lists.AgreesWith v sc.params)
    (h : (sc.sourceClassList.map fun t =>
      v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t).sum ≤ MAX_MONEY) :
    (sc.outputsTotal? lists).isSome = true := by
  unfold outputsTotal?
  rw [ite_eq_left fun t ht => ?_]
  · rfl
  · have hle : v.outputTotal (sc.params.outputFloor t)
        sc.params.policy.largestLocks t ≤ MAX_MONEY :=
      Nat.le_trans (ListNat.le_sum_of_mem (List.mem_map_of_mem
        (f := fun t => v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t) ht)) h
    rw [hagree.totals t ((sc.mem_sourceClassList_iff t).mp ht)]
    unfold WalletView.searchLists
    dsimp only
    rw [ite_eq_left hle]
    rfl

/-- The test of the range is exact. For lists that agree with the view, it passes exactly when the
eligible notes of the value pools with queries and the eligible outputs of the source classes, in
the lock classes of the policy, are worth at most `MAX_MONEY` together. -/
theorem passesRange_iff_of_agreesWith (hagree : lists.AgreesWith v sc.params) :
    sc.passesRange lists = true ↔
      (v.attemptEligible sc.params.floor sc.params.queried sc.policy.largestLocks).totalValue +
        (sc.sourceClassList.map fun t =>
          v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t).sum ≤ MAX_MONEY := by
  constructor
  · intro h
    have hlargest := sc.policy.largestLocks_mem_attemptLocks
    obtain ⟨notes, outputs, hn, ho, hle⟩ := (sc.passesRange_eq_true_iff lists).mp h _ hlargest
    rw [SearchLists.rangeTotal?_congr hagree.notes hlargest] at hn
    rw [← WalletView.eq_of_rangeTotal?_searchLists hn,
      ← eq_of_outputsTotal?_of_agreesWith hagree ho]
    exact hle
  · intro h
    refine (sc.passesRange_eq_true_iff lists).mpr fun L hL => ?_
    obtain ⟨outputs, ho⟩ := Option.isSome_iff_exists.mp
      (outputsTotal?_isSome_of_agreesWith hagree (Nat.le_trans (Nat.le_add_left _ _) h))
    obtain ⟨notes, hn, _⟩ := (lists.rangeWithin_eq_true_iff sc.params L).mp
      ((lists.passesRange_eq_true_iff sc.params).mp
        ((WalletView.passesRange_iff_of_agreeOn hagree).mpr
          (Nat.le_trans (Nat.le_add_right _ _) h)) L hL)
    refine ⟨notes, outputs, hn, ho, ?_⟩
    rw [SearchLists.rangeTotal?_congr hagree.notes hL] at hn
    have hnotes := WalletView.eq_of_rangeTotal?_searchLists hn
    have hmono := v.totalValue_le_largestLocks (params := sc.params) (fun _ hx => hx) hL
    have houtputs := eq_of_outputsTotal?_of_agreesWith hagree ho
    have hpolicy : sc.params.policy = sc.policy := rfl
    rw [hpolicy] at hmono
    omega

/-- The outputs of a set of transparent outputs of a group are worth at most the total value of the
test of the range, for lists that agree with the view. -/
theorem IsOutputSet.valueSum_le {L : AttemptLocks} {X : List SpendableOutput}
    (hagree : lists.AgreesWith v sc.params) (hL : L ∈ sc.policy.attemptLocks)
    (h : sc.IsOutputSet lists L X) {total : Nat} (htotal : sc.outputsTotal? lists = some total) :
    SpendableOutput.valueSum X ≤ total := by
  obtain ⟨s₁, s₂, rfl, h₁, h₂⟩ := h.parts
  let g := fun t => SpendableOutput.valueSum ((lists.outputs L t).filter fun o =>
    decide (o.cls = t ∧ sc.params.outputFloor t < o.value))
  have hpart : ∀ keep, SpendableOutput.valueSum (sc.eligibleOutputs lists L keep) =
      ((TransparentClass.all.filter fun t => sc.isSourceClass t && keep t.kind).map g).sum := by
    intro keep
    rw [eligibleOutputs, SpendableOutput.valueSum_eq_of_perm (SpendableOutput.sort_perm _ _),
      SpendableOutput.valueSum_flatMap]
  have hsplit : ∀ l : List TransparentClass,
      ((l.filter fun t => sc.isSourceClass t && t.kind.beforeNotes).map g).sum +
        ((l.filter fun t => sc.isSourceClass t && !t.kind.beforeNotes).map g).sum =
        ((l.filter sc.isSourceClass).map g).sum := by
    intro l
    induction l with
    | nil => rfl
    | cons t rest ih =>
      simp only [List.filter_cons]
      cases sc.isSourceClass t <;> cases t.kind.beforeNotes <;>
        simp only [Bool.and_true, Bool.and_false, Bool.not_true, Bool.not_false,
          ite_true, ite_false, Bool.false_eq_true, List.map_cons, List.sum_cons] <;> omega
  have hclass : ∀ t ∈ sc.sourceClassList,
      g t ≤ v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t := by
    intro t ht
    have hsub := outputs_sublist_of_agreesWith hagree hL ((sc.mem_sourceClassList_iff t).mp ht)
    refine Nat.le_trans ?_ (v.outputTotal_le_largestLocks _ hL t)
    refine SpendableOutput.valueSum_le_of_sublist (List.Sublist.trans ?_ (hsub.filter _))
    have himp : ∀ o : SpendableOutput, decide (o.cls = t ∧ sc.params.outputFloor t < o.value) =
        (decide (o.cls = t) && decide (sc.params.outputFloor t < o.value)) := fun o =>
      Bool.decide_and _ _
    rw [funext himp, ← List.filter_filter]
    exact List.filter_sublist
  have hsum : ∀ l : List TransparentClass, (∀ t ∈ l, t ∈ sc.sourceClassList) →
      (l.map g).sum ≤ (l.map fun t =>
        v.outputTotal (sc.params.outputFloor t) sc.policy.largestLocks t).sum := by
    intro l
    induction l with
    | nil => exact fun _ => Nat.le_refl _
    | cons t rest ih =>
      intro hl
      rw [List.map_cons, List.map_cons, List.sum_cons, List.sum_cons]
      exact Nat.add_le_add (hclass t (hl t List.mem_cons_self))
        (ih fun t' ht' => hl t' (List.mem_cons_of_mem t ht'))
  have e₁ := SpendableOutput.valueSum_le_of_sublist h₁
  have e₂ := SpendableOutput.valueSum_le_of_sublist h₂
  have hall := hsum sc.sourceClassList fun _ h => h
  have hs := hsplit TransparentClass.all
  rw [hpart] at e₁ e₂
  rw [SpendableOutput.valueSum_append, eq_of_outputsTotal?_of_agreesWith hagree htotal]
  unfold sourceClassList at hall ⊢
  omega

/-- The bound from the test of the range. Let the lists agree with the view and pass the test, let
every source value pool in `U` have queries, let `L` be the lock classes of an attempt of the
policy, and let `X` be a set of transparent outputs of the group with the lock classes `L`. Then the
eligible notes of an attempt with the source value pools `U` and the lock classes `L`, and the
outputs of `X`, are worth at most `MAX_MONEY` together. -/
theorem totalValue_le_of_passesRange {U : PoolSet} {L : AttemptLocks} {X : List SpendableOutput}
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (hU : ∀ x, U x = true → sc.queried x = true) (hL : L ∈ sc.policy.attemptLocks)
    (hX : sc.IsOutputSet lists L X) :
    (v.attemptEligible sc.params.floor U L X).totalValue ≤ MAX_MONEY := by
  obtain ⟨notes, outputs, hn, ho, hle⟩ := (sc.passesRange_eq_true_iff lists).mp hpass L hL
  have hvalue := hX.valueSum_le hagree hL ho
  rw [SearchLists.rangeTotal?_congr hagree.notes hL] at hn
  have hnotes := WalletView.eq_of_rangeTotal?_searchLists hn
  have hmono : (sumPools fun x => Note.valueSum ((v.attemptEligible sc.params.floor U L).notes x)) ≤
      sumPools fun x => Note.valueSum
        ((v.attemptEligible sc.params.floor sc.params.queried L).notes x) := by
    refine sumPools_le_sumPools fun x => ?_
    rw [WalletView.attemptEligible_notes, WalletView.attemptEligible_notes]
    cases hx : U x with
    | false =>
      rw [WalletView.attemptNotes_of_not_source hx]
      exact Nat.zero_le _
    | true =>
      rw [WalletView.attemptNotes_of_source hx,
        WalletView.attemptNotes_of_source (U := sc.params.queried) (hU x hx)]
      exact Nat.le_refl _
  have hnotes' : notes = sumPools fun x => Note.valueSum
      ((v.attemptEligible sc.params.floor sc.params.queried L).notes x) := hnotes
  show (sumPools fun x => Note.valueSum ((v.attemptEligible sc.params.floor U L).notes x)) +
    SpendableOutput.valueSum X ≤ _
  omega

end SearchContext

end InputSelection
