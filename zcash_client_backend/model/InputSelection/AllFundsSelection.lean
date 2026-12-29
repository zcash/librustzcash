import InputSelection.AllFundsLists
import InputSelection.BalanceCall
import InputSelection.ListExcept
import InputSelection.ListMinOn
import InputSelection.TakenChoices

/-!
# The selection of an all-funds request

This module defines the selection by which the wallet looks for the greatest residual
(`AllFundsRequest.select`). The wallet takes choices of counts from the sets of the named input
classes with a non-empty list (`AllFundsRequest.takenChoices`, from the module `TakenChoices`). For
each taken choice, it computes the mode fee first, and then tests the range of the input totals
(`AllFundsRequest.price`). It keeps the choice with the greatest residual, and of two with the same
residual the first. A choice within the limits (`AllFundsRequest.ChoiceWithinLimits`) has an input,
has inputs of named input classes alone, has at most as many inputs of each class as its list, and
is within the limits of the request. The first error ends the selection, also when the wallet has
kept a choice before: a mode fee that exceeds `MAX_MONEY`, or input totals whose sum exceeds
`MAX_MONEY`. The limit tests need no fee, so the model has the list of the taken choices before the
prices, and the result is that of a wallet that computes each price as soon as it takes the choice.

The module holds these theorems:

* for every choice within the limits, some taken choice has the same sources and at least as many
  inputs of each class (`AllFundsRequest.exists_mem_takenChoices`);
* with the same sources and at least as many inputs of each class, the residual is at least as great
  (`AllFundsRequest.residualOf_candidateOf_le`). The comparison is of mode fees as natural numbers,
  so it needs no checked mode fee, and it holds for residuals below 0. With one more input of some
  class at least, the residual is greater (`AllFundsRequest.residualOf_candidateOf_lt`);
* the error of a selection is the error of the price of a taken choice
  (`AllFundsRequest.exists_of_select_eq_error`): the mode fee or the sum of the input totals
  exceeds `MAX_MONEY` (`AllFundsRequest.price_eq_error`);
* a selection without an error keeps no choice exactly when the wallet takes none, and a kept choice
  is the first taken choice with the greatest residual of all taken choices
  (`AllFundsRequest.select_eq_none_iff`, `AllFundsRequest.select_eq_some`);
* the selection ends without an error and keeps no choice exactly when no choice is within the
  limits (`AllFundsRequest.select_eq_none_iff_forall_not_choiceWithinLimits`);
* after a selection without an error, the kept choice has the greatest residual of all choices of
  counts within the limits, of which each has at least one input
  (`AllFundsRequest.select_greatest`).

No theorem of this module depends on the preconditions of the request. No definition or theorem of
this module names a particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

/-- A choice of counts with its residual. -/
structure PricedChoice where
  /-- The choice of counts. -/
  counts : SpendCounts
  /-- The residual of the candidate of the choice. -/
  residual : Int

/-- Equality of priced choices is decidable. Two priced choices are equal exactly when they have the
same count in each input class and the same residual. The instance is the conjunction of the two
equalities, so `decide` can evaluate it. -/
instance : DecidableEq PricedChoice := fun c c' =>
  decidable_of_iff (c.counts = c'.counts ∧ c.residual = c'.residual) (by
    cases c
    cases c'
    rw [PricedChoice.mk.injEq])

namespace AllFundsRequest

/-! ## The function -/

/-- The choices of counts that the wallet takes, in order. The argument `q` is the request, and
`lists` is the lists. The result is `CountChoices.taken` for the named input classes with a
non-empty list, the lengths of their lists, and the test of the limits of the request. -/
def takenChoices (q : AllFundsRequest) (lists : SearchLists) : List SpendCounts :=
  CountChoices.taken q.withinLimits (q.lengths lists) (q.populated lists)

/-- The price of a choice. The argument `q` is the request, `lists` is the lists, and `counts` is
the choice. The result is `.error .feeUnavailable` when the mode fee exceeds `MAX_MONEY`. Otherwise
it is `.error .inputTotalOutOfRange` when the input totals of the candidate sum to more than
`MAX_MONEY`. Otherwise it is the choice with its residual. -/
def price (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) :
    Except SearchError PricedChoice :=
  match q.modeFee? counts with
  | none => .error .feeUnavailable
  | some _ =>
    if MAX_MONEY < sumClasses (q.candidateOf lists counts).totals then .error .inputTotalOutOfRange
    else .ok { counts := counts, residual := q.residualOf (q.candidateOf lists counts) }

/-- The selection of the greatest residual. The argument `q` is the request, and `lists` is the
lists. The result is the error of the first taken choice whose price is an error. Without such a
choice, it is the first taken choice with the greatest residual, and `none` when the wallet takes no
choice. -/
def select (q : AllFundsRequest) (lists : SearchLists) :
    Except SearchError (Option PricedChoice) :=
  ((q.takenChoices lists).mapM (q.price lists)).map (List.maxOn? PricedChoice.residual)

/-- A choice of counts within the limits. The argument `q` is the request, `lists` is the lists, and
`counts` is the choice. The wallet need not take the choice. -/
structure ChoiceWithinLimits (q : AllFundsRequest) (lists : SearchLists) (counts : SpendCounts) :
    Prop where
  /-- The choice has at least one input. -/
  hasInput : ∃ k, 0 < counts k
  /-- Each input is of a named input class. -/
  mem_classes : ∀ k, 0 < counts k → k ∈ q.classes
  /-- The choice has at most as many inputs of each class as the list of the class. -/
  le_lengths : ∀ k, counts k ≤ q.lengths lists k
  /-- The spend counts are within the limits of the request. -/
  withinLimits : q.withinLimits counts = true

variable {q : AllFundsRequest} {lists : SearchLists}

/-! ## The price -/

/-- The price of `counts` is the priced choice `c` exactly when `c` is the choice `counts` with its
residual, the mode fee is at most `MAX_MONEY`, and the input totals of the candidate sum to at most
`MAX_MONEY`. -/
theorem price_eq_ok_iff (counts : SpendCounts) (c : PricedChoice) :
    q.price lists counts = .ok c ↔ c.counts = counts ∧ q.modeFee c.counts ≤ MAX_MONEY ∧
      sumClasses (q.candidateOf lists c.counts).totals ≤ MAX_MONEY ∧
      c.residual = q.residualOf (q.candidateOf lists c.counts) := by
  unfold price
  cases hfee : q.modeFee? counts with
  | none =>
    have hlt := (LayoutContext.modeFeeUnder?_eq_none_iff ..).mp hfee
    exact ⟨fun h => (nomatch h), fun ⟨hc, hle, _⟩ => absurd (hc ▸ hle) (Nat.not_le_of_lt hlt)⟩
  | some fee =>
    have hle : q.modeFee counts ≤ MAX_MONEY :=
      Nat.le_trans (Nat.le_of_eq (LayoutContext.val_of_modeFeeUnder?_eq_some hfee).symm) fee.le_max
    dsimp only
    by_cases hrange : MAX_MONEY < sumClasses (q.candidateOf lists counts).totals
    · rw [ite_eq_left hrange]
      exact ⟨fun h => (nomatch h), fun ⟨hc, _, h, _⟩ => absurd (hc ▸ h) (Nat.not_le_of_lt hrange)⟩
    · rw [ite_eq_right hrange]
      constructor
      · intro h
        rw [← Except.ok.inj h]
        exact ⟨rfl, hle, Nat.le_of_not_lt hrange, rfl⟩
      · intro ⟨hc, _, _, hr⟩
        cases c
        dsimp only at hc hr
        rw [hr, hc]

/-- The errors of a price: the mode fee exceeds `MAX_MONEY`, or the input totals of the candidate
sum to more than `MAX_MONEY`. -/
theorem price_eq_error {counts : SpendCounts} {e : SearchError}
    (h : q.price lists counts = .error e) :
    (e = .feeUnavailable ∧ MAX_MONEY < q.modeFee counts) ∨
      (e = .inputTotalOutOfRange ∧ MAX_MONEY < sumClasses (q.candidateOf lists counts).totals) := by
  unfold price at h
  split at h
  next hfee =>
    exact Or.inl ⟨(Except.error.inj h).symm,
      (LayoutContext.modeFeeUnder?_eq_none_iff ..).mp hfee⟩
  next =>
    split at h
    next hrange => exact Or.inr ⟨(Except.error.inj h).symm, hrange⟩
    next => nomatch h

/-- The price of a choice is the error of the fee rule when its mode fee exceeds `MAX_MONEY`. -/
theorem price_eq_feeUnavailable {counts : SpendCounts} (h : MAX_MONEY < q.modeFee counts) :
    q.price lists counts = .error .feeUnavailable := by
  rw [price, (show q.modeFee? _ = none from (LayoutContext.modeFeeUnder?_eq_none_iff ..).mpr h)]

/-! ## The taken choices -/

/-- A taken choice is within the limits of the request, has at least one input, has inputs of named
input classes alone, and has at most as many inputs of each class as its list. -/
theorem of_mem_takenChoices {counts : SpendCounts} (h : counts ∈ q.takenChoices lists) :
    q.withinLimits counts = true ∧ (∃ k, 0 < counts k) ∧ (∀ k, 0 < counts k → k ∈ q.classes) ∧
      ∀ k, counts k ≤ q.lengths lists k := by
  obtain ⟨hwithin, hsome, hkeys, hle⟩ := CountChoices.of_mem_taken (q.nodup_populated lists)
    (fun k hk => ((mem_populated_iff ..).mp hk).2) h
  exact ⟨hwithin, hsome, fun k hk => ((mem_populated_iff ..).mp (hkeys k hk)).1, hle⟩

/-- The taken choices are choices within the limits. -/
theorem choiceWithinLimits_of_mem_takenChoices {counts : SpendCounts}
    (h : counts ∈ q.takenChoices lists) :
    q.ChoiceWithinLimits lists counts :=
  have ⟨hwithin, hsome, hclasses, hlen⟩ := of_mem_takenChoices h
  ⟨hsome, hclasses, hlen, hwithin⟩

/-- The taken choices cover the choices within the limits. Let `counts` be a choice within the
limits. Then some taken choice has at least the count of `counts` in each input class, and no input
of a class of which `counts` has none. -/
theorem exists_mem_takenChoices {counts : SpendCounts} (h : q.ChoiceWithinLimits lists counts) :
    ∃ counts' ∈ q.takenChoices lists, (∀ k, counts k ≤ counts' k) ∧
      ∀ k, counts k = 0 → counts' k = 0 :=
  CountChoices.exists_mem_taken (q.nodup_populated lists) h.hasInput (fun k hk =>
    (mem_populated_iff ..).mpr ⟨h.mem_classes k hk, Nat.lt_of_lt_of_le hk (h.le_lengths k)⟩)
    h.le_lengths h.withinLimits

/-- One more input of a source. Let `counts` have an input of the input class `k`, and fewer inputs
of it than its list has. Then the residual of the candidate of `counts` is less than that of the
candidate with the next input of the list of `k` too. The two residuals can be less than 0. -/
theorem residualOf_candidateOf_lt_addOne (q : AllFundsRequest) (lists : SearchLists)
    {counts : SpendCounts} {k : InputClass} (hpos : 0 < counts k)
    (hlt : counts k < q.lengths lists k) :
    q.residualOf (q.candidateOf lists counts) <
      q.residualOf (q.candidateOf lists (counts.addOne k)) := by
  have hadd : (q.candidateOf lists counts).AddsInput (q.candidateOf lists (counts.addOne k)) k
      (q.values lists k)[counts k] :=
    { counts_eq := rfl
      total_self := by
        show ((q.values lists k).take (counts.addOne k k)).sum = _
        rw [SpendCounts.addOne_self, List.take_succ_eq_append_getElem hlt, List.sum_append,
          List.sum_singleton]
        rfl
      total_of_ne := fun j hj => by
        show ((q.values lists j).take (counts.addOne k j)).sum = _
        rw [SpendCounts.addOne_of_ne hj]
        rfl }
  exact q.residualOf_lt_of_addsInput hadd (fun _ => hpos)
    (q.classFloor_lt_of_mem_values lists k _ (List.getElem_mem hlt))

/-- More inputs with the same sources, and one input more at least. Let `counts'` have at least the
count of `counts` in each input class, and more in the input class `k`. Let `counts'` have no input
of a class of which `counts` has none, and at most as many inputs of each class as its list. Then
the residual of the candidate of `counts` is less than that of the candidate of `counts'`. -/
theorem residualOf_candidateOf_lt (q : AllFundsRequest) (lists : SearchLists)
    {counts counts' : SpendCounts} (hle : ∀ k, counts k ≤ counts' k)
    (hzero : ∀ k, counts k = 0 → counts' k = 0) (hlen : ∀ k, counts' k ≤ q.lengths lists k)
    {k : InputClass} (hk : counts k < counts' k) :
    q.residualOf (q.candidateOf lists counts) < q.residualOf (q.candidateOf lists counts') := by
  have hpos : 0 < counts k := Nat.pos_of_ne_zero fun h => by
    rw [hzero k h] at hk
    exact Nat.not_lt_zero _ hk
  have hle' := SpendCounts.addOne_le_of_lt hle hk
  have hzero' : ∀ j, counts.addOne k j = 0 → counts' j = 0 := fun j hj =>
    hzero j (Nat.eq_zero_of_le_zero (hj ▸ counts.le_addOne k j))
  have hsum : sumClasses (counts.addOne k) = sumClasses counts + 1 :=
    sumClasses_eq_add_of_eq_add (SpendCounts.addOne_self counts k)
      fun j hj => SpendCounts.addOne_of_ne hj counts
  have hbound := sumClasses_le_sumClasses hle'
  have hstep := q.residualOf_candidateOf_lt_addOne lists hpos (Nat.lt_of_lt_of_le hk (hlen k))
  rcases SpendCounts.eq_or_exists_lt_of_le hle' with heq | ⟨j, hj⟩
  · rw [heq] at hstep
    exact hstep
  · exact Int.lt_trans hstep (residualOf_candidateOf_lt q lists hle' hzero' hlen hj)
termination_by sumClasses counts' - sumClasses counts

/-- More inputs with the same sources. Let `counts'` have at least the count of `counts` in each
input class, no input of a class of which `counts` has none, and at most as many inputs of each
class as its list. Then the residual of the candidate of `counts` is at most that of the candidate
of `counts'`. -/
theorem residualOf_candidateOf_le (q : AllFundsRequest) (lists : SearchLists)
    {counts counts' : SpendCounts} (hle : ∀ k, counts k ≤ counts' k)
    (hzero : ∀ k, counts k = 0 → counts' k = 0) (hlen : ∀ k, counts' k ≤ q.lengths lists k) :
    q.residualOf (q.candidateOf lists counts) ≤ q.residualOf (q.candidateOf lists counts') := by
  rcases SpendCounts.eq_or_exists_lt_of_le hle with heq | ⟨k, hk⟩
  · rw [heq]
    exact Int.le_refl _
  · exact Int.le_of_lt (q.residualOf_candidateOf_lt lists hle hzero hlen hk)

/-! ## The selection -/

/-- The value of a selection without an error: the first priced choice with the greatest residual of
a list whose choices are the taken choices, in order. -/
theorem exists_of_select_eq_ok {kept : Option PricedChoice} (h : q.select lists = .ok kept) :
    ∃ priced : List PricedChoice, priced.map PricedChoice.counts = q.takenChoices lists ∧
      (∀ c ∈ priced, q.modeFee c.counts ≤ MAX_MONEY ∧
        sumClasses (q.candidateOf lists c.counts).totals ≤ MAX_MONEY ∧
        c.residual = q.residualOf (q.candidateOf lists c.counts)) ∧
      priced.maxOn? PricedChoice.residual = kept := by
  unfold select at h
  cases hmap : (q.takenChoices lists).mapM (q.price lists) with
  | error e =>
    rw [hmap] at h
    nomatch h
  | ok priced =>
    rw [hmap] at h
    obtain ⟨hcounts, hpriced⟩ := (ListExcept.mapM_eq_ok_iff price_eq_ok_iff _ _).mp hmap
    exact ⟨priced, hcounts, hpriced, Except.ok.inj h⟩

/-- The error of a selection is the error of the price of a taken choice. -/
theorem exists_of_select_eq_error {e : SearchError} (h : q.select lists = .error e) :
    ∃ counts ∈ q.takenChoices lists, q.price lists counts = .error e := by
  unfold select at h
  cases hmap : (q.takenChoices lists).mapM (q.price lists) with
  | ok priced =>
    rw [hmap] at h
    nomatch h
  | error e' =>
    rw [hmap] at h
    cases h
    obtain ⟨pre, counts, post, hsplit, _, hprice⟩ := ListExcept.exists_of_mapM_eq_error hmap
    exact ⟨counts, hsplit ▸ List.mem_append_right pre List.mem_cons_self, hprice⟩

/-- A selection without an error keeps no choice exactly when the wallet takes none. -/
theorem select_eq_none_iff : q.select lists = .ok none ↔ q.takenChoices lists = [] := by
  constructor
  · intro h
    obtain ⟨priced, hcounts, _, hmax⟩ := exists_of_select_eq_ok h
    cases priced with
    | nil => exact hcounts.symm
    | cons c rest =>
      have hsome := List.isSome_maxOn?_of_mem (f := PricedChoice.residual)
        (List.mem_cons_self (a := c) (l := rest))
      rw [hmax] at hsome
      nomatch hsome
  · intro h
    rw [select, h]
    rfl

/-- The selection ends without an error and keeps no choice exactly when no choice of counts is
within the limits. The proposition on the right is about every choice, also one that the wallet does
not take. -/
theorem select_eq_none_iff_forall_not_choiceWithinLimits :
    q.select lists = .ok none ↔ ∀ counts, ¬ q.ChoiceWithinLimits lists counts := by
  rw [select_eq_none_iff]
  constructor
  · intro hnil counts hcounts
    obtain ⟨other, hmem, _⟩ := exists_mem_takenChoices hcounts
    exact absurd (hnil ▸ hmem) List.not_mem_nil
  · exact fun hnone => List.eq_nil_iff_forall_not_mem.mpr fun counts hmem =>
      hnone counts (choiceWithinLimits_of_mem_takenChoices hmem)

/-- The kept choice of a selection without an error. The taken choices are
`pre ++ c.counts :: post`. The choice has its residual, a mode fee of at most `MAX_MONEY` and input
totals that sum to at most `MAX_MONEY`. The residual of every taken choice is at most that of `c`,
and the residual of every choice of `pre` is less: `c` is the first of the taken choices with the
greatest residual. -/
theorem select_eq_some {c : PricedChoice} (h : q.select lists = .ok (some c)) :
    ∃ pre post, q.takenChoices lists = pre ++ c.counts :: post ∧
      c.residual = q.residualOf (q.candidateOf lists c.counts) ∧
      q.modeFee c.counts ≤ MAX_MONEY ∧
      sumClasses (q.candidateOf lists c.counts).totals ≤ MAX_MONEY ∧
      (∀ counts ∈ q.takenChoices lists,
        q.residualOf (q.candidateOf lists counts) ≤ c.residual) ∧
      ∀ counts ∈ pre, q.residualOf (q.candidateOf lists counts) < c.residual := by
  obtain ⟨priced, hcounts, hpriced, hmax⟩ := exists_of_select_eq_ok h
  obtain ⟨pre, post, hsplit, hle, hlt⟩ := ListMinOn.maxOn?_eq_some_iff.mp hmax
  have hc : c ∈ priced := hsplit ▸ List.mem_append_right _ List.mem_cons_self
  have hpre : ∀ d ∈ pre, d ∈ priced := fun d hd => hsplit ▸ List.mem_append_left _ hd
  obtain ⟨hfee, hrange, hresidual⟩ := hpriced c hc
  refine ⟨pre.map PricedChoice.counts, post.map PricedChoice.counts, ?_, hresidual, hfee, hrange,
    fun counts hmem => ?_, fun counts hmem => ?_⟩
  · rw [← hcounts, hsplit, List.map_append, List.map_cons]
  · rw [← hcounts] at hmem
    obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hmem
    rw [← (hpriced d hd).2.2]
    exact hle d hd
  · obtain ⟨d, hd, rfl⟩ := List.mem_map.mp hmem
    rw [← (hpriced d (hpre d hd)).2.2]
    exact hlt d hd

/-- The kept choice has the greatest residual of all choices within the limits. Let the selection
end without an error. Let `counts` have at least one input, inputs of named input classes alone, and
at most as many inputs of each class as its list, and let it be within the limits of the request.
Then the wallet keeps a choice, and the residual of the candidate of `counts` is at most the
residual of the kept choice. -/
theorem select_greatest {kept : Option PricedChoice} (h : q.select lists = .ok kept)
    {counts : SpendCounts} (hsome : ∃ k, 0 < counts k)
    (hclasses : ∀ k, 0 < counts k → k ∈ q.classes) (hlen : ∀ k, counts k ≤ q.lengths lists k)
    (hwithin : q.withinLimits counts = true) :
    ∃ c, kept = some c ∧ q.residualOf (q.candidateOf lists counts) ≤ c.residual := by
  obtain ⟨counts', hmem, hle, hzero⟩ :=
    exists_mem_takenChoices ⟨hsome, hclasses, hlen, hwithin⟩
  cases kept with
  | none =>
    exact absurd (select_eq_none_iff.mp h ▸ hmem) List.not_mem_nil
  | some c =>
    obtain ⟨_, _, _, _, _, _, hgreatest, _⟩ := select_eq_some h
    exact ⟨c, rfl, Int.le_trans (q.residualOf_candidateOf_le lists hle hzero
      (of_mem_takenChoices hmem).2.2.2) (hgreatest counts' hmem)⟩

end AllFundsRequest

end InputSelection
