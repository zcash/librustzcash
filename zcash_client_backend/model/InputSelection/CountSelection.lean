import InputSelection.BalanceCall
import InputSelection.ListExcept
import InputSelection.ListMinOn
import InputSelection.ResidualContext
import InputSelection.TakenChoices

/-!
# A selection of counts with fixed inputs

In a selection of counts, the wallet looks for the greatest residual. Every candidate has the same
fixed inputs, and the first inputs of a list of each input class. This module defines such a
selection (`CountSelection`): a residual context, the fixed inputs as a candidate, a list of input
classes, and the values of the inputs of the list of each class. The fixed inputs can be none. The
selection of an all-funds request has none (`AllFundsRequest.selection`).

A choice of counts has, for each class, the number of the inputs of its list. The layout, the
limits, the mode fee, the input totals and the residual of a choice are those of its candidate, with
the fixed inputs (`CountSelection.candidateOf`). The wallet takes choices from the sets of the
classes with a non-empty list (`CountChoices.taken`). When there are fixed inputs, and they are
within the limits alone, it then takes the choice without a further input, after all other choices
(`CountSelection.takenChoices`). Without fixed inputs, that choice has no input at all, and the
wallet does not take it. The selection has no value for fixed inputs that break a limit alone, such
as the first limit that they break.

For each taken choice, the wallet computes the mode fee first, and then tests the range of the input
totals (`CountSelection.price`). It keeps the choice with the greatest residual, and of two with the
same residual the first (`CountSelection.select`). The first error ends the selection, also when the
wallet has kept a choice before: a mode fee that exceeds `MAX_MONEY`, or input totals whose sum
exceeds `MAX_MONEY`. The limit tests need no fee, so the model has the list of the taken choices
before the prices, and the result is that of a wallet that computes each price as soon as it takes
the choice.

The module holds these theorems:

* when every value of a list is more than the floor of its class: with the same sources and at least
  as many further inputs of each class, the residual is at least as great
  (`CountSelection.residualOf_candidateOf_le`). The comparison is of mode fees as natural numbers,
  so it needs no checked mode fee, and it holds for residuals below 0;
* a selection without an error keeps no choice exactly when the wallet takes none, and a kept choice
  is the first taken choice with the greatest residual of all taken choices
  (`CountSelection.select_eq_none_iff`, `CountSelection.select_eq_some`);
* under the same condition on the values, and when the classes have no duplicate: after a selection
  without an error, the kept choice has the greatest residual of all choices of counts within the
  limits of which the candidate has an input (`CountSelection.select_greatest`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

/-- A choice of counts with its residual. -/
structure PricedChoice where
  /-- The choice of counts. It has the counts of the further inputs, without the fixed inputs of the
  selection. -/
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

/-- A selection of counts. The residual context holds the values from which the wallet computes the
mode fee and the residual, and with which it tests the limits. -/
structure CountSelection extends ResidualContext where
  /-- The fixed inputs: every candidate has them. Without fixed inputs, the value is
  `Candidate.empty`. -/
  fixed : Candidate
  /-- The input classes of the choices, in order. -/
  classes : List InputClass
  /-- For each input class, the values of the inputs of its list, in the order of the list. The
  further inputs of a candidate come from these lists. The fixed inputs are not in them, and the
  model does not test this. -/
  values : InputClass → List Nat

namespace CountSelection

/-! ## The choices and their candidates -/

/-- The length of the list of each input class. The argument `s` is the selection. -/
def lengths (s : CountSelection) : SpendCounts :=
  fun k => (s.values k).length

/-- The classes with a non-empty list, in order. The argument `s` is the selection. -/
def populated (s : CountSelection) : List InputClass :=
  s.classes.filter fun k => decide (0 < s.lengths k)

/-- An input class is a class of the selection with a non-empty list exactly when it is a class of
the selection and the length of its list is positive. -/
theorem mem_populated_iff {s : CountSelection} {k : InputClass} :
    k ∈ s.populated ↔ k ∈ s.classes ∧ 0 < s.lengths k := by
  rw [populated, List.mem_filter, decide_eq_true_iff]

/-- The candidate of a choice of counts. The argument `s` is the selection, and `counts` is the
choice. The candidate has the first inputs of each list, as many as the choice has, and the fixed
inputs. -/
def candidateOf (s : CountSelection) (counts : SpendCounts) : Candidate :=
  Candidate.add
    { counts := counts, totals := fun k => ((s.values k).take (counts k)).sum } s.fixed

/-- Some input is fixed: the candidate of the fixed inputs has an input. The argument `s` is the
selection. -/
def HasFixed (s : CountSelection) : Prop :=
  ∃ k, 0 < s.fixed.counts k

/-- `HasFixed` is decidable. -/
instance (s : CountSelection) : Decidable s.HasFixed :=
  inferInstanceAs (Decidable (∃ k, 0 < s.fixed.counts k))

/-- Whether a choice is within the limits. The argument `s` is the selection, and `counts` is the
choice. The result is that of the test of the limits for the spend counts of the candidate of the
choice, with the fixed inputs counted. -/
def choiceWithinLimits (s : CountSelection) (counts : SpendCounts) : Bool :=
  s.withinLimits (s.candidateOf counts).counts

/-- The choices of counts that the wallet takes, in order. The argument `s` is the selection. The
result has the choices that the wallet takes from the sets of the classes with a non-empty list
(`CountChoices.taken`), with the lengths of the lists and the test of the limits of a choice. When
some input is fixed and the fixed inputs alone are within the limits, the choice without a further
input comes after them. -/
def takenChoices (s : CountSelection) : List SpendCounts :=
  let taken := CountChoices.taken s.choiceWithinLimits s.lengths s.populated
  if s.HasFixed ∧ s.choiceWithinLimits (fun _ => 0) = true then taken ++ [fun _ => 0] else taken

/-! ## The price and the selection -/

/-- The price of a choice. The argument `s` is the selection, and `counts` is the choice. The result
is `.error .feeUnavailable` when the mode fee of the candidate exceeds `MAX_MONEY`. Otherwise it is
`.error .inputTotalOutOfRange` when the input totals of the candidate sum to more than `MAX_MONEY`.
Otherwise it is the choice with its residual. -/
def price (s : CountSelection) (counts : SpendCounts) : Except SearchError PricedChoice :=
  match s.modeFee? (s.candidateOf counts).counts with
  | none => .error .feeUnavailable
  | some _ =>
    if MAX_MONEY < sumClasses (s.candidateOf counts).totals then .error .inputTotalOutOfRange
    else .ok { counts := counts, residual := s.residualOf (s.candidateOf counts) }

/-- The selection of the greatest residual. The argument `s` is the selection. The result is the
error of the first taken choice whose price is an error. Without such a choice, it is the first
taken choice with the greatest residual, and `none` when the wallet takes no choice. -/
def select (s : CountSelection) : Except SearchError (Option PricedChoice) :=
  (s.takenChoices.mapM s.price).map (List.maxOn? PricedChoice.residual)

variable {s : CountSelection}

/-! ## The price -/

/-- The price of `counts` is the priced choice `c` exactly when `c` is the choice `counts` with its
residual, the mode fee of its candidate is at most `MAX_MONEY`, and the input totals of its
candidate sum to at most `MAX_MONEY`. -/
theorem price_eq_ok_iff (counts : SpendCounts) (c : PricedChoice) :
    s.price counts = .ok c ↔ c.counts = counts ∧
      s.modeFee (s.candidateOf c.counts).counts ≤ MAX_MONEY ∧
      sumClasses (s.candidateOf c.counts).totals ≤ MAX_MONEY ∧
      c.residual = s.residualOf (s.candidateOf c.counts) := by
  unfold price
  cases hfee : s.modeFee? (s.candidateOf counts).counts with
  | none =>
    have hlt := (LayoutContext.modeFeeUnder?_eq_none_iff ..).mp hfee
    exact ⟨fun h => (nomatch h), fun ⟨hc, hle, _⟩ => absurd (hc ▸ hle) (Nat.not_le_of_lt hlt)⟩
  | some fee =>
    have hle : s.modeFee (s.candidateOf counts).counts ≤ MAX_MONEY :=
      Nat.le_trans (Nat.le_of_eq (LayoutContext.val_of_modeFeeUnder?_eq_some hfee).symm) fee.le_max
    dsimp only
    by_cases hrange : MAX_MONEY < sumClasses (s.candidateOf counts).totals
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

/-- The errors of a price: the mode fee of the candidate exceeds `MAX_MONEY`, or the input totals of
the candidate sum to more than `MAX_MONEY`. -/
theorem price_eq_error {counts : SpendCounts} {e : SearchError} (h : s.price counts = .error e) :
    (e = .feeUnavailable ∧ MAX_MONEY < s.modeFee (s.candidateOf counts).counts) ∨
      (e = .inputTotalOutOfRange ∧ MAX_MONEY < sumClasses (s.candidateOf counts).totals) := by
  unfold price at h
  split at h
  next hfee =>
    exact Or.inl ⟨(Except.error.inj h).symm, (LayoutContext.modeFeeUnder?_eq_none_iff ..).mp hfee⟩
  next =>
    split at h
    next hrange => exact Or.inr ⟨(Except.error.inj h).symm, hrange⟩
    next => nomatch h

/-- The price of a choice is the error of the fee rule when the mode fee of its candidate exceeds
`MAX_MONEY`. -/
theorem price_eq_feeUnavailable {counts : SpendCounts}
    (h : MAX_MONEY < s.modeFee (s.candidateOf counts).counts) :
    s.price counts = .error .feeUnavailable := by
  rw [price, (show s.modeFee? _ = none from (LayoutContext.modeFeeUnder?_eq_none_iff ..).mpr h)]

/-! ## The taken choices -/

/-- The taken choices are those of the sets of the classes with a non-empty list, and the choice
without a further input when some input is fixed and the fixed inputs alone are within the limits.
-/
theorem mem_takenChoices_iff {counts : SpendCounts} : counts ∈ s.takenChoices ↔
    counts ∈ CountChoices.taken s.choiceWithinLimits s.lengths s.populated ∨
      (counts = (fun _ => 0) ∧ s.HasFixed ∧ s.choiceWithinLimits (fun _ => 0) = true) := by
  unfold takenChoices
  dsimp only
  split
  next h => rw [List.mem_append, List.mem_singleton, and_iff_left h]
  next h => exact ⟨Or.inl, fun h' => h'.elim id fun h' => absurd h'.2 h⟩

/-- A taken choice, for a selection whose classes have no duplicate. It is within the limits, its
candidate has at least one input, and the further inputs, which its counts have, are of the classes
of the selection alone, at most as many of each class as its list. The fixed inputs can be of any
class. -/
theorem of_mem_takenChoices (hnd : s.classes.Nodup) {counts : SpendCounts}
    (h : counts ∈ s.takenChoices) : s.choiceWithinLimits counts = true ∧
      (∃ k, 0 < (s.candidateOf counts).counts k) ∧ (∀ k, 0 < counts k → k ∈ s.classes) ∧
      ∀ k, counts k ≤ s.lengths k := by
  rcases mem_takenChoices_iff.mp h with h | ⟨rfl, ⟨k, hk⟩, hwithin⟩
  · obtain ⟨hwithin, ⟨k, hk⟩, hkeys, hle⟩ := CountChoices.of_mem_taken (hnd.filter _)
      (fun k hk => (mem_populated_iff.mp hk).2) h
    exact ⟨hwithin, ⟨k, Nat.lt_of_lt_of_le hk (Nat.le_add_right ..)⟩,
      fun k hk => (mem_populated_iff.mp (hkeys k hk)).1, hle⟩
  · exact ⟨hwithin, ⟨k, Nat.lt_of_lt_of_le hk (Nat.le_add_left ..)⟩,
      fun _ h => absurd h (Nat.lt_irrefl 0), fun _ => Nat.zero_le _⟩

/-- More inputs with the same sources. Let every value of a list be more than the floor of its
class. Let `counts'` have at least the count of `counts` in each input class, no input of a class of
which `counts` has none, and at most as many inputs of each class as its list. Then the residual of
the candidate of `counts` is at most that of the candidate of `counts'`. -/
theorem residualOf_candidateOf_le (s : CountSelection)
    (hfloor : ∀ k, ∀ v ∈ s.values k, s.layout.classFloor s.feeRule k < v)
    {counts counts' : SpendCounts} (hle : ∀ k, counts k ≤ counts' k)
    (hzero : ∀ k, counts k = 0 → counts' k = 0) (hlen : ∀ k, counts' k ≤ s.lengths k) :
    s.residualOf (s.candidateOf counts) ≤ s.residualOf (s.candidateOf counts') := by
  by_cases hex : ∃ k, counts k < counts' k
  · obtain ⟨k, hk⟩ := hex
    have hpos : 0 < counts k := Nat.pos_of_ne_zero fun h => by
      rw [hzero k h] at hk
      exact Nat.not_lt_zero _ hk
    have hidx : counts k < (s.values k).length := Nat.lt_of_lt_of_le hk (hlen k)
    have hgrow : ∀ j, j = k ∨ counts.addOne k j = counts j := fun j =>
      Decidable.or_iff_not_imp_left.mpr fun hj => SpendCounts.addOne_of_ne hj counts
    have hadd : (s.candidateOf counts).AddsInput (s.candidateOf (counts.addOne k)) k
        (s.values k)[counts k] :=
      { counts_eq := funext fun j => by
          show counts.addOne k j + s.fixed.counts j = _
          by_cases hj : j = k
          · rw [hj, SpendCounts.addOne_self, SpendCounts.addOne_self]
            exact Nat.add_right_comm ..
          · rw [SpendCounts.addOne_of_ne hj, SpendCounts.addOne_of_ne hj]
            rfl
        total_self := by
          show ((s.values k).take (counts.addOne k k)).sum + s.fixed.totals k = _
          rw [SpendCounts.addOne_self, List.take_succ_eq_append_getElem hidx, List.sum_append,
            List.sum_singleton]
          exact Nat.add_right_comm ..
        total_of_ne := fun j hj => by
          show ((s.values j).take (counts.addOne k j)).sum + s.fixed.totals j = _
          rw [SpendCounts.addOne_of_ne hj]
          rfl }
    have hstep := s.residualOf_lt_of_addsInput hadd
      (fun _ => Nat.lt_of_lt_of_le hpos (Nat.le_add_right ..))
      (hfloor k _ (List.getElem_mem hidx))
    have hle' : ∀ j, counts.addOne k j ≤ counts' j := fun j => by
      cases hgrow j with
      | inl hj =>
        rw [hj, SpendCounts.addOne_self]
        exact hk
      | inr hj =>
        rw [hj]
        exact hle j
    have hzero' : ∀ j, counts.addOne k j = 0 → counts' j = 0 := fun j hj => by
      cases hgrow j with
      | inl hjk =>
        rw [hjk, SpendCounts.addOne_self] at hj
        nomatch hj
      | inr hjk => exact hzero j (hjk ▸ hj)
    have hsum : sumClasses (counts.addOne k) = sumClasses counts + 1 :=
      sumClasses_eq_add_of_eq_add (SpendCounts.addOne_self counts k)
        fun j hj => SpendCounts.addOne_of_ne hj counts
    have hbound := sumClasses_le_sumClasses hle'
    exact Int.le_trans (Int.le_of_lt hstep) (residualOf_candidateOf_le s hfloor hle' hzero' hlen)
  · have heq : counts = counts' := funext fun k =>
      Nat.le_antisymm (hle k) (Nat.le_of_not_lt fun h => hex ⟨k, h⟩)
    rw [heq]
    exact Int.le_refl _
termination_by sumClasses counts' - sumClasses counts

/-! ## The selection -/

/-- The value of a selection without an error: the first priced choice with the greatest residual of
a list whose choices are the taken choices, in order. -/
theorem exists_of_select_eq_ok {kept : Option PricedChoice} (h : s.select = .ok kept) :
    ∃ priced : List PricedChoice, priced.map PricedChoice.counts = s.takenChoices ∧
      (∀ c ∈ priced, s.modeFee (s.candidateOf c.counts).counts ≤ MAX_MONEY ∧
        sumClasses (s.candidateOf c.counts).totals ≤ MAX_MONEY ∧
        c.residual = s.residualOf (s.candidateOf c.counts)) ∧
      priced.maxOn? PricedChoice.residual = kept := by
  unfold select at h
  cases hmap : s.takenChoices.mapM s.price with
  | error e =>
    rw [hmap] at h
    nomatch h
  | ok priced =>
    rw [hmap] at h
    obtain ⟨hcounts, hpriced⟩ := (ListExcept.mapM_eq_ok_iff price_eq_ok_iff _ _).mp hmap
    exact ⟨priced, hcounts, hpriced, Except.ok.inj h⟩

/-- The error of a selection is the error of the price of a taken choice. -/
theorem exists_of_select_eq_error {e : SearchError} (h : s.select = .error e) :
    ∃ counts ∈ s.takenChoices, s.price counts = .error e := by
  unfold select at h
  cases hmap : s.takenChoices.mapM s.price with
  | ok priced =>
    rw [hmap] at h
    nomatch h
  | error e' =>
    rw [hmap] at h
    cases h
    obtain ⟨pre, counts, post, hsplit, _, hprice⟩ := ListExcept.exists_of_mapM_eq_error hmap
    exact ⟨counts, hsplit ▸ List.mem_append_right pre List.mem_cons_self, hprice⟩

/-- A selection without an error keeps no choice exactly when the wallet takes none. -/
theorem select_eq_none_iff : s.select = .ok none ↔ s.takenChoices = [] := by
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

/-- The kept choice of a selection without an error. The taken choices are
`pre ++ c.counts :: post`. The choice has its residual, and a candidate with a mode fee of at most
`MAX_MONEY` and input totals that sum to at most `MAX_MONEY`. The residual of every taken choice is
at most that of `c`, and the residual of every choice of `pre` is less: `c` is the first of the
taken choices with the greatest residual. -/
theorem select_eq_some {c : PricedChoice} (h : s.select = .ok (some c)) :
    ∃ pre post, s.takenChoices = pre ++ c.counts :: post ∧
      c.residual = s.residualOf (s.candidateOf c.counts) ∧
      s.modeFee (s.candidateOf c.counts).counts ≤ MAX_MONEY ∧
      sumClasses (s.candidateOf c.counts).totals ≤ MAX_MONEY ∧
      (∀ counts ∈ s.takenChoices, s.residualOf (s.candidateOf counts) ≤ c.residual) ∧
      ∀ counts ∈ pre, s.residualOf (s.candidateOf counts) < c.residual := by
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

/-- The kept choice has the greatest residual of all choices within the limits.

Hypotheses: the classes of the selection have no duplicate, and every value of a list is more than
the floor of its class; the selection ends without an error, with the value `kept`; `counts` has
further inputs of the classes of the selection alone, at most as many of each class as its list; the
candidate of `counts` has at least one input, which can be a fixed one; and `counts` is within the
limits, with the fixed inputs counted.

Conclusion: the wallet keeps a choice, and the residual of the candidate of `counts` is at most that
of the kept choice. The theorem compares choices with the fixed inputs of the selection. -/
theorem select_greatest (hnd : s.classes.Nodup)
    (hfloor : ∀ k, ∀ v ∈ s.values k, s.layout.classFloor s.feeRule k < v)
    {kept : Option PricedChoice} (h : s.select = .ok kept)
    {counts : SpendCounts} (hsome : ∃ k, 0 < (s.candidateOf counts).counts k)
    (hclasses : ∀ k, 0 < counts k → k ∈ s.classes) (hlen : ∀ k, counts k ≤ s.lengths k)
    (hwithin : s.choiceWithinLimits counts = true) :
    ∃ c, kept = some c ∧ s.residualOf (s.candidateOf counts) ≤ c.residual := by
  have hcover : ∃ counts' ∈ s.takenChoices, (∀ k, counts k ≤ counts' k) ∧
      ∀ k, counts k = 0 → counts' k = 0 := by
    by_cases hinput : ∃ k, 0 < counts k
    · obtain ⟨counts', hmem, hcover⟩ := CountChoices.exists_mem_taken (hnd.filter _) hinput
        (fun k hk => mem_populated_iff.mpr ⟨hclasses k hk, Nat.lt_of_lt_of_le hk (hlen k)⟩) hlen
        hwithin
      exact ⟨counts', mem_takenChoices_iff.mpr (Or.inl hmem), hcover⟩
    · have hzero : counts = fun _ => 0 := funext fun k =>
        Nat.eq_zero_of_not_pos fun hk => hinput ⟨k, hk⟩
      subst hzero
      obtain ⟨k, hk⟩ := hsome
      exact ⟨_, mem_takenChoices_iff.mpr (Or.inr ⟨rfl, ⟨k, Nat.lt_of_lt_of_eq hk
        (Nat.zero_add _)⟩, hwithin⟩), fun _ => Nat.le_refl _, fun _ _ => rfl⟩
  obtain ⟨counts', hmem, hle, hzero⟩ := hcover
  cases kept with
  | none => exact absurd (select_eq_none_iff.mp h ▸ hmem) List.not_mem_nil
  | some c =>
    obtain ⟨_, _, _, _, _, _, hgreatest, _⟩ := select_eq_some h
    exact ⟨c, rfl, Int.le_trans (s.residualOf_candidateOf_le hfloor hle hzero
      (of_mem_takenChoices hnd hmem).2.2.2) (hgreatest counts' hmem)⟩

end CountSelection

end InputSelection
