import InputSelection.ListFamilies

/-!
# The families from the note lists and the limits

This module holds three facts about the families of candidates that the wallet builds from the
note lists of a search (module `InputSelection.ListFamilies`):

* the last value pool of a selection with a positive count there is a source value pool of the
  attempt (`WalletView.source_of_counts_eq_update`);
* the least sufficient count that the wallet computes from the lists, over the range of the length
  of the list by value, is within the limits whenever a selection of eligible notes of the
  attempt with the same earlier counts is sufficient and within the limits
  (`WalletView.valueLeastCount_searchLists_cap`);
* a member of a family of all eligible notes that is within the limits holds no note beyond the
  lists: it is the member of the family from the note list of the attempt with the same count,
  whatever the earlier counts (`WalletView.member_valueListFamily_of_withinLimits`,
  `WalletView.member_ageListFamily_of_withinLimits`, `WalletView.valueMember_of_withinLimits`,
  `WalletView.ageMember_of_withinLimits`).

In each definition and theorem of this module, `outputs` is the transparent outputs that every
candidate of the attempt spends. In a theorem, it is implicit: the terms of the statement determine
it.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace WalletView

/-! ## The least sufficient count that the wallet computes from the lists -/

/-- The last value pool of a selection is a source value pool of the attempt. Let the selection `s`
of the eligible notes of an attempt with the source value pools `U` have the note counts
`Pool.update n x b`, with `1 ≤ b`. Then `x` is in `U`. -/
theorem source_of_counts_eq_update {v : WalletView} {floor : Nat} {U : PoolSet} {L : AttemptLocks}
    {outputs : List SpendableOutput} {s : Selection (v.attemptEligible floor U L outputs)}
    {n : NoteCounts} {x : Pool} {b : Nat} (hcounts : NoteCounts.ofNotes s.notes = Pool.update n x b)
    (hb : 1 ≤ b) :
    U x = true := by
  cases hU : U x with
  | true => rfl
  | false =>
    have hle : NoteCounts.ofNotes s.notes x ≤ _ := s.counts_le x
    rw [hcounts, Pool.update_self, attemptEligible_notes, attemptNotes_of_not_source hU,
      List.length_nil] at hle
    omega

/-- The least count that the wallet computes from the lists is within the limits.

Hypotheses: those of `MostValuableArrangement.leastCount_family_cap` for the eligible notes of the
attempt with the source value pools `U` and the lock classes `L`. The floor of the search is the
floor of `rule`, and the cap of the search is the cap of the limits.

Conclusion: `(v.searchLists params).valueLeastCount`, the binary search over the counts from 1 to
the length of the list by value of `x`, returns a count `a` with `a ≤ b`. The list-only
member with the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem valueLeastCount_searchLists_cap {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {limits : Limits} {m : ChangeMode}
    {s : Selection (v.attemptEligible params.floor U L outputs)} {n : NoteCounts} {x : Pool}
    {b : Nat} (hfloor : params.floor = rule.floor)
    (hcap : params.cap = limits.cap lctx ctx.closures) (hfee : ctx.HasModeFee lctx rule)
    (hrange : (v.attemptEligible params.floor U L outputs).totalValue ≤ MAX_MONEY)
    (hvalid : lctx.ValidEstimate) (hcounts : NoteCounts.ofNotes s.notes = Pool.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode ctx s.candidate m) (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, (v.searchLists params).valueLeastCount params U L outputs n x lctx rule ctx
      m = some a ∧ a ≤ b ∧
      Sufficient ctx ((v.searchLists params).valueMember params U L outputs n x a) m ∧
      limits.WithinLimits lctx
        (lctx.layout ctx m
          ((v.searchLists params).valueMember params U L outputs n x a).counts) := by
  have hx : U x = true := source_of_counts_eq_update hcounts hb
  obtain ⟨floor, cap, queried, policy, sourceClasses, outputFloor, outputCap⟩ := params
  dsimp only at hfloor hcap
  subst hfloor hcap
  let p : SearchParams :=
    { floor := rule.floor, cap := limits.cap lctx ctx.closures, queried := queried
      policy := policy, sourceClasses := sourceClasses, outputFloor := outputFloor
      outputCap := outputCap }
  have hn : ∀ y, y ≠ x → U y = true → n y ≤ p.cap y := by
    intro y hy _
    have hle : NoteCounts.ofNotes s.notes y ≤ _ :=
      Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos y) hwithin
    rw [hcounts, Pool.update_of_ne hy] at hle
    exact hle
  obtain ⟨a, ha, hab, hsuffa, hwithina⟩ :=
    MostValuableArrangement.leastCount_family_cap
      (A := (v.attemptByValue rule.floor U L outputs)) hfee hrange hvalid hcounts hb hlb hsuff
      hwithin
  obtain ⟨_, hahi, _⟩ := Family.leastCount_sound hfee ha
  have hmem := valueMember_searchLists (outputs := outputs) hx hn
    (Nat.le_trans hahi (Nat.min_le_left _ _)) v L
  rw [valueLeastCount_searchLists hx hn]
  refine ⟨a, ha, hab, ?_, ?_⟩
  · rw [hmem]
    exact hsuffa
  · rw [hmem]
    exact hwithina

/-! ## A member within the limits holds no note beyond the lists -/

/-- A member of the family of all eligible notes by value that is within the limits holds no note
beyond the lists. Let the size estimate of `lctx` have at least `lctx.spendSize y` bytes for each
spend from each value pool `y`, let each `lctx.spendSize y` be positive, and let the cap of the
search be the cap of the limits. If the layout of the member with the count `a` of
`(v.attemptByValue params.floor U L outputs).family n x` in the change mode `m` is within the
limits, then that member is the member with the count `a` of the family from the list by value. -/
theorem member_valueListFamily_of_withinLimits {v : WalletView} {params : SearchParams}
    {U : PoolSet} {L : AttemptLocks} {outputs : List SpendableOutput} {ctx : RuleContext}
    {lctx : LayoutContext} {limits : Limits} {m : ChangeMode} {n : NoteCounts} {x : Pool} {a : Nat}
    (hx : U x = true) (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx (lctx.layout ctx m
      (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate.counts)) :
    (v.valueListFamily params U L outputs n x hx).member a =
      ((v.attemptByValue params.floor U L outputs).family n x).member a := by
  refine Family.member_eq_of_take_eq (G := v.valueListFamily params U L outputs n x hx)
    (F := (v.attemptByValue params.floor U L outputs).family n x) rfl ?_ ?_
  · intro y hy
    have hle := Limits.counts_le_cap hcover (hpos y) h
    rw [Family.counts_member_of_ne _ _ hy] at hle
    apply listEarlier_notes_of_min_le
    rw [hcap, ← (v.attemptByValue params.floor U L outputs).length_notes y, ← List.length_take]
    exact hle
  · have hle := Limits.counts_le_cap hcover (hpos x) h
    have hc : (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate.counts
        (.notes x) = min a ((v.attemptByValue params.floor U L outputs).notes x).length :=
      Family.counts_member_last _ a
    have hmin : min a ((v.attemptByValue params.floor U L outputs).notes x).length ≤
        params.cap x := by
      rw [hcap, ← hc]
      exact hle
    show ((v.searchLists params).eligibleByValue params L x).take a =
      ((v.attemptByValue params.floor U L outputs).notes x).take a
    rw [eligibleByValue_searchLists hx]
    exact ListTake.take_take_of_min_length_le hmin

/-- A member of the family of all eligible notes by age that is within the limits holds no note
beyond the lists. Under the hypotheses of `WalletView.member_valueListFamily_of_withinLimits`, if
the layout of the member with the count `a` of `v.ageFamily params.floor U L outputs n x` in the
change mode `m` is within the limits, then that member is the member with the count `a` of the
family from the list by age. -/
theorem member_ageListFamily_of_withinLimits {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : NoteCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx
      (lctx.layout ctx m ((v.ageFamily params.floor U L outputs n x).member a).candidate.counts)) :
    (v.ageListFamily params U L outputs n x hx).member a =
      (v.ageFamily params.floor U L outputs n x).member a := by
  refine Family.member_eq_of_take_eq (G := v.ageListFamily params U L outputs n x hx)
    (F := v.ageFamily params.floor U L outputs n x) rfl ?_ ?_
  · intro y hy
    have hle := Limits.counts_le_cap hcover (hpos y) h
    rw [Family.counts_member_of_ne _ _ hy] at hle
    apply listEarlier_notes_of_min_le
    rw [hcap, ← (v.attemptByValue params.floor U L outputs).length_notes y, ← List.length_take]
    exact hle
  · have hle := Limits.counts_le_cap hcover (hpos x) h
    have hc : ((v.ageFamily params.floor U L outputs n x).member a).candidate.counts (.notes x) =
        min a (v.attemptByAge params.floor U L x).length :=
      Family.counts_member_last _ a
    have hmin : min a (v.attemptByAge params.floor U L x).length ≤ params.cap x := by
      rw [hcap, ← hc]
      exact hle
    show ((v.searchLists params).eligibleByAge L x).take a =
      (v.attemptByAge params.floor U L x).take a
    rw [eligibleByAge_searchLists hx]
    exact ListTake.take_take_of_min_length_le hmin

/-- The list-only member by value of a member within the limits. Under the hypotheses of
`WalletView.member_valueListFamily_of_withinLimits`, the list-only member with the count `a` is
the member with the count `a` of the family of all eligible notes by value. -/
theorem valueMember_of_withinLimits {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : NoteCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx (lctx.layout ctx m
      (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate.counts)) :
    (v.searchLists params).valueMember params U L outputs n x a =
      (((v.attemptByValue params.floor U L outputs).family n x).member a).candidate :=
  congrArg Selection.candidate (member_valueListFamily_of_withinLimits hx hcover hpos hcap h)

/-- The list-only member by age of a member within the limits. Under the hypotheses of
`WalletView.member_ageListFamily_of_withinLimits`, the list-only member with the count `a` is the
member with the count `a` of the family of all eligible notes by age. -/
theorem ageMember_of_withinLimits {v : WalletView} {params : SearchParams} {U : PoolSet}
    {L : AttemptLocks} {outputs : List SpendableOutput} {ctx : RuleContext} {lctx : LayoutContext}
    {limits : Limits} {m : ChangeMode} {n : NoteCounts} {x : Pool} {a : Nat} (hx : U x = true)
    (hcover : lctx.EstimateCoversSpends) (hpos : ∀ y, 0 < lctx.spendSize y)
    (hcap : params.cap = limits.cap lctx ctx.closures)
    (h : limits.WithinLimits lctx
      (lctx.layout ctx m ((v.ageFamily params.floor U L outputs n x).member a).candidate.counts)) :
    (v.searchLists params).ageMember params U L outputs n x a =
      ((v.ageFamily params.floor U L outputs n x).member a).candidate :=
  congrArg Selection.candidate (member_ageListFamily_of_withinLimits hx hcover hpos hcap h)

end WalletView

end InputSelection
