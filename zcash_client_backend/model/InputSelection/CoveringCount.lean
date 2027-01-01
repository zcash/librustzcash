import InputSelection.FamilySearch

/-!
# The least covering count of a family

For a change mode without a change output, a member of a family covers when rule V0 holds for its
candidate: the inputs are worth at least the payouts and the mode fee. The least covering count is
the count that the binary search of the wallet returns for such a change mode, when no step of the
search returns an error. This module defines it (`SearchContext.IsLeastCoveringCount`). A member
that covers can still be refused: rule V1, V2 or V3 can fail for it, or its layout can break a
limit.

The module holds these theorems:

* the counts that cover are closed upward, in every change mode
  (`Family.ruleV0_member_of_le`), because an eligible note is worth more than the floor of the fee
  rule. For a change mode without a change output, the step of the binary search is then kept upward
  (`SearchContext.keptUpward_searchStep_of_not_hasChangeOutput`);
* no member before a member with the surplus 0 covers
  (`Family.not_ruleV0_member_of_surplus_eq_zero`). So a count whose member covers with the surplus
  0, an exact payment, is the least covering count
  (`SearchContext.isLeastCoveringCount_of_surplus_eq_zero`);
* a candidate that covers in some change mode covers in every change mode without a change output
  (`ruleV0_of_not_hasChangeOutput`);
* a binary search for a change mode without a change output that ends without an error returns
  exactly the least covering count
  (`SearchContext.familyLeastCountErr_eq_some_iff_isLeastCoveringCount`);
* for a listed change mode without a change output in which some member of a family covers, the
  first member of the family that the wallet evaluates is the member with the least covering count
  (`SearchContext.head_ascending_of_isLeastCoveringCount`). When the change mode without a change
  output is the first listed one, and that member is admissible in it and within the limits, that
  member is the result of the search within the family, with no further note
  (`SearchContext.familySearch_of_isLeastCoveringCount`).

The theorems about the searches of a family have the hypothesis that these searches end without an
error. The module does not prove that a search for a change mode without a change output adds no
error of the fee rule to those of the other searches.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## Rule V0 along a family, and in two change modes -/

namespace Family

/-- Rule V0 with a greater count. Let `ctx` have the mode fee under `rule`, and let the notes of the
family `F` be worth more than the floor of `rule`. For counts `a ≤ b` with `1 ≤ a`: if rule V0 holds
for the member with the count `a` in `m`, then it holds for the member with the count `b`. -/
theorem ruleV0_member_of_le {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode} {a b : Nat}
    (hfee : ctx.HasModeFee lctx rule) (ha : 1 ≤ a) (hab : a ≤ b)
    (h : RuleV0 ctx (F.member a).candidate m) : RuleV0 ctx (F.member b).candidate m :=
  candidate_of_le (P := fun c => RuleV0 ctx c m) (fun k hak hk hprev =>
    ruleV0_of_addInput hfee (F.addsNote_member_succ hk)
      (fun _ => F.counts_member_last_pos (by omega) (by omega))
      (Nat.le_of_lt (F.floor_lt_value_getElem hk)) hprev) hab h

/-- No member before a member with the surplus 0 has rule V0. Let `ctx` have the mode fee under
`rule`, let `1 ≤ k` and `k < c`, let `c` be at most the length of the list of `F`, and let the
surplus of the member with the count `c` in `m` be 0. Then rule V0 fails for the member with the
count `k` in `m`. The surplus is a natural number, so it is also 0 for a member for which rule V0
fails: the hypothesis does not imply rule V0 for the member with the count `c`. -/
theorem not_ruleV0_member_of_surplus_eq_zero {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode} {k c : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hk : 1 ≤ k) (hkc : k < c) (hc : c ≤ F.order.length)
    (hzero : ctx.surplus (F.member c).candidate m = 0) :
    ¬ RuleV0 ctx (F.member k).candidate m := by
  intro h
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_lt hkc
  have hv0 := ruleV0_member_of_le hfee hk (Nat.le_add_right k d) h
  have hlt := surplus_lt_of_addInput hfee (F.addsNote_member_succ (a := k + d) (by omega))
    (fun _ => F.counts_member_last_pos (by omega) (by omega)) (F.floor_lt_value_getElem _) hv0
  omega

end Family

/-- Rule V0 in a change mode without a change output. Let `ctx` have the mode fee under `rule`, and
let `m` have no change output. If rule V0 holds for `c` in some change mode `m'`, then it holds for
`c` in `m`: the mode fee of `m` is at most that of `m'`. -/
theorem ruleV0_of_not_hasChangeOutput {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {c : Candidate} {m m' : ChangeMode} (hfee : ctx.HasModeFee lctx rule)
    (hno : ¬ m.HasChangeOutput) (h : RuleV0 ctx c m') : RuleV0 ctx c m := by
  have hle := LayoutContext.modeFeeUnder_le_of_not_hasChangeOutput hno lctx rule ctx m' c.counts
  unfold RuleV0 at h ⊢
  rw [hfee.modeFee_eq] at h ⊢
  omega

namespace SearchContext

/-! ## The least covering count -/

/-- The least covering count of a family for a change mode. The arguments `sc`, `lists`, `a`, `n`,
`x` and `o` are those of `SearchContext.memberCandidate`, `m` is the change mode, and `c` is the
count. The proposition is that `c` is the least count, from 1 to the length of the list of the last
value pool, whose member covers: rule V0 holds for its candidate in `m`, in the rule context of
`a`. -/
structure IsLeastCoveringCount (sc : SearchContext) (lists : SearchLists) (a : Attempt)
    (n : NoteCounts) (x : Pool) (o : FamilyOrder) (m : ChangeMode) (c : Nat) : Prop where
  /-- The count is at least 1. -/
  one_le : 1 ≤ c
  /-- The count is at most the length of the list of the last value pool. -/
  le_length : c ≤ (lists.familyList sc.params a.locks x o).length
  /-- The member with the count covers. -/
  covers : RuleV0 (sc.attemptContext a) (sc.memberCandidate lists a n x o c) m
  /-- No member with a smaller positive count covers. -/
  not_covers : ∀ k, 1 ≤ k → k < c →
    ¬ RuleV0 (sc.attemptContext a) (sc.memberCandidate lists a n x o k) m

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {a : Attempt} {x : Pool}
  {n : NoteCounts} {o : FamilyOrder} {m : ChangeMode}

/-- The candidates of the members from the note lists are the candidates of the members of one
family of eligible notes, whose list has the length of the list of the last value pool
(`SearchLists.familyList`). Let the lists agree with the view, let `a` be an attempt of the list,
and let `x` be a source value pool of `a`. -/
theorem exists_family_memberCandidate (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (n : NoteCounts) (o : FamilyOrder) :
    ∃ F : Family (v.attemptEligible sc.params.floor a.sources a.locks a.outputs),
      F.order.length = (lists.familyList sc.params a.locks x o).length ∧
        ∀ k, sc.memberCandidate lists a n x o k = (F.member k).candidate := by
  have hq := sc.queried_of_mem_attempts ha
  have hlocks := sc.locks_mem_of_mem_attempts ha
  have hview := WalletView.searchLists_agreesWith v sc.params
  cases o with
  | byAge =>
    refine ⟨v.ageListFamily sc.params a.sources a.locks a.outputs n x hx, ?_,
      ageMember_eq_ageListFamily hagree ha hx⟩
    exact congrArg List.length ((WalletView.eligibleByAge_of_agreeOn hview hq hlocks hx).trans
      (WalletView.eligibleByAge_of_agreeOn hagree hq hlocks hx).symm)
  | byValue =>
    refine ⟨v.valueListFamily sc.params a.sources a.locks a.outputs n x hx, ?_,
      valueMember_eq_valueListFamily hagree ha hx⟩
    exact congrArg List.length ((WalletView.eligibleByValue_of_agreeOn hview hq hlocks hx).trans
      (WalletView.eligibleByValue_of_agreeOn hagree hq hlocks hx).symm)

/-- For a change mode without a change output, the step of the binary search returns `.ok true`
exactly when the member covers. Let the lists agree with the view and pass the test of the range,
let `a` be an attempt of the list, and let `x` be a source value pool of `a`. -/
theorem okTrue_searchStep_memberCandidate_iff (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) (hno : ¬ m.HasChangeOutput) (n : NoteCounts) (o : FamilyOrder)
    (k : Nat) :
    LeastCount.okTrue ((sc.memberCandidate lists a n x o k).searchStep sc.layout sc.feeRule
        (sc.attemptContext a) m) = true ↔
      RuleV0 (sc.attemptContext a) (sc.memberCandidate lists a n x o k) m := by
  obtain ⟨F, _, hF⟩ := exists_family_memberCandidate hagree ha hx n o
  rw [hF]
  exact Candidate.okTrue_searchStep_iff_ruleV0 (sc.ruleContext_hasModeFee a.kind)
    (F.sumClasses_totals_member_le_maxMoney (sc.totalValue_le_of_mem_attempts hagree hpass ha) _)
    hno

/-- For a change mode without a change output, the value `true` of the step of the binary search is
kept upward (`LeastCount.KeptUpward`), from the count 1 to every count `hi`. The hypotheses are
those of `SearchContext.okTrue_searchStep_memberCandidate_iff`. -/
theorem keptUpward_searchStep_of_not_hasChangeOutput (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) (hno : ¬ m.HasChangeOutput) (n : NoteCounts) (o : FamilyOrder)
    (hi : Nat) :
    LeastCount.KeptUpward (fun k => LeastCount.okTrue
      ((sc.memberCandidate lists a n x o k).searchStep sc.layout sc.feeRule
        (sc.attemptContext a) m)) 1 hi := by
  intro k _ hk hp
  have hstep := okTrue_searchStep_memberCandidate_iff hagree hpass ha hx hno n o
  obtain ⟨F, _, hF⟩ := exists_family_memberCandidate hagree ha hx n o
  have hp := (hstep k).mp hp
  refine (hstep (k + 1)).mpr ?_
  rw [hF] at hp ⊢
  exact Family.ruleV0_member_of_le (sc.ruleContext_hasModeFee a.kind) hk (Nat.le_succ k) hp

/-- The result of a binary search for a change mode without a change output. Let the lists agree
with the view and pass the test of the range, let `a` be an attempt of the list, let `x` be a source
value pool of `a`, let `m` have no change output, and let the binary search with errors return
`.ok r`. Then `r` is `some c` exactly when `c` is the least covering count. -/
theorem familyLeastCountErr_eq_some_iff_isLeastCoveringCount
    (hagree : lists.AgreesWith v sc.params) (hpass : sc.passesRange lists = true)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) (hno : ¬ m.HasChangeOutput)
    {r : Option Nat}
    (h : lists.familyLeastCountErr sc.params a.sources a.locks a.outputs n x o sc.layout sc.feeRule
      (sc.attemptContext a) m = .ok r) (c : Nat) :
    r = some c ↔ sc.IsLeastCoveringCount lists a n x o m c := by
  have hstep := okTrue_searchStep_memberCandidate_iff hagree hpass ha hx hno n o
  rw [SearchLists.familyLeastCountErr_eq] at h
  have hok := (LeastCount.leastErr_isOk_iff _ _ _).mp (by rw [h]; rfl)
  rw [LeastCount.leastErr_eq_ok_of_isOk hok] at h
  rw [← Except.ok.inj h, LeastCount.least_eq_some_iff
    (keptUpward_searchStep_of_not_hasChangeOutput hagree hpass ha hx hno n o _), hstep]
  constructor
  · intro ⟨h1, h2, h3, h4⟩
    exact ⟨h1, h2, h3, fun k hk hkc hv0 =>
      Bool.false_ne_true ((h4 k hk hkc).symm.trans ((hstep k).mpr hv0))⟩
  · intro hc
    exact ⟨hc.one_le, hc.le_length, hc.covers, fun k hk hkc =>
      Bool.eq_false_iff.mpr fun ht => hc.not_covers k hk hkc ((hstep k).mp ht)⟩

/-- An exact payment has the least covering count. Let the lists agree with the view, let `a` be an
attempt of the list, let `x` be a source value pool of `a`, and let `c` be a count from 1 to the
length of the list of the last value pool. If rule V0 holds for the member with the count `c` in
`m`, and its surplus is 0, then `c` is the least covering count for `m`. -/
theorem isLeastCoveringCount_of_surplus_eq_zero (hagree : lists.AgreesWith v sc.params)
    (ha : a ∈ sc.attempts lists) (hx : a.sources x = true) {c : Nat} (hc : 1 ≤ c)
    (hhi : c ≤ (lists.familyList sc.params a.locks x o).length)
    (hv0 : RuleV0 (sc.attemptContext a) (sc.memberCandidate lists a n x o c) m)
    (hzero : (sc.attemptContext a).surplus (sc.memberCandidate lists a n x o c) m = 0) :
    sc.IsLeastCoveringCount lists a n x o m c := by
  refine ⟨hc, hhi, hv0, fun k hk hkc => ?_⟩
  obtain ⟨F, hlen, hF⟩ := exists_family_memberCandidate hagree ha hx n o
  rw [hF] at hzero ⊢
  exact Family.not_ruleV0_member_of_surplus_eq_zero (sc.ruleContext_hasModeFee a.kind) hk hkc
    (hlen ▸ hhi) hzero

/-! ## The first member that the wallet evaluates -/

/-- The wallet evaluates the member with the least covering count first. Let the lists agree with
the view and pass the test of the range, let `a` be an attempt of the list, and let `x` be a source
value pool of `a`. Let `m` be a listed change mode without a change output, let the searches for the
least counts of the family return `results`, and let `c` be the least covering count for `m`. Then
`c` is the first of the counts in increasing order. Every other searched change mode has a least
count of at least `c`, or none: a member that is sufficient in it, or that covers in it, covers in
`m`. -/
theorem head_ascending_of_isLeastCoveringCount (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) (hno : ¬ m.HasChangeOutput)
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary) {results : List (Option Nat)}
    (h : sc.familyLeastCounts lists a n x o = .ok results) {c : Nat}
    (hc : sc.IsLeastCoveringCount lists a n x o m c) :
    ∃ post, LeastCount.ascending (lists.familyList sc.params a.locks x o).length results =
      c :: post := by
  have hfee := sc.ruleContext_hasModeFee a.kind
  have hsearch : m ∈ sc.searchedModes a := (mem_searchedModes_iff ..).mpr ⟨hm, .inl hno⟩
  obtain ⟨r, _, hr⟩ := exists_mem_of_familyLeastCounts_eq_ok h hsearch
  have hrc := (familyLeastCountErr_eq_some_iff_isLeastCoveringCount hagree hpass ha hx hno hr c).mpr
    hc
  have hmem := (mem_ascending_familyLeastCounts_iff h c).mpr ⟨m, hsearch, by rw [hr, hrc]⟩
  have hge : ∀ k ∈ LeastCount.ascending (lists.familyList sc.params a.locks x o).length results,
      c ≤ k := by
    intro k hk
    apply Nat.le_of_not_lt
    intro hlt
    obtain ⟨m', hm', hk'⟩ := (mem_ascending_familyLeastCounts_iff h k).mp hk
    obtain ⟨hk1, _⟩ := SearchLists.familyLeastCountErr_sound hk'
    refine hc.not_covers k hk1 hlt ?_
    by_cases hchange : m'.HasChangeOutput
    · rw [SearchLists.familyLeastCountErr_eq] at hk'
      obtain ⟨_, _, hok⟩ := LeastCount.leastErr_sound hk'
      rw [Candidate.okTrue_searchStep _ _ _ _ hchange, Candidate.probe_eq_true_iff hfee] at hok
      exact ruleV0_of_not_hasChangeOutput hfee hno hok.admissible.v0
    · exact ruleV0_of_not_hasChangeOutput hfee hno
        ((familyLeastCountErr_eq_some_iff_isLeastCoveringCount hagree hpass ha hx hchange hk'
          k).mp rfl).covers
  have hpair := LeastCount.pairwise_ascending
    (lists.familyList sc.params a.locks x o).length results
  cases hl : LeastCount.ascending (lists.familyList sc.params a.locks x o).length results with
  | nil =>
    rw [hl] at hmem
    exact absurd hmem List.not_mem_nil
  | cons k post =>
    rw [hl] at hmem hge hpair
    rcases List.mem_cons.mp hmem with rfl | hpost
    · exact ⟨post, rfl⟩
    · have h1 := hge k List.mem_cons_self
      have h2 := (List.pairwise_cons.mp hpair).1 c hpost
      omega

/-- The member with the least covering count is the result, with no further note. Under the
hypotheses of `SearchContext.head_ascending_of_isLeastCoveringCount`, let `m` be the first change
mode that the change strategy lists for `a`. Let the member with the least covering count `c` be
admissible in `m`, and let it pass the limit test in `m`. Then the search within the family returns
the notes of that member in `m`, with a balance, for all records before the family. -/
theorem familySearch_of_isLeastCoveringCount (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (ha : a ∈ sc.attempts lists)
    (hx : a.sources x = true) (hno : ¬ m.HasChangeOutput) {rest : List ChangeMode}
    (hmodes : sc.listedModes a.kind a.sourceSummary = m :: rest) {results : List (Option Nat)}
    (h : sc.familyLeastCounts lists a n x o = .ok results) {c : Nat}
    (hc : sc.IsLeastCoveringCount lists a n x o m c)
    (hadm : Admissible (sc.attemptContext a) (sc.memberCandidate lists a n x o c) m)
    (hlim : sc.PassesLimitTest a (sc.memberCandidate lists a n x o c) m)
    (records : Records SurplusRecord) :
    ∃ b, (sc.familySearch lists a n x o records).outcome =
      .result (lists.memberNotes sc.params a.sources a.locks n x o c) m b := by
  obtain ⟨post, hasc⟩ := head_ascending_of_isLeastCoveringCount hagree hpass ha hx hno
    (hmodes ▸ List.mem_cons_self) h hc
  obtain ⟨b, hb⟩ :=
    (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) _ m).mpr hadm
  have hev : (sc.evaluate a (sc.memberCandidate lists a n x o c) records).outcome = .passes m b :=
    (evaluateFrom_outcome_eq_passes_iff ..).mpr
      ⟨[], rest, hmodes, fun _ h => absurd h List.not_mem_nil, hlim, hb⟩
  exact ⟨b, by
    rw [familySearch_of_ok h, familyCandidates, hasc, List.map_cons,
      runCandidates_cons_of_passes hev]⟩

end SearchContext

end InputSelection
