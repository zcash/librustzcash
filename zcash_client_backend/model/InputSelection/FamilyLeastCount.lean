import InputSelection.Family

/-!
# The least sufficient count of a family

This module holds the least sufficient count of a family of candidates (module
`InputSelection.Family`) and these theorems:

* the least sufficient count of a family by the binary search `LeastCount.least`
  (`Family.leastCount`): in a lower-bound mode, the function returns `none` exactly when no
  member of the range is sufficient (`Family.leastCount_eq_none_iff`), and a returned count is
  sufficient and no smaller count of the range is (`Family.leastCount_sound`,
  `Family.not_sufficient_of_lt_leastCount`);
* two families with the same members on a range have the same least sufficient count and the
  same evaluations there (`Family.leastCount_eq_of_member_eq`, `Family.probes_eq_of_member_eq`);
* the least sufficient count is within the limits whenever some member of the range is
  sufficient and within the limits (`Family.leastCount_of_sufficient_withinLimits`), and no
  member is both when the member with the least sufficient count is not within the limits
  (`Family.not_withinLimits_of_leastCount`);
* for the family of the most valuable notes (`MostValuableArrangement.family`), the least
  sufficient count is within the limits whenever a witness exists
  (`MostValuableArrangement.leastCount_family`,
  `MostValuableArrangement.leastCount_family_cap`). The witness is a selection of the same
  eligible notes that is sufficient in the same change mode and within the limits there, with
  the earlier counts of the family, a count from 1 to `hi` in the last value pool, and the count
  0 in every other value pool. A selection with a greater count in the last value pool is no
  witness: the search over `1 … hi` can then return `none`.

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace Family

variable {floor : Nat} {e : EligibleNotes floor}

/-! ## The least sufficient count of a family -/

/-- The least sufficient count of a family. The argument `F` is the family, `lctx` is the layout
context, `rule` is the fee rule, `ctx` is the context of the rules, `m` is the change mode, and
`hi` is the greatest count of the range. The result is
`LeastCount.least (F.probe lctx rule ctx m) 1 hi`: the binary search for a count from 1 to `hi`
whose member passes the probe. In the wallet, `hi` is the lesser of the cap of the last value
pool and the number of its eligible notes. The wallet ends its search with the error of the fee
rule when a probe returns that error; this function has no error, and a probe with an error has
the value `false`. -/
def leastCount (F : Family e) (lctx : LayoutContext) (rule : FeeRule) (ctx : RuleContext)
    (m : ChangeMode) (hi : Nat) : Option Nat :=
  LeastCount.least (F.probe lctx rule ctx m) 1 hi

/-- Two families with the same members on a range have the same least sufficient count there.
Let the families `F` and `G` have the same member for every count `a` with `1 ≤ a ≤ hi`. Then
`G.leastCount lctx rule ctx m hi = F.leastCount lctx rule ctx m hi`. -/
theorem leastCount_eq_of_member_eq {F G : Family e} {hi : Nat}
    (h : ∀ a, 1 ≤ a → a ≤ hi → G.member a = F.member a) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    G.leastCount lctx rule ctx m hi = F.leastCount lctx rule ctx m hi :=
  LeastCount.least_congr fun a ha hahi => probe_eq_of_member_eq (h a ha hahi) lctx rule ctx m

/-- Two families with the same members on a range have the same evaluations there. Let the
families `F` and `G` have the same member for every count `a` with `1 ≤ a ≤ hi`. Then the binary
searches of `G.leastCount lctx rule ctx m hi` and `F.leastCount lctx rule ctx m hi` evaluate the
probe at the same counts, in the same order. -/
theorem probes_eq_of_member_eq {F G : Family e} {hi : Nat}
    (h : ∀ a, 1 ≤ a → a ≤ hi → G.member a = F.member a) (lctx : LayoutContext) (rule : FeeRule)
    (ctx : RuleContext) (m : ChangeMode) :
    LeastCount.probes (G.probe lctx rule ctx m) 1 hi =
      LeastCount.probes (F.probe lctx rule ctx m) 1 hi :=
  LeastCount.probes_congr fun a ha hahi => probe_eq_of_member_eq (h a ha hahi) lctx rule ctx m

/-- The probe is kept upward on every range from 1, in a lower-bound mode. Let `ctx` have the mode
fee under `rule`, and let the eligible notes be over the floor of `rule`. Let the eligible notes and
the transparent outputs that every candidate of the attempt spends be worth at most `MAX_MONEY` in
all, and let `m` be a lower-bound mode for the member with the count 1. Then
`F.probe lctx rule ctx m` is kept upward on `1 … hi`. -/
theorem keptUpward_probe {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m) (hi : Nat) :
    LeastCount.KeptUpward (F.probe lctx rule ctx m) 1 hi := by
  intro k _ hk hp
  rw [probe_eq_true_iff hfee] at hp ⊢
  exact sufficient_member_of_le hfee hrange
    ((F.lowerBoundMode_member_iff (Nat.le_refl 1) hk ctx m).mp hlb) hk (Nat.le_succ k) hp

/-- Soundness. Let `ctx` have the mode fee under `rule`. A count `a` that
`F.leastCount lctx rule ctx m hi` returns satisfies `1 ≤ a ≤ hi`, and the member with the count
`a` is sufficient in `m`. -/
theorem leastCount_sound {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {F : Family e} {m : ChangeMode} {hi a : Nat} (hfee : ctx.HasModeFee lctx rule)
    (h : F.leastCount lctx rule ctx m hi = some a) :
    1 ≤ a ∧ a ≤ hi ∧ Sufficient ctx (F.member a).candidate m := by
  obtain ⟨hlo, hhi, hp⟩ := LeastCount.least_sound h
  exact ⟨hlo, hhi, (probe_eq_true_iff hfee F m a).mp hp⟩

/-- No count. Let `ctx` have the mode fee under `rule`, and let the eligible notes be over the floor
of `rule`. Let the eligible notes and the transparent outputs that every candidate of the attempt
spends be worth at most `MAX_MONEY` in all, and let `m` be a lower-bound mode for the member with
the count 1. Then `F.leastCount lctx rule ctx m hi` returns `none` exactly when no member with a
count from 1 to `hi` is sufficient in `m`. -/
theorem leastCount_eq_none_iff {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m) (hi : Nat) :
    F.leastCount lctx rule ctx m hi = none ↔
      ∀ a, 1 ≤ a → a ≤ hi → ¬ Sufficient ctx (F.member a).candidate m := by
  unfold leastCount
  rw [LeastCount.least_eq_none_iff (keptUpward_probe hfee hrange hlb hi)]
  constructor
  · intro h a ha hahi hsuff
    have hp := h a ha hahi
    rw [(probe_eq_true_iff hfee F m a).mpr hsuff] at hp
    exact Bool.noConfusion hp
  · intro h a ha hahi
    cases hp : F.probe lctx rule ctx m a with
    | false => rfl
    | true => exact absurd ((probe_eq_true_iff hfee F m a).mp hp) (h a ha hahi)

/-- Minimality. Under the hypotheses of `Family.leastCount_eq_none_iff`, if
`F.leastCount lctx rule ctx m hi` returns `a`, then no member with a count `k` with `1 ≤ k < a`
is sufficient in `m`. -/
theorem not_sufficient_of_lt_leastCount {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {e : EligibleNotes rule.floor} {F : Family e} {m : ChangeMode}
    {hi a k : Nat} (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m)
    (h : F.leastCount lctx rule ctx m hi = some a) (hk : 1 ≤ k) (hka : k < a) :
    ¬ Sufficient ctx (F.member k).candidate m := by
  intro hsuff
  have hp := LeastCount.eq_false_of_lt_least (keptUpward_probe hfee hrange hlb hi) h hk hka
  rw [(probe_eq_true_iff hfee F m k).mpr hsuff] at hp
  exact Bool.noConfusion hp

/-! ## The least sufficient count and the limits -/

/-- The least sufficient count is within the limits.

Hypotheses: `ctx` has the mode fee under `rule`, and the eligible notes are over the floor of
`rule`. The eligible notes and the transparent outputs that every candidate of the attempt spends
are worth at most `MAX_MONEY` in all. The size estimate of `lctx` satisfies `EstimateMonotone`. The
member with a count `b` with `1 ≤ b ≤ hi` is sufficient in `m`, its layout in `m` is within the
limits, and `m` is a lower-bound mode for it.

Conclusion: `F.leastCount lctx rule ctx m hi` returns a count `a` with `a ≤ b`. The member with
the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem leastCount_of_sufficient_withinLimits {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {limits : Limits} {e : EligibleNotes rule.floor} {F : Family e}
    {m : ChangeMode} {b hi : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hrange : e.totalValue ≤ MAX_MONEY) (hmono : lctx.EstimateMonotone) (hb : 1 ≤ b)
    (hbhi : b ≤ hi) (hlb : LowerBoundMode ctx (F.member b).candidate m)
    (hsuff : Sufficient ctx (F.member b).candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m (F.member b).candidate.counts)) :
    ∃ a, F.leastCount lctx rule ctx m hi = some a ∧ a ≤ b ∧
      Sufficient ctx (F.member a).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m (F.member a).candidate.counts) := by
  have hlb1 := (F.lowerBoundMode_member_iff (Nat.le_refl 1) hb ctx m).mpr hlb
  have hup := keptUpward_probe hfee hrange hlb1 hi
  obtain ⟨a, ha, hab⟩ :=
    LeastCount.least_le_of_true hup hb hbhi ((probe_eq_true_iff hfee F m b).mpr hsuff)
  obtain ⟨_, _, hsuffa⟩ := leastCount_sound hfee ha
  exact ⟨a, ha, hab, hsuffa, withinLimits_member_of_le hmono hab hwithin⟩

/-- No member is sufficient and within the limits when the member with the least sufficient
count is not within the limits. Under the hypotheses of `Family.leastCount_eq_none_iff`, and
with a size estimate of `lctx` that satisfies `EstimateMonotone`, let
`F.leastCount lctx rule ctx m hi` return `a`, and let the layout of the member with the count
`a` in `m` not be within the limits. Then, for every count `b` with `1 ≤ b`, the member with the
count `b` is not sufficient in `m`, or its layout in `m` is not within the limits. -/
theorem not_withinLimits_of_leastCount {ctx : RuleContext} {lctx : LayoutContext}
    {rule : FeeRule} {limits : Limits} {e : EligibleNotes rule.floor} {F : Family e}
    {m : ChangeMode} {hi a : Nat} (hfee : ctx.HasModeFee lctx rule)
    (hrange : e.totalValue ≤ MAX_MONEY) (hmono : lctx.EstimateMonotone)
    (hlb : LowerBoundMode ctx (F.member 1).candidate m)
    (h : F.leastCount lctx rule ctx m hi = some a)
    (hbreak : ¬ limits.WithinLimits lctx (lctx.layout ctx m (F.member a).candidate.counts))
    (b : Nat) (hb : 1 ≤ b) (hsuff : Sufficient ctx (F.member b).candidate m) :
    ¬ limits.WithinLimits lctx (lctx.layout ctx m (F.member b).candidate.counts) := by
  intro hwithin
  cases Nat.lt_or_ge b a with
  | inl hlt => exact not_sufficient_of_lt_leastCount hfee hrange hlb h hb hlt hsuff
  | inr hge => exact hbreak (withinLimits_member_of_le hmono hge hwithin)

end Family

/-! ## The family of the most valuable notes -/

namespace MostValuableArrangement

variable {floor : Nat} {e : EligibleNotes floor}

/-- The family of the most valuable notes. The argument `A` is an arrangement of the eligible
notes ordered most valuable first, `n` is the note counts of the earlier value pools, and `x`
is the last value pool. The family holds the most valuable notes for `n` (`A.mostValuable n`) as
the notes of the earlier value pools, and the list `A.notes x` of every eligible note of `x`,
most valuable first. The value `n x` is not part of any member. The member with the count `b`
has the candidate of the most valuable notes for `Pool.update n x b`
(`MostValuableArrangement.member_family_candidate`). -/
def family (A : MostValuableArrangement e) (n : NoteCounts) (x : Pool) : Family e :=
  { earlier := A.mostValuable n
    last := x
    order := A.notes x
    distinctPositions := Note.DistinctPositions.perm (A.perm x).symm (e.distinctPositions x)
    mem_eligible := fun _ h => (A.perm x).mem_iff.mp h }

/-- The member of the family of the most valuable notes with the count `b` holds the most
valuable notes for the note counts `Pool.update n x b`. -/
theorem member_family_notes (A : MostValuableArrangement e) (n : NoteCounts) (x : Pool)
    (b : Nat) : ((A.family n x).member b).notes = (A.mostValuable (Pool.update n x b)).notes := by
  funext y
  by_cases hy : y = x
  · rw [hy]
    show Pool.update (A.mostValuable n).notes x ((A.notes x).take b) x =
      (A.notes x).take (Pool.update n x b x)
    rw [Pool.update_self, Pool.update_self]
  · show Pool.update (A.mostValuable n).notes x ((A.notes x).take b) y =
      (A.notes y).take (Pool.update n x b y)
    rw [Pool.update_of_ne hy, Pool.update_of_ne hy]
    rfl

/-- The member of the family of the most valuable notes with the count `b` has the candidate of
the most valuable notes for the note counts `Pool.update n x b`. -/
theorem member_family_candidate (A : MostValuableArrangement e) (n : NoteCounts) (x : Pool)
    (b : Nat) :
    ((A.family n x).member b).candidate = (A.mostValuable (Pool.update n x b)).candidate := by
  unfold Selection.candidate
  rw [member_family_notes]

/-- The least count of the family of the most valuable notes is within the limits.

Hypotheses: `ctx` has the mode fee under `rule`, and the eligible notes are over the floor of
`rule`. The eligible notes and the transparent outputs that every candidate of the attempt spends
are worth at most `MAX_MONEY` in all. The size estimate of `lctx` satisfies `EstimateMonotone`. The
witness `s` is a selection of the same eligible notes with the note counts `Pool.update n x b` and
`1 ≤ b ≤ hi`: the count `n y` in every value pool `y` other than `x`, and `b` in `x`. Its candidate
is sufficient in `m`, `m` is a lower-bound mode for it, and its layout in `m` is within the limits.

Conclusion: `(A.family n x).leastCount lctx rule ctx m hi` returns a count `a` with `a ≤ b`. The
member with the count `a` is sufficient in `m`, and its layout in `m` is within the limits. -/
theorem leastCount_family {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {limits : Limits} {e : EligibleNotes rule.floor} {A : MostValuableArrangement e}
    {m : ChangeMode} {s : Selection e} {n : NoteCounts} {x : Pool} {b hi : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hmono : lctx.EstimateMonotone) (hcounts : NoteCounts.ofNotes s.notes = Pool.update n x b)
    (hb : 1 ≤ b) (hbhi : b ≤ hi) (hlb : LowerBoundMode ctx s.candidate m)
    (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, (A.family n x).leastCount lctx rule ctx m hi = some a ∧ a ≤ b ∧
      Sufficient ctx ((A.family n x).member a).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m ((A.family n x).member a).candidate.counts) := by
  obtain ⟨hsuffmv, hiff⟩ := A.dominance hrange hlb hsuff limits lctx
  have hmember : ((A.family n x).member b).candidate =
      (A.mostValuable (NoteCounts.ofNotes s.notes)).candidate := by
    rw [member_family_candidate, hcounts]
  have hmvcounts :
      (A.mostValuable (NoteCounts.ofNotes s.notes)).candidate.counts = s.candidate.counts :=
    A.counts_mostValuable_candidate_counts s
  have hlbb : LowerBoundMode ctx ((A.family n x).member b).candidate m := by
    rw [hmember]
    exact (lowerBoundMode_iff_of_counts_eq hmvcounts ctx m).mpr hlb
  have hsuffb : Sufficient ctx ((A.family n x).member b).candidate m := by
    rw [hmember]
    exact hsuffmv
  have hwithinb :
      limits.WithinLimits lctx (lctx.layout ctx m ((A.family n x).member b).candidate.counts) := by
    rw [hmember]
    exact hiff.mpr hwithin
  exact Family.leastCount_of_sufficient_withinLimits hfee hrange hmono hb hbhi hlbb hsuffb hwithinb

/-- The least count of the family of the most valuable notes is within the limits, for the range
of the wallet: the counts from 1 to the lesser of the cap of `x` and the number of eligible
notes of `x`.

Hypotheses: those of `MostValuableArrangement.leastCount_family` without the bound `b ≤ hi`, and
with a size estimate of `lctx` that has the three properties of `LayoutContext.ValidEstimate`.
The bound on `b` follows: `b` is at most the cap of `x`, because the layout of `s` is within the
limits (`Limits.counts_le_cap`), and at most the number of eligible notes of `x`, because `s` is
a selection of them.

Conclusion: the conclusion of `MostValuableArrangement.leastCount_family` for
`hi = min (limits.cap lctx ctx.closures x) (e.notes x).length`. -/
theorem leastCount_family_cap {ctx : RuleContext} {lctx : LayoutContext} {rule : FeeRule}
    {limits : Limits} {e : EligibleNotes rule.floor} {A : MostValuableArrangement e}
    {m : ChangeMode} {s : Selection e} {n : NoteCounts} {x : Pool} {b : Nat}
    (hfee : ctx.HasModeFee lctx rule) (hrange : e.totalValue ≤ MAX_MONEY)
    (hvalid : lctx.ValidEstimate) (hcounts : NoteCounts.ofNotes s.notes = Pool.update n x b)
    (hb : 1 ≤ b) (hlb : LowerBoundMode ctx s.candidate m) (hsuff : Sufficient ctx s.candidate m)
    (hwithin : limits.WithinLimits lctx (lctx.layout ctx m s.candidate.counts)) :
    ∃ a, (A.family n x).leastCount lctx rule ctx m
          (min (limits.cap lctx ctx.closures x) (e.notes x).length) = some a ∧ a ≤ b ∧
      Sufficient ctx ((A.family n x).member a).candidate m ∧
      limits.WithinLimits lctx (lctx.layout ctx m ((A.family n x).member a).candidate.counts) := by
  have hbx : s.candidate.counts (.notes x) = b := by
    show NoteCounts.ofNotes s.notes x = b
    rw [hcounts, Pool.update_self]
  have hcap := Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hwithin
  have hlen := s.counts_le x
  rw [hbx] at hcap hlen
  exact leastCount_family hfee hrange hvalid.monotone hcounts hb (Nat.le_min.mpr ⟨hcap, hlen⟩)
    hlb hsuff hwithin

end MostValuableArrangement

end InputSelection
