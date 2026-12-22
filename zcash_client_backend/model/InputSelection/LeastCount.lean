/-!
# The least count that satisfies a predicate, by a binary search

This module defines a binary search over a range of natural numbers. The arguments of
`LeastCount.least p lo hi` are a predicate `p : Nat → Bool` and the range `lo … hi`. The
function returns a count of the range at which `p` holds, or `none`. The definitions of this
module have no reference to notes or candidates.

The search is `LeastCount.search`, a recursion that returns `Option Nat`. Its twin
`LeastCount.run` follows the same recursion and also records the counts at which it evaluates
the predicate; the two have the same result (`LeastCount.search_eq_run_result`).

The module holds two layers of correctness:

* for every predicate, a count that `LeastCount.least` returns is in the range and satisfies
  the predicate (`LeastCount.least_sound`);
* for a predicate that is kept upward on the range (`LeastCount.KeptUpward`),
  `LeastCount.least` returns `none` exactly when no count of the range satisfies the predicate
  (`LeastCount.least_eq_none_iff`). A count that `LeastCount.least` returns is then the least
  count of the range that satisfies the predicate (`LeastCount.eq_false_of_lt_least`,
  `LeastCount.least_eq_some_iff`).

Two predicates that agree on every count of the range have the same result and the same
evaluations (`LeastCount.least_congr`, `LeastCount.probes_congr`).

A run of the search evaluates the predicate at the counts of `LeastCount.probes`. Their number
is at most `k` when the range has fewer than `2 ^ k` counts (`LeastCount.length_probes_le`).
So their number is at most the binary logarithm of the number of counts, rounded down, plus 1
(`LeastCount.length_probes_le_log2`). For a range of at most 300 counts, their number is at
most 9 (`LeastCount.length_probes_le_nine`).

The definitions of the search and of the run use structural recursion on a fuel argument. The
fuel is the number of counts of the range. After each evaluation of the predicate, the part of
the range that the search still considers has at most half as many counts as before, so the
fuel is at least the number of evaluations. The kernel unfolds one level of the recursion for
each evaluation, so `decide` can evaluate `LeastCount.least` on a range of a few hundred counts.
-/

namespace InputSelection

namespace LeastCount

/-! ## The search with its evaluations -/

/-- The value of a run of the binary search: the count that the run returns, and the counts at
which the run evaluated the predicate. -/
structure Run where
  /-- The count that the run returns, or `none`. -/
  result : Option Nat
  /-- The counts at which the run evaluated the predicate, in the order of the evaluations. -/
  probes : List Nat
  deriving DecidableEq, Repr

/-- The run `r` with one more evaluation before its other evaluations. The argument `r` is the
run, and `k` is the count of the evaluation. The result has the result of `r`, and the
evaluations `k :: r.probes`. -/
def Run.addProbe (r : Run) (k : Nat) : Run :=
  { result := r.result, probes := k :: r.probes }

/-- A run of the binary search over the counts from `lo` to `hi - 1`. The argument `p` is the
predicate, `fuel` is the greatest number of evaluations of `p`, `lo` is the least count that the
run still considers, and `hi` is one more than the greatest count that the run still considers.
The argument `found` is the last count at which the run evaluated `p` with the value `true`, or
`none` when there is no such count.

When `lo < hi` and `fuel` is positive, the run evaluates `p` at the middle count
`(lo + hi) / 2`. If `p` holds there, the run goes on with the counts below the middle count, and
with the middle count as `found`. Otherwise the run goes on with the counts above the middle
count. When `hi ≤ lo` or `fuel` is 0, the result is `found`. -/
def run (p : Nat → Bool) : (fuel lo hi : Nat) → (found : Option Nat) → Run
  | 0, _, _, found => { result := found, probes := [] }
  | fuel + 1, lo, hi, found =>
    if lo < hi then
      if p ((lo + hi) / 2) then
        (run p fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))).addProbe ((lo + hi) / 2)
      else
        (run p fuel ((lo + hi) / 2 + 1) hi found).addProbe ((lo + hi) / 2)
    else
      { result := found, probes := [] }

/-- With no fuel, the run has the result `found` and no evaluation. -/
theorem run_zero (p : Nat → Bool) (lo hi : Nat) (found : Option Nat) :
    run p 0 lo hi found = { result := found, probes := [] } :=
  rfl

/-- When `hi ≤ lo`, the run has the result `found` and no evaluation. -/
theorem run_succ_of_le {p : Nat → Bool} {lo hi : Nat} (h : hi ≤ lo) (fuel : Nat)
    (found : Option Nat) : run p (fuel + 1) lo hi found = { result := found, probes := [] } := by
  rw [run, ite_eq_right (Nat.not_lt.mpr h)]

/-- When `lo < hi` and `p` holds at the middle count, the run goes on below the middle count,
with the middle count as `found`. -/
theorem run_succ_of_lt_of_true {p : Nat → Bool} {lo hi : Nat} (h : lo < hi)
    (hp : p ((lo + hi) / 2) = true) (fuel : Nat) (found : Option Nat) :
    run p (fuel + 1) lo hi found =
      (run p fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))).addProbe ((lo + hi) / 2) := by
  rw [run, ite_eq_left h, ite_eq_left hp]

/-- When `lo < hi` and `p` does not hold at the middle count, the run goes on above the middle
count. -/
theorem run_succ_of_lt_of_false {p : Nat → Bool} {lo hi : Nat} (h : lo < hi)
    (hp : p ((lo + hi) / 2) = false) (fuel : Nat) (found : Option Nat) :
    run p (fuel + 1) lo hi found =
      (run p fuel ((lo + hi) / 2 + 1) hi found).addProbe ((lo + hi) / 2) := by
  rw [run, ite_eq_left h, ite_eq_right (Bool.ne_true_of_eq_false hp)]

/-- The binary search over the counts from `lo` to `hi - 1`, without the record of its
evaluations. The arguments are those of `LeastCount.run`: `p` is the predicate, `fuel` is the
greatest number of evaluations of `p`, `lo` is the least count that the search still considers,
`hi` is one more than the greatest count that the search still considers, and `found` is the
last count at which the search evaluated `p` with the value `true`, or `none`. The result is
the result of `LeastCount.run p fuel lo hi found` (`LeastCount.search_eq_run_result`). -/
def search (p : Nat → Bool) : (fuel lo hi : Nat) → (found : Option Nat) → Option Nat
  | 0, _, _, found => found
  | fuel + 1, lo, hi, found =>
    if lo < hi then
      if p ((lo + hi) / 2) then
        search p fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))
      else
        search p fuel ((lo + hi) / 2 + 1) hi found
    else
      found

/-- The search and the run with its evaluations have the same result:
`search p fuel lo hi found = (run p fuel lo hi found).result`. -/
theorem search_eq_run_result (p : Nat → Bool) :
    ∀ (fuel lo hi : Nat) (found : Option Nat),
      search p fuel lo hi found = (run p fuel lo hi found).result := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found
    rfl
  | succ fuel ih =>
    intro lo hi found
    by_cases h : lo < hi
    · cases hp : p ((lo + hi) / 2) with
      | true =>
        rw [search, ite_eq_left h, ite_eq_left hp, run_succ_of_lt_of_true h hp]
        exact ih lo ((lo + hi) / 2) (some ((lo + hi) / 2))
      | false =>
        rw [search, ite_eq_left h, ite_eq_right (Bool.ne_true_of_eq_false hp),
          run_succ_of_lt_of_false h hp]
        exact ih ((lo + hi) / 2 + 1) hi found
    · rw [search, ite_eq_right h, run_succ_of_le (Nat.not_lt.mp h)]

/-- Two predicates that agree on the counts from `lo` to `hi - 1` have the same run: the same
result and the same evaluations. -/
theorem run_congr {p q : Nat → Bool} :
    ∀ (fuel lo hi : Nat) (found : Option Nat), (∀ k, lo ≤ k → k < hi → p k = q k) →
      run p fuel lo hi found = run q fuel lo hi found := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found _
    rfl
  | succ fuel ih =>
    intro lo hi found hpq
    by_cases h : lo < hi
    · have hmid := hpq ((lo + hi) / 2) (by omega) (by omega)
      cases hp : p ((lo + hi) / 2) with
      | true =>
        have hq : q ((lo + hi) / 2) = true := by rw [← hmid, hp]
        rw [run_succ_of_lt_of_true h hp, run_succ_of_lt_of_true h hq,
          ih lo ((lo + hi) / 2) (some ((lo + hi) / 2)) (fun k hlo hhi => hpq k hlo (by omega))]
      | false =>
        have hq : q ((lo + hi) / 2) = false := by rw [← hmid, hp]
        rw [run_succ_of_lt_of_false h hp, run_succ_of_lt_of_false h hq,
          ih ((lo + hi) / 2 + 1) hi found (fun k hlo hhi => hpq k (by omega) hhi)]
    · rw [run_succ_of_le (Nat.not_lt.mp h), run_succ_of_le (Nat.not_lt.mp h)]

/-- The result of a run is `found`, or a count `k` with `lo ≤ k < hi` at which `p` holds. -/
theorem run_result (p : Nat → Bool) :
    ∀ (fuel lo hi : Nat) (found : Option Nat),
      (run p fuel lo hi found).result = found ∨
        ∃ k, (run p fuel lo hi found).result = some k ∧ p k = true ∧ lo ≤ k ∧ k < hi := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found
    exact Or.inl rfl
  | succ fuel ih =>
    intro lo hi found
    by_cases h : lo < hi
    · cases hp : p ((lo + hi) / 2) with
      | true =>
        rw [run_succ_of_lt_of_true h hp]
        cases ih lo ((lo + hi) / 2) (some ((lo + hi) / 2)) with
        | inl heq =>
          refine Or.inr ⟨(lo + hi) / 2, heq, hp, ?_, ?_⟩ <;> omega
        | inr hex =>
          obtain ⟨k, hk, hpk, hlo, hhi⟩ := hex
          refine Or.inr ⟨k, hk, hpk, hlo, ?_⟩
          omega
      | false =>
        rw [run_succ_of_lt_of_false h hp]
        cases ih ((lo + hi) / 2 + 1) hi found with
        | inl heq => exact Or.inl heq
        | inr hex =>
          obtain ⟨k, hk, hpk, hlo, hhi⟩ := hex
          refine Or.inr ⟨k, hk, hpk, ?_, hhi⟩
          omega
    · rw [run_succ_of_le (Nat.not_lt.mp h)]
      exact Or.inl rfl

/-- The result of a run, for a predicate kept upward on the counts from `L` to `H - 1`.

Hypotheses: for all counts `j ≤ k` with `L ≤ j` and `k < H`, if `p j` holds, then `p k` holds.
The fuel is at least `hi - lo`, and `lo ≤ hi ≤ H`. The predicate fails at every count from `L`
to `lo - 1`. For every count `k` with `hi ≤ k < H` at which `p` holds, `found` is a count of at
most `k`.

Conclusion: for every count `k` with `L ≤ k < H` at which `p` holds, the result of the run is a
count of at most `k`. -/
theorem run_result_le {p : Nat → Bool} {L H : Nat}
    (hmono : ∀ j k, L ≤ j → j ≤ k → k < H → p j = true → p k = true) :
    ∀ (fuel lo hi : Nat) (found : Option Nat), hi - lo ≤ fuel → lo ≤ hi → hi ≤ H →
      (∀ k, L ≤ k → k < lo → p k = false) →
      (∀ k, hi ≤ k → k < H → p k = true → ∃ f, found = some f ∧ f ≤ k) →
      ∀ k, L ≤ k → k < H → p k = true →
        ∃ a, (run p fuel lo hi found).result = some a ∧ a ≤ k := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found hfuel _ _ hleft hfound k hL hH hk
    have hhik : hi ≤ k := by
      cases hpk : decide (k < lo) with
      | true =>
        have hfalse := hleft k hL (of_decide_eq_true hpk)
        rw [hk] at hfalse
        exact Bool.noConfusion hfalse
      | false =>
        have hge := of_decide_eq_false hpk
        omega
    exact hfound k hhik hH hk
  | succ fuel ih =>
    intro lo hi found hfuel hlohi hhiH hleft hfound k hL hH hk
    by_cases h : lo < hi
    · cases hp : p ((lo + hi) / 2) with
      | true =>
        rw [run_succ_of_lt_of_true h hp]
        refine ih lo ((lo + hi) / 2) (some ((lo + hi) / 2)) (by omega) (by omega) (by omega)
          hleft ?_ k hL hH hk
        intro k' hk' _ _
        exact ⟨(lo + hi) / 2, rfl, hk'⟩
      | false =>
        rw [run_succ_of_lt_of_false h hp]
        refine ih ((lo + hi) / 2 + 1) hi found (by omega) (by omega) hhiH ?_ hfound k hL hH hk
        intro k' hL' hk'
        cases hpk' : p k' with
        | false => rfl
        | true =>
          by_cases hlo : k' < lo
          · exact absurd (hleft k' hL' hlo) (by rw [hpk']; decide)
          · have hmid := hmono k' ((lo + hi) / 2) hL' (by omega) (by omega) hpk'
            rw [hp] at hmid
            exact absurd hmid Bool.false_ne_true
    · have hhik : hi ≤ k := by
        cases hpk : decide (k < lo) with
        | true =>
          have hfalse := hleft k hL (of_decide_eq_true hpk)
          rw [hk] at hfalse
          exact Bool.noConfusion hfalse
        | false =>
          have hge := of_decide_eq_false hpk
          omega
      rw [run_succ_of_le (Nat.not_lt.mp h)]
      exact hfound k hhik hH hk

/-- Each evaluation of a run is at a count `k` with `lo ≤ k < hi`. -/
theorem mem_run_probes (p : Nat → Bool) :
    ∀ (fuel lo hi : Nat) (found : Option Nat) (k : Nat),
      k ∈ (run p fuel lo hi found).probes → lo ≤ k ∧ k < hi := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found k hk
    exact absurd hk List.not_mem_nil
  | succ fuel ih =>
    intro lo hi found k hk
    by_cases h : lo < hi
    · cases hp : p ((lo + hi) / 2) with
      | true =>
        rw [run_succ_of_lt_of_true h hp] at hk
        cases List.mem_cons.mp hk with
        | inl heq =>
          rw [heq]
          omega
        | inr hmem =>
          have hk' := ih lo ((lo + hi) / 2) (some ((lo + hi) / 2)) k hmem
          omega
      | false =>
        rw [run_succ_of_lt_of_false h hp] at hk
        cases List.mem_cons.mp hk with
        | inl heq =>
          rw [heq]
          omega
        | inr hmem =>
          have hk' := ih ((lo + hi) / 2 + 1) hi found k hmem
          omega
    · rw [run_succ_of_le (Nat.not_lt.mp h)] at hk
      exact absurd hk List.not_mem_nil

/-- The number of evaluations of a run. If `hi - lo < 2 ^ k`, then a run evaluates `p` at most
`k` times. -/
theorem length_run_probes_le (p : Nat → Bool) :
    ∀ (fuel lo hi : Nat) (found : Option Nat) (k : Nat), hi - lo < 2 ^ k →
      (run p fuel lo hi found).probes.length ≤ k := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found k _
    exact Nat.zero_le k
  | succ fuel ih =>
    intro lo hi found k hk
    by_cases h : lo < hi
    · cases k with
      | zero =>
        rw [Nat.pow_zero] at hk
        omega
      | succ k =>
        have hpow : 2 ^ (k + 1) = 2 ^ k * 2 := Nat.pow_succ 2 k
        cases hp : p ((lo + hi) / 2) with
        | true =>
          rw [run_succ_of_lt_of_true h hp]
          have hrest := ih lo ((lo + hi) / 2) (some ((lo + hi) / 2)) k (by omega)
          show (run p fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))).probes.length + 1 ≤ k + 1
          omega
        | false =>
          rw [run_succ_of_lt_of_false h hp]
          have hrest := ih ((lo + hi) / 2 + 1) hi found k (by omega)
          show (run p fuel ((lo + hi) / 2 + 1) hi found).probes.length + 1 ≤ k + 1
          omega
    · rw [run_succ_of_le (Nat.not_lt.mp h)]
      exact Nat.zero_le k

/-! ## Predicates kept upward -/

/-- A predicate kept upward on a range. The argument `p` is the predicate, and `lo` and `hi`
are the least and the greatest count of the range. The proposition is that, for every count
`k` with `lo ≤ k < hi`, if `p k` holds, then `p (k + 1)` holds. The bound `k < hi` comes
first, so that the instance `Nat.decidableBallLT` of core Lean applies to the proposition. -/
def KeptUpward (p : Nat → Bool) (lo hi : Nat) : Prop :=
  ∀ k, k < hi → lo ≤ k → p k = true → p (k + 1) = true

/-- `KeptUpward` is decidable. -/
instance (p : Nat → Bool) (lo hi : Nat) : Decidable (KeptUpward p lo hi) :=
  inferInstanceAs (Decidable (∀ k, k < hi → lo ≤ k → p k = true → p (k + 1) = true))

/-- A predicate kept upward on a range holds at every greater count of the range. Let `p` be
kept upward on `lo … hi`. If `lo ≤ j ≤ k ≤ hi` and `p j` holds, then `p k` holds. -/
theorem KeptUpward.of_le {p : Nat → Bool} {lo hi j k : Nat} (h : KeptUpward p lo hi)
    (hlo : lo ≤ j) (hjk : j ≤ k) (hk : k ≤ hi) (hj : p j = true) : p k = true := by
  obtain ⟨d, rfl⟩ := Nat.exists_eq_add_of_le hjk
  induction d with
  | zero => exact hj
  | succ d ih =>
    have hprev := ih (by omega) (by omega)
    exact h (j + d) (by omega) (by omega) hprev


/-! ## The least count of a range -/

/-- The least count of a range that satisfies a predicate, by a binary search. The argument `p`
is the predicate, `lo` is the least count of the range, and `hi` is the greatest count of the
range. The range is empty when `hi < lo`. The result is
`LeastCount.search p (hi + 1 - lo) lo (hi + 1) none`: a count of the range at which `p` holds,
or `none`. For a predicate kept upward on the range, the result is the least count of the range
that satisfies `p`, and `none` when no count of the range satisfies `p`. -/
def least (p : Nat → Bool) (lo hi : Nat) : Option Nat :=
  search p (hi + 1 - lo) lo (hi + 1) none

/-- The counts at which a run of `LeastCount.least p lo hi` evaluates `p`, in the order of the
evaluations. The argument `p` is the predicate, `lo` is the least count of the range, and `hi`
is the greatest count of the range. The result is the list
`(LeastCount.run p (hi + 1 - lo) lo (hi + 1) none).probes`. -/
def probes (p : Nat → Bool) (lo hi : Nat) : List Nat :=
  (run p (hi + 1 - lo) lo (hi + 1) none).probes

/-- `LeastCount.least p lo hi` is the result of the run with its evaluations. -/
theorem least_eq_run_result (p : Nat → Bool) (lo hi : Nat) :
    least p lo hi = (run p (hi + 1 - lo) lo (hi + 1) none).result :=
  search_eq_run_result p (hi + 1 - lo) lo (hi + 1) none

/-- Two predicates that agree on every count of the range `lo … hi` have the same least count
by the binary search. -/
theorem least_congr {p q : Nat → Bool} {lo hi : Nat} (h : ∀ k, lo ≤ k → k ≤ hi → p k = q k) :
    least p lo hi = least q lo hi := by
  rw [least_eq_run_result, least_eq_run_result,
    run_congr (hi + 1 - lo) lo (hi + 1) none (fun k hlo hhi => h k hlo (by omega))]

/-- Two predicates that agree on every count of the range `lo … hi` have the same
evaluations. -/
theorem probes_congr {p q : Nat → Bool} {lo hi : Nat} (h : ∀ k, lo ≤ k → k ≤ hi → p k = q k) :
    probes p lo hi = probes q lo hi := by
  unfold probes
  rw [run_congr (hi + 1 - lo) lo (hi + 1) none (fun k hlo hhi => h k hlo (by omega))]

/-- Soundness, for every predicate. A count `a` that `LeastCount.least p lo hi` returns is in
the range, and `p a` holds. -/
theorem least_sound {p : Nat → Bool} {lo hi a : Nat} (h : least p lo hi = some a) :
    lo ≤ a ∧ a ≤ hi ∧ p a = true := by
  rw [least_eq_run_result] at h
  cases run_result p (hi + 1 - lo) lo (hi + 1) none with
  | inl heq =>
    rw [heq] at h
    nomatch h
  | inr hex =>
    obtain ⟨k, hk, hpk, hlo, hhi⟩ := hex
    rw [hk, Option.some.injEq] at h
    rw [← h]
    exact ⟨hlo, by omega, hpk⟩

/-- For every predicate, if no count of the range satisfies `p`, then
`LeastCount.least p lo hi` returns `none`. -/
theorem least_eq_none_of_forall {p : Nat → Bool} {lo hi : Nat}
    (h : ∀ k, lo ≤ k → k ≤ hi → p k = false) : least p lo hi = none := by
  cases hres : least p lo hi with
  | none => rfl
  | some a =>
    obtain ⟨hlo, hhi, hpa⟩ := least_sound hres
    rw [h a hlo hhi] at hpa
    exact absurd hpa Bool.false_ne_true

/-- For a predicate kept upward on the range, `LeastCount.least p lo hi` returns a count of at
most `k` for every count `k` of the range at which `p` holds. -/
theorem least_le_of_true {p : Nat → Bool} {lo hi k : Nat} (hup : KeptUpward p lo hi)
    (hlo : lo ≤ k) (hhi : k ≤ hi) (hk : p k = true) :
    ∃ a, least p lo hi = some a ∧ a ≤ k := by
  rw [least_eq_run_result]
  apply run_result_le (L := lo) (H := hi + 1)
    (fun j k hj hjk hk => hup.of_le hj hjk (by omega)) (hi + 1 - lo) lo (hi + 1) none
    (Nat.le_refl _) (by omega) (Nat.le_refl _) (fun k' hk' hlt => absurd hk' (by omega))
    (fun k' hk' hlt => absurd hlt (by omega)) k hlo (by omega) hk

/-- Completeness, for a predicate kept upward on the range. `LeastCount.least p lo hi` returns
`none` exactly when no count of the range satisfies `p`. -/
theorem least_eq_none_iff {p : Nat → Bool} {lo hi : Nat} (hup : KeptUpward p lo hi) :
    least p lo hi = none ↔ ∀ k, lo ≤ k → k ≤ hi → p k = false := by
  constructor
  · intro hnone k hlo hhi
    cases hk : p k with
    | false => rfl
    | true =>
      obtain ⟨a, ha, _⟩ := least_le_of_true hup hlo hhi hk
      rw [hnone] at ha
      nomatch ha
  · exact least_eq_none_of_forall

/-- Minimality, for a predicate kept upward on the range. If `LeastCount.least p lo hi` returns
`a`, then `p` fails at every count `k` of the range with `k < a`. -/
theorem eq_false_of_lt_least {p : Nat → Bool} {lo hi a k : Nat} (hup : KeptUpward p lo hi)
    (h : least p lo hi = some a) (hlo : lo ≤ k) (hka : k < a) : p k = false := by
  obtain ⟨_, hahi, _⟩ := least_sound h
  cases hk : p k with
  | false => rfl
  | true =>
    obtain ⟨a', ha', ha'k⟩ := least_le_of_true hup hlo (by omega) hk
    rw [h, Option.some.injEq] at ha'
    omega

/-- For a predicate kept upward on the range, `LeastCount.least p lo hi` returns `a` exactly
when `a` is a count of the range, `p a` holds, and `p` fails at every count `k` of the range
with `k < a`. -/
theorem least_eq_some_iff {p : Nat → Bool} {lo hi a : Nat} (hup : KeptUpward p lo hi) :
    least p lo hi = some a ↔
      lo ≤ a ∧ a ≤ hi ∧ p a = true ∧ ∀ k, lo ≤ k → k < a → p k = false := by
  constructor
  · intro h
    obtain ⟨hlo, hhi, hpa⟩ := least_sound h
    exact ⟨hlo, hhi, hpa, fun k hk hka => eq_false_of_lt_least hup h hk hka⟩
  · intro ⟨hlo, hhi, hpa, hleast⟩
    obtain ⟨a', ha', ha'a⟩ := least_le_of_true hup hlo hhi hpa
    obtain ⟨hlo', _, hpa'⟩ := least_sound ha'
    have heq : a' = a := by
      cases Nat.lt_or_ge a' a with
      | inl hlt =>
        rw [hleast a' hlo' hlt] at hpa'
        exact absurd hpa' Bool.false_ne_true
      | inr hge => omega
    rw [ha', heq]

/-! ## The number of evaluations -/

/-- A run of the search evaluates `p` only at counts of the range: every count of
`LeastCount.probes p lo hi` is at least `lo` and at most `hi`. -/
theorem mem_probes {p : Nat → Bool} {lo hi k : Nat} (h : k ∈ probes p lo hi) :
    lo ≤ k ∧ k ≤ hi := by
  have hk := mem_run_probes p (hi + 1 - lo) lo (hi + 1) none k h
  omega

/-- If the range `lo … hi` has fewer than `2 ^ k` counts, then a run of the search evaluates `p`
at most `k` times. -/
theorem length_probes_le {p : Nat → Bool} {lo hi k : Nat} (h : hi + 1 - lo < 2 ^ k) :
    (probes p lo hi).length ≤ k :=
  length_run_probes_le p (hi + 1 - lo) lo (hi + 1) none k (by omega)

/-- A run of the search evaluates `p` at most `Nat.log2 (hi + 1 - lo) + 1` times: the binary
logarithm of the number of counts of the range, rounded down, plus 1. -/
theorem length_probes_le_log2 (p : Nat → Bool) (lo hi : Nat) :
    (probes p lo hi).length ≤ (hi + 1 - lo).log2 + 1 :=
  length_probes_le Nat.lt_log2_self

/-- For a range of at most 300 counts, a run of the search evaluates `p` at most 9 times. -/
theorem length_probes_le_nine {p : Nat → Bool} {lo hi : Nat} (h : hi + 1 - lo ≤ 300) :
    (probes p lo hi).length ≤ 9 := by
  have hpow : (2 : Nat) ^ 9 = 512 := rfl
  exact length_probes_le (by omega)

end LeastCount

end InputSelection
