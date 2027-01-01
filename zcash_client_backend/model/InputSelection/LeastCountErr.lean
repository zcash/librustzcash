import InputSelection.LeastCount

/-!
# The least count by a binary search over a step that can return an error

This module defines a binary search over a range of natural numbers for a step that returns a
truth value or an error. The arguments of `LeastCount.leastErr step lo hi` are a step
`step : Nat → Except ε Bool` and the range `lo … hi`. The search evaluates the step at the same
counts, and in the same order, as `LeastCount.least` evaluates the predicate "the step returns
`.ok true`" (`LeastCount.okTrue`), up to the first count at which the step returns an error. The
result is then that error, and the search evaluates the step at no later count. The definitions of
this module have no reference to notes or candidates.

The search is `LeastCount.searchErr`, a recursion that returns `Except ε (Option Nat)`. Its twin
`LeastCount.runErr` follows the same recursion and also records the counts at which it evaluates
the step; the two have the same result (`LeastCount.searchErr_eq_runErr_result`).

The module holds these theorems:

* if the step returns no error at the counts of `LeastCount.probes` for the predicate
  `fun k => LeastCount.okTrue (step k)`, the search returns `.ok` of the result of
  `LeastCount.least` for that predicate, and evaluates the step at exactly those counts
  (`LeastCount.runErr_eq_of_isOk`, `LeastCount.leastErr_eq_ok_of_isOk`,
  `LeastCount.probesErr_eq_of_isOk`);
* if the search returns an error, that error is the result of the step at the first count of
  `LeastCount.probes` at which the step returns an error, and the search evaluates the step at the
  counts of `LeastCount.probes` up to that count and at no other count
  (`LeastCount.leastErr_eq_error`), and the search returns an error exactly in that case
  (`LeastCount.leastErr_eq_error_iff`);
* the search returns `.ok` exactly when the step returns no error at the counts of
  `LeastCount.probes` (`LeastCount.leastErr_isOk_iff`);
* the search evaluates the step only at counts of the range (`LeastCount.mem_probesErr`);
* a count that the search returns is in the range, and the step returns `.ok true` there
  (`LeastCount.leastErr_sound`).
-/

namespace InputSelection

namespace LeastCount

variable {ε : Type}

/-! ## The predicate of a step -/

/-- The value `true` for the result `.ok true` of a step. The argument `r` is the result of a step.
The result is `true` when `r` is `.ok true`, and `false` when `r` is `.ok false` or an error. -/
def okTrue : Except ε Bool → Bool
  | .ok true => true
  | _ => false

/-- For a result `.ok b`, `LeastCount.okTrue` returns `b`. -/
theorem okTrue_ok (b : Bool) : okTrue (.ok b : Except ε Bool) = b := by
  cases b <;> rfl

/-- For an error, `LeastCount.okTrue` returns `false`. -/
theorem okTrue_error (e : ε) : okTrue (.error e : Except ε Bool) = false :=
  rfl

/-! ## The search with its evaluations -/

/-- The value of a run of the binary search over a step: the result that the run returns, and the
counts at which the run evaluated the step. -/
structure RunErr (ε : Type) where
  /-- The result of the run: `.ok` of a count or of `none`, or the error of a step. -/
  result : Except ε (Option Nat)
  /-- The counts at which the run evaluated the step, in the order of the evaluations. -/
  probes : List Nat

/-- The run `r` with one more evaluation before its other evaluations. The argument `r` is the run,
and `k` is the count of the evaluation. The result has the result of `r`, and the evaluations
`k :: r.probes`. -/
def RunErr.addProbe (r : RunErr ε) (k : Nat) : RunErr ε :=
  { result := r.result, probes := k :: r.probes }

/-- A run of the binary search over a step, over the counts from `lo` to `hi - 1`. The argument
`step` is the step, `fuel` is the greatest number of evaluations of `step`, `lo` is the least count
that the run still considers, and `hi` is one more than the greatest count that the run still
considers. The argument `found` is the last count at which the run evaluated `step` with the value
`.ok true`, or `none` when there is no such count.

When `lo < hi` and `fuel` is positive, the run evaluates `step` at the middle count
`(lo + hi) / 2`. If the step returns an error there, the result of the run is that error, and
that count is the last evaluation of the run. If the step returns `.ok true`, the run goes on with
the counts below the middle count, and with the middle count as `found`. If the step returns
`.ok false`, the run goes on with the counts above the middle count. When `hi ≤ lo` or `fuel` is 0,
the result is `.ok found`. -/
def runErr (step : Nat → Except ε Bool) : (fuel lo hi : Nat) → (found : Option Nat) → RunErr ε
  | 0, _, _, found => { result := .ok found, probes := [] }
  | fuel + 1, lo, hi, found =>
    if lo < hi then
      match step ((lo + hi) / 2) with
      | .error e => { result := .error e, probes := [(lo + hi) / 2] }
      | .ok true =>
        (runErr step fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))).addProbe ((lo + hi) / 2)
      | .ok false => (runErr step fuel ((lo + hi) / 2 + 1) hi found).addProbe ((lo + hi) / 2)
    else
      { result := .ok found, probes := [] }

/-- With no fuel, the run has the result `.ok found` and no evaluation. -/
theorem runErr_zero (step : Nat → Except ε Bool) (lo hi : Nat) (found : Option Nat) :
    runErr step 0 lo hi found = { result := .ok found, probes := [] } :=
  rfl

/-- When `hi ≤ lo`, the run has the result `.ok found` and no evaluation. -/
theorem runErr_succ_of_le {step : Nat → Except ε Bool} {lo hi : Nat} (h : hi ≤ lo) (fuel : Nat)
    (found : Option Nat) :
    runErr step (fuel + 1) lo hi found = { result := .ok found, probes := [] } := by
  rw [runErr, ite_eq_right (Nat.not_lt.mpr h)]

/-- When `lo < hi` and the step returns the error `e` at the middle count, the run has the result
`.error e` and the middle count as its only evaluation. -/
theorem runErr_succ_of_lt_of_error {step : Nat → Except ε Bool} {lo hi : Nat} {e : ε}
    (h : lo < hi) (hs : step ((lo + hi) / 2) = .error e) (fuel : Nat) (found : Option Nat) :
    runErr step (fuel + 1) lo hi found = { result := .error e, probes := [(lo + hi) / 2] } := by
  rw [runErr, ite_eq_left h, hs]

/-- When `lo < hi` and the step returns `.ok true` at the middle count, the run goes on below the
middle count, with the middle count as `found`. -/
theorem runErr_succ_of_lt_of_true {step : Nat → Except ε Bool} {lo hi : Nat} (h : lo < hi)
    (hs : step ((lo + hi) / 2) = .ok true) (fuel : Nat) (found : Option Nat) :
    runErr step (fuel + 1) lo hi found =
      (runErr step fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))).addProbe ((lo + hi) / 2) := by
  rw [runErr, ite_eq_left h, hs]

/-- When `lo < hi` and the step returns `.ok false` at the middle count, the run goes on above the
middle count. -/
theorem runErr_succ_of_lt_of_false {step : Nat → Except ε Bool} {lo hi : Nat} (h : lo < hi)
    (hs : step ((lo + hi) / 2) = .ok false) (fuel : Nat) (found : Option Nat) :
    runErr step (fuel + 1) lo hi found =
      (runErr step fuel ((lo + hi) / 2 + 1) hi found).addProbe ((lo + hi) / 2) := by
  rw [runErr, ite_eq_left h, hs]

/-- The binary search over a step, over the counts from `lo` to `hi - 1`, without the record of its
evaluations. The arguments are those of `LeastCount.runErr`: `step` is the step, `fuel` is the
greatest number of evaluations of `step`, `lo` is the least count that the search still considers,
`hi` is one more than the greatest count that the search still considers, and `found` is the last
count at which the search evaluated `step` with the value `.ok true`, or `none`. The result is the
result of `LeastCount.runErr step fuel lo hi found` (`LeastCount.searchErr_eq_runErr_result`). -/
def searchErr (step : Nat → Except ε Bool) :
    (fuel lo hi : Nat) → (found : Option Nat) → Except ε (Option Nat)
  | 0, _, _, found => .ok found
  | fuel + 1, lo, hi, found =>
    if lo < hi then
      match step ((lo + hi) / 2) with
      | .error e => .error e
      | .ok true => searchErr step fuel lo ((lo + hi) / 2) (some ((lo + hi) / 2))
      | .ok false => searchErr step fuel ((lo + hi) / 2 + 1) hi found
    else
      .ok found

/-- The search and the run with its evaluations have the same result:
`searchErr step fuel lo hi found = (runErr step fuel lo hi found).result`. -/
theorem searchErr_eq_runErr_result (step : Nat → Except ε Bool) :
    ∀ (fuel lo hi : Nat) (found : Option Nat),
      searchErr step fuel lo hi found = (runErr step fuel lo hi found).result := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found
    rfl
  | succ fuel ih =>
    intro lo hi found
    by_cases h : lo < hi
    · cases hs : step ((lo + hi) / 2) with
      | error e =>
        rw [searchErr, ite_eq_left h, hs, runErr_succ_of_lt_of_error h hs]
      | ok b =>
        cases b with
        | true =>
          rw [searchErr, ite_eq_left h, hs, runErr_succ_of_lt_of_true h hs]
          exact ih lo ((lo + hi) / 2) (some ((lo + hi) / 2))
        | false =>
          rw [searchErr, ite_eq_left h, hs, runErr_succ_of_lt_of_false h hs]
          exact ih ((lo + hi) / 2 + 1) hi found
    · rw [searchErr, ite_eq_right h, runErr_succ_of_le (Nat.not_lt.mp h)]

/-! ## The run with errors and the run of the predicate -/

/-- The run over a step and the run of `LeastCount.run` for the predicate
`fun k => LeastCount.okTrue (step k)` with the same arguments. One of two cases holds.

* The step returns no error at the counts of the run of the predicate. The run over the step then
  has the result `.ok` of the result of the run of the predicate, and the same evaluations.
* The evaluations of the run of the predicate are `pre ++ k :: post`, the step returns no error at
  the counts of `pre`, and the step returns the error `e` at `k`. The run over the step then has the
  result `.error e`, and the evaluations `pre ++ [k]`. -/
theorem runErr_cases (step : Nat → Except ε Bool) :
    ∀ (fuel lo hi : Nat) (found : Option Nat),
      ((∀ k ∈ (run (fun j => okTrue (step j)) fuel lo hi found).probes, (step k).isOk = true) ∧
        runErr step fuel lo hi found =
          { result := .ok (run (fun j => okTrue (step j)) fuel lo hi found).result
            probes := (run (fun j => okTrue (step j)) fuel lo hi found).probes }) ∨
      ∃ pre k post e,
        (run (fun j => okTrue (step j)) fuel lo hi found).probes = pre ++ k :: post ∧
        (∀ j ∈ pre, (step j).isOk = true) ∧ step k = .error e ∧
        runErr step fuel lo hi found = { result := .error e, probes := pre ++ [k] } := by
  intro fuel
  induction fuel with
  | zero =>
    intro lo hi found
    exact Or.inl ⟨fun k hk => absurd hk List.not_mem_nil, rfl⟩
  | succ fuel ih =>
    intro lo hi found
    by_cases h : lo < hi
    · cases hs : step ((lo + hi) / 2) with
      | error e =>
        have hp : okTrue (step ((lo + hi) / 2)) = false := by rw [hs]; rfl
        refine Or.inr ⟨[], (lo + hi) / 2,
          (run (fun j => okTrue (step j)) fuel ((lo + hi) / 2 + 1) hi found).probes, e, ?_,
          fun j hj => absurd hj List.not_mem_nil, hs, ?_⟩
        · rw [run_succ_of_lt_of_false h hp]
          rfl
        · rw [runErr_succ_of_lt_of_error h hs]
          rfl
      | ok b =>
        have hmid : (step ((lo + hi) / 2)).isOk = true := by rw [hs]; rfl
        cases b with
        | true =>
          have hp : okTrue (step ((lo + hi) / 2)) = true := by rw [hs]; rfl
          rw [run_succ_of_lt_of_true h hp, runErr_succ_of_lt_of_true h hs]
          cases ih lo ((lo + hi) / 2) (some ((lo + hi) / 2)) with
          | inl hok =>
            obtain ⟨hall, heq⟩ := hok
            refine Or.inl ⟨?_, ?_⟩
            · intro k hk
              cases List.mem_cons.mp hk with
              | inl hkm => rw [hkm]; exact hmid
              | inr hmem => exact hall k hmem
            · rw [heq]
              rfl
          | inr herr =>
            obtain ⟨pre, k, post, e, hprobes, hpre, hk, heq⟩ := herr
            refine Or.inr ⟨(lo + hi) / 2 :: pre, k, post, e, ?_, ?_, hk, ?_⟩
            · show (lo + hi) / 2 :: _ = _
              rw [hprobes]
              rfl
            · intro j hj
              cases List.mem_cons.mp hj with
              | inl hjm => rw [hjm]; exact hmid
              | inr hmem => exact hpre j hmem
            · rw [heq]
              rfl
        | false =>
          have hp : okTrue (step ((lo + hi) / 2)) = false := by rw [hs]; rfl
          rw [run_succ_of_lt_of_false h hp, runErr_succ_of_lt_of_false h hs]
          cases ih ((lo + hi) / 2 + 1) hi found with
          | inl hok =>
            obtain ⟨hall, heq⟩ := hok
            refine Or.inl ⟨?_, ?_⟩
            · intro k hk
              cases List.mem_cons.mp hk with
              | inl hkm => rw [hkm]; exact hmid
              | inr hmem => exact hall k hmem
            · rw [heq]
              rfl
          | inr herr =>
            obtain ⟨pre, k, post, e, hprobes, hpre, hk, heq⟩ := herr
            refine Or.inr ⟨(lo + hi) / 2 :: pre, k, post, e, ?_, ?_, hk, ?_⟩
            · show (lo + hi) / 2 :: _ = _
              rw [hprobes]
              rfl
            · intro j hj
              cases List.mem_cons.mp hj with
              | inl hjm => rw [hjm]; exact hmid
              | inr hmem => exact hpre j hmem
            · rw [heq]
              rfl
    · rw [run_succ_of_le (Nat.not_lt.mp h), runErr_succ_of_le (Nat.not_lt.mp h)]
      exact Or.inl ⟨fun k hk => absurd hk List.not_mem_nil, rfl⟩

/-! ## The least count of a range with errors -/

/-- The least count of a range at which a step returns `.ok true`, by a binary search that stops at
the first error of the step. The argument `step` is the step, `lo` is the least count of the range,
and `hi` is the greatest count of the range. The range is empty when `hi < lo`. The result is
`LeastCount.searchErr step (hi + 1 - lo) lo (hi + 1) none`: `.ok` of a count of the range at which
the step returns `.ok true`, `.ok none`, or the error of the step at a count that the search
evaluates. -/
def leastErr (step : Nat → Except ε Bool) (lo hi : Nat) : Except ε (Option Nat) :=
  searchErr step (hi + 1 - lo) lo (hi + 1) none

/-- The counts at which a run of `LeastCount.leastErr step lo hi` evaluates the step, in the order
of the evaluations. The argument `step` is the step, `lo` is the least count of the range, and `hi`
is the greatest count of the range. The result is the list
`(LeastCount.runErr step (hi + 1 - lo) lo (hi + 1) none).probes`. -/
def probesErr (step : Nat → Except ε Bool) (lo hi : Nat) : List Nat :=
  (runErr step (hi + 1 - lo) lo (hi + 1) none).probes

/-- `LeastCount.leastErr step lo hi` is the result of the run with its evaluations. -/
theorem leastErr_eq_runErr_result (step : Nat → Except ε Bool) (lo hi : Nat) :
    leastErr step lo hi = (runErr step (hi + 1 - lo) lo (hi + 1) none).result :=
  searchErr_eq_runErr_result step (hi + 1 - lo) lo (hi + 1) none

/-- No error at the evaluations of the predicate. Let the step return no error at every count of
`LeastCount.probes` for the predicate `fun k => LeastCount.okTrue (step k)`. Then the run of
`LeastCount.leastErr step lo hi` has the result `.ok` of `LeastCount.least` for that predicate, and
the evaluations `LeastCount.probes` for that predicate. -/
theorem runErr_eq_of_isOk {step : Nat → Except ε Bool} {lo hi : Nat}
    (h : ∀ k ∈ probes (fun j => okTrue (step j)) lo hi, (step k).isOk = true) :
    runErr step (hi + 1 - lo) lo (hi + 1) none =
      { result := .ok (least (fun j => okTrue (step j)) lo hi)
        probes := probes (fun j => okTrue (step j)) lo hi } := by
  rw [least_eq_run_result]
  cases runErr_cases step (hi + 1 - lo) lo (hi + 1) none with
  | inl hok =>
    obtain ⟨_, heq⟩ := hok
    exact heq
  | inr herr =>
    obtain ⟨pre, k, post, e, hprobes, _, hk, _⟩ := herr
    have hmem : k ∈ probes (fun j => okTrue (step j)) lo hi := by
      unfold probes
      rw [hprobes]
      exact List.mem_append_right pre List.mem_cons_self
    have hok := h k hmem
    rw [hk] at hok
    nomatch hok

/-- No error at the evaluations of the predicate. Under the hypothesis of
`LeastCount.runErr_eq_of_isOk`, `LeastCount.leastErr step lo hi` returns `.ok` of `LeastCount.least`
for the predicate `fun k => LeastCount.okTrue (step k)`. -/
theorem leastErr_eq_ok_of_isOk {step : Nat → Except ε Bool} {lo hi : Nat}
    (h : ∀ k ∈ probes (fun j => okTrue (step j)) lo hi, (step k).isOk = true) :
    leastErr step lo hi = .ok (least (fun j => okTrue (step j)) lo hi) := by
  rw [leastErr_eq_runErr_result, runErr_eq_of_isOk h]

/-- No error at the evaluations of the predicate. Under the hypothesis of
`LeastCount.runErr_eq_of_isOk`, the search with errors evaluates the step at exactly the counts of
`LeastCount.probes` for the predicate `fun k => LeastCount.okTrue (step k)`, in the same order. -/
theorem probesErr_eq_of_isOk {step : Nat → Except ε Bool} {lo hi : Nat}
    (h : ∀ k ∈ probes (fun j => okTrue (step j)) lo hi, (step k).isOk = true) :
    probesErr step lo hi = probes (fun j => okTrue (step j)) lo hi := by
  unfold probesErr
  rw [runErr_eq_of_isOk h]

/-- An error. If `LeastCount.leastErr step lo hi` returns `.error e`, then the counts of
`LeastCount.probes` for the predicate `fun k => LeastCount.okTrue (step k)` are `pre ++ k :: post`,
the step returns no error at the counts of `pre`, the step returns `.error e` at `k`, and the search
with errors evaluates the step at the counts `pre ++ [k]`: at no count after `k`. -/
theorem leastErr_eq_error {step : Nat → Except ε Bool} {lo hi : Nat} {e : ε}
    (h : leastErr step lo hi = .error e) :
    ∃ pre k post, probes (fun j => okTrue (step j)) lo hi = pre ++ k :: post ∧
      (∀ j ∈ pre, (step j).isOk = true) ∧ step k = .error e ∧
      probesErr step lo hi = pre ++ [k] := by
  rw [leastErr_eq_runErr_result] at h
  unfold probesErr probes
  cases runErr_cases step (hi + 1 - lo) lo (hi + 1) none with
  | inl hok =>
    obtain ⟨_, heq⟩ := hok
    rw [heq] at h
    nomatch h
  | inr herr =>
    obtain ⟨pre, k, post, e', hprobes, hpre, hk, heq⟩ := herr
    rw [heq] at h
    have he : e' = e := Except.error.inj h
    rw [he] at hk heq
    exact ⟨pre, k, post, hprobes, hpre, hk, by rw [heq]⟩

/-- The search with errors returns `.ok` exactly when the step returns no error at the counts of
`LeastCount.probes` for the predicate `fun k => LeastCount.okTrue (step k)`. -/
theorem leastErr_isOk_iff (step : Nat → Except ε Bool) (lo hi : Nat) :
    (leastErr step lo hi).isOk = true ↔
      ∀ k ∈ probes (fun j => okTrue (step j)) lo hi, (step k).isOk = true := by
  constructor
  · intro h k hk
    cases hres : leastErr step lo hi with
    | ok r =>
      cases runErr_cases step (hi + 1 - lo) lo (hi + 1) none with
      | inl hok =>
        obtain ⟨hall, _⟩ := hok
        exact hall k hk
      | inr herr =>
        obtain ⟨pre, k', post, e, _, _, _, heq⟩ := herr
        rw [leastErr_eq_runErr_result, heq] at hres
        nomatch hres
    | error e =>
      rw [hres] at h
      nomatch h
  · intro h
    rw [leastErr_eq_ok_of_isOk h]
    rfl

/-- The search with errors evaluates the step only at counts of the range: every count of
`LeastCount.probesErr step lo hi` is at least `lo` and at most `hi`. -/
theorem mem_probesErr {step : Nat → Except ε Bool} {lo hi k : Nat}
    (h : k ∈ probesErr step lo hi) : lo ≤ k ∧ k ≤ hi := by
  unfold probesErr at h
  cases runErr_cases step (hi + 1 - lo) lo (hi + 1) none with
  | inl hok =>
    obtain ⟨_, heq⟩ := hok
    rw [heq] at h
    exact mem_probes h
  | inr herr =>
    obtain ⟨pre, k', post, e, hprobes, _, _, heq⟩ := herr
    rw [heq] at h
    have hmem : k ∈ probes (fun j => okTrue (step j)) lo hi := by
      unfold probes
      rw [hprobes]
      cases List.mem_append.mp h with
      | inl hpre => exact List.mem_append_left _ hpre
      | inr hlast =>
        rw [List.mem_singleton.mp hlast]
        exact List.mem_append_right pre List.mem_cons_self
    exact mem_probes hmem

/-- No error on the range. If the step returns no error at every count of the range `lo … hi`, then
`LeastCount.leastErr step lo hi` returns `.ok` of `LeastCount.least` for the predicate
`fun k => LeastCount.okTrue (step k)`. -/
theorem leastErr_eq_ok_of_forall_isOk {step : Nat → Except ε Bool} {lo hi : Nat}
    (h : ∀ k, lo ≤ k → k ≤ hi → (step k).isOk = true) :
    leastErr step lo hi = .ok (least (fun j => okTrue (step j)) lo hi) :=
  leastErr_eq_ok_of_isOk fun k hk => by
    obtain ⟨hlo, hhi⟩ := mem_probes hk
    exact h k hlo hhi

/-- A count that the search with errors returns is in the range, and the step returns `.ok true`
there: if `LeastCount.leastErr step lo hi = .ok (some a)`, then `lo ≤ a`, `a ≤ hi` and
`LeastCount.okTrue (step a) = true`. -/
theorem leastErr_sound {step : Nat → Except ε Bool} {lo hi a : Nat}
    (h : leastErr step lo hi = .ok (some a)) : lo ≤ a ∧ a ≤ hi ∧ okTrue (step a) = true := by
  have hok : (leastErr step lo hi).isOk = true := by
    rw [h]
    rfl
  rw [leastErr_eq_ok_of_isOk ((leastErr_isOk_iff step lo hi).mp hok)] at h
  exact least_sound (Except.ok.inj h)

/-- An error exactly at the first evaluation with an error. `LeastCount.leastErr step lo hi`
returns `.error e` exactly when the counts of `LeastCount.probes` for the predicate
`fun k => LeastCount.okTrue (step k)` are `pre ++ k :: post`, the step returns no error at the
counts of `pre`, and the step returns `.error e` at `k`. -/
theorem leastErr_eq_error_iff (step : Nat → Except ε Bool) (lo hi : Nat) (e : ε) :
    leastErr step lo hi = .error e ↔
      ∃ pre k post, probes (fun j => okTrue (step j)) lo hi = pre ++ k :: post ∧
        (∀ j ∈ pre, (step j).isOk = true) ∧ step k = .error e := by
  constructor
  · intro h
    obtain ⟨pre, k, post, hp, hpre, hk, _⟩ := leastErr_eq_error h
    exact ⟨pre, k, post, hp, hpre, hk⟩
  · intro ⟨pre, k, post, hp, hpre, hk⟩
    have hfind : (probes (fun j => okTrue (step j)) lo hi).find? (fun j => !(step j).isOk) =
        some k := List.find?_eq_some_iff_append.mpr
      ⟨by rw [hk]; rfl, pre, post, hp, fun j hj => by rw [Bool.not_not]; exact hpre j hj⟩
    rw [leastErr_eq_runErr_result]
    cases runErr_cases step (hi + 1 - lo) lo (hi + 1) none with
    | inl hok =>
      obtain ⟨hall, _⟩ := hok
      have hmem : k ∈ probes (fun j => okTrue (step j)) lo hi := by
        rw [hp]
        exact List.mem_append_cons_self
      have hk' := hall k hmem
      rw [hk] at hk'
      nomatch hk'
    | inr herr =>
      obtain ⟨pre', k', post', e', hp', hpre', hk', heq⟩ := herr
      have hfind' : (probes (fun j => okTrue (step j)) lo hi).find? (fun j => !(step j).isOk) =
          some k' := List.find?_eq_some_iff_append.mpr
        ⟨by rw [hk']; rfl, pre', post', hp', fun j hj => by rw [Bool.not_not]; exact hpre' j hj⟩
      have hkk : k = k' := Option.some.inj (hfind.symm.trans hfind')
      rw [← hkk, hk] at hk'
      rw [heq, Except.error.inj hk']

end LeastCount

end InputSelection
