import InputSelection.Rounds

/-!
# Lower-bound modes for an attempt

This module defines a lower-bound mode for an attempt (`SearchContext.LowerBoundModeFor`): a
lower-bound mode on the source value pools of the attempt (`LowerBoundModeOn`). A change mode with a
change output is a lower-bound mode for an attempt unless its change goes to a value pool in the
first stage of closure and another value pool is a source value pool of the attempt. The wallet
decides the proposition from the fixed context and the attempt, before it builds a candidate.

The module holds these theorems:

* a lower-bound mode for an attempt is a lower-bound mode for every candidate with the source value
  pools of the attempt (`SearchContext.lowerBoundModeFor_iff`), because both are lower-bound modes
  on the same set of source value pools;
* for an attempt with one source value pool, a change mode with a change output is a lower-bound
  mode unless its change goes to a value pool in the first stage of closure other than the source
  value pool (`SearchContext.lowerBoundModeFor_single_iff`), and under the guarantees every change
  mode with a change output that the change strategy lists for the attempt is a lower-bound mode
  (`SearchContext.lowerBoundModeFor_of_mem_of_single`);
* transparent change is a lower-bound mode for every attempt
  (`SearchContext.lowerBoundModeFor_transparent`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt}

/-- A lower-bound mode for an attempt. The argument `sc` is the fixed context, `a` is the attempt,
and `m` is the change mode. A change mode with a change output is a lower-bound mode for an attempt
unless the change goes to a value pool in the first stage of closure and some other value pool is a
source value pool of the attempt. The proposition is `LowerBoundModeOn sc.closures a.sources m`: `m`
has a change output, and for every value pool `x` in the first stage of closure that the change of
`m` goes to, every value pool `y` other than `x` is not a source value pool of `a`. The wallet
decides the proposition from the fixed context and the attempt. -/
def LowerBoundModeFor (sc : SearchContext) (a : Attempt) (m : ChangeMode) : Prop :=
  LowerBoundModeOn sc.closures a.sources m

/-- `LowerBoundModeFor` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (m : ChangeMode) :
    Decidable (sc.LowerBoundModeFor a m) :=
  inferInstanceAs (Decidable (LowerBoundModeOn sc.closures a.sources m))

/-- A lower-bound mode for an attempt is a lower-bound mode for every candidate with the source
value pools of the attempt. Let `c.sources = a.sources`. Then `sc.LowerBoundModeFor a m` holds
exactly when `m` is a lower-bound mode for `c` in the rule context of `a`. -/
theorem lowerBoundModeFor_iff (sc : SearchContext) {c : Candidate} (hc : c.sources = a.sources)
    (m : ChangeMode) :
    sc.LowerBoundModeFor a m ↔ LowerBoundMode (sc.attemptContext a) c m := by
  unfold LowerBoundMode
  rw [hc]
  exact Iff.rfl

/-- A lower-bound mode for an attempt with one source value pool `x`. The change mode `m` is a
lower-bound mode for the attempt exactly when it has a change output and every value pool in the
first stage of closure that the change of `m` goes to is `x`. -/
theorem lowerBoundModeFor_single_iff (sc : SearchContext) {x : Pool}
    (hsrc : a.sources = PoolSet.single x) (m : ChangeMode) :
    sc.LowerBoundModeFor a m ↔
      (m.HasChangeOutput ∧
        ∀ z, changePool m.destination = some z → sc.closures z = .firstStage → z = x) := by
  have hsrcy : ∀ y, a.sources y = false ↔ y ≠ x := fun y => by
    rw [hsrc]
    exact PoolSet.single_eq_false_iff x y
  constructor
  · intro ⟨hchange, h⟩
    refine ⟨hchange, fun z hdest hz => ?_⟩
    apply Decidable.byContradiction
    intro hzx
    have hfalse := h z hdest hz x (fun hxz => hzx hxz.symm)
    rw [hsrcy x] at hfalse
    exact hfalse rfl
  · intro ⟨hchange, h⟩
    refine ⟨hchange, fun z hdest hz y hy => ?_⟩
    rw [hsrcy y, ← h z hdest hz]
    exact hy

/-- Under the guarantees, every change mode with a change output that the change strategy lists for
an attempt with one source value pool is a lower-bound mode for the attempt. -/
theorem lowerBoundModeFor_of_mem_of_single (hg : sc.Guarantees) {x : Pool}
    (hsrc : a.sources = PoolSet.single x) {m : ChangeMode}
    (hm : m ∈ sc.listedModes a.kind a.sourceSummary) (hchange : m.HasChangeOutput) :
    sc.LowerBoundModeFor a m := by
  refine (lowerBoundModeFor_single_iff sc hsrc m).mpr ⟨hchange, fun z hdest hz => ?_⟩
  have hsz : a.sources z = true :=
    ((hg.rules a.kind).listedFirstStageOnlySource a.sourceSummary m
      (by rw [ruleContext_changeModes]; exact hm) z hdest hz).pools_eq_true
  rw [hsrc, PoolSet.single_eq_true_iff] at hsz
  exact hsz

/-- Transparent change is a lower-bound mode for every attempt: the change goes to no value pool. -/
theorem lowerBoundModeFor_transparent (sc : SearchContext) (a : Attempt) (o : TransparentChange) :
    sc.LowerBoundModeFor a (.transparent o) :=
  ⟨trivial, fun _ hdest => nomatch hdest⟩

end SearchContext

end InputSelection
