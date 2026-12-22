import InputSelection.Evaluation

/-!
# The pairs of the all-notes calls

When the search over the attempts of a request has no result and no record, the wallet makes the
all-notes calls to find the reason of its report. This module defines the pairs of an attempt and a
change mode for which the wallet makes such a call (`SearchContext.allNotesPairs`).

A pair holds an attempt of the list `SearchContext.attempts` and a change mode that the change
strategy lists for the kind and the source value pools of the attempt, with one change output
(`SearchContext.oneOutputModes`). The pairs come in the order of the attempts, and for one attempt
in the order of the change strategy. The call for a pair is in the module `ReportCalls`.

The module holds these theorems: membership (`SearchContext.mem_allNotesPairs_iff`), the order
(`SearchContext.allNotesPairs_eq_of_attempts_eq`), the pairs of an attempt under the guarantees
(`SearchContext.oneOutputModes_of_guarantees`), and the condition for no pair
(`SearchContext.allNotesPairs_eq_nil_iff`, and under the guarantees
`SearchContext.allNotesPairs_eq_nil_iff_of_guarantees`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The pairs -/

/-- The listed change modes with one change output. The argument `sc` is the fixed context, `k` is
the kind of an attempt, and `U` is a set of source value pools. The result holds the change modes of
`sc.changeModes k U` that have one change output, in the order of the change strategy. -/
def oneOutputModes (sc : SearchContext) (k : AttemptKind) (U : PoolSet) : List ChangeMode :=
  (sc.changeModes k U).filter fun m => decide m.IsOneOutput

/-- The pairs of a list of attempts. The argument `sc` is the fixed context, and `l` is a list of
attempts. The result holds, for each attempt `a` of `l` in order, the pair `(a, m)` for each change
mode `m` of `sc.oneOutputModes a.kind a.sources` in order. -/
def pairsFrom (sc : SearchContext) (l : List Attempt) : List (Attempt × ChangeMode) :=
  l.flatMap fun a => (sc.oneOutputModes a.kind a.sources).map (Prod.mk a)

/-- The pairs of the all-notes calls. The argument `sc` is the fixed context, and `lists` is the
note lists of the search. The result is the pairs of the attempts of the search:
`sc.pairsFrom (sc.attempts lists)`. Each pair holds an attempt and a change mode with one change
output that the change strategy lists for that attempt. -/
def allNotesPairs (sc : SearchContext) (lists : SearchLists) : List (Attempt × ChangeMode) :=
  sc.pairsFrom (sc.attempts lists)

variable {sc : SearchContext} {lists : SearchLists}

/-- A change mode is in `sc.oneOutputModes k U` exactly when the change strategy lists it for `k`
and `U` and it has one change output. -/
theorem mem_oneOutputModes_iff (sc : SearchContext) (k : AttemptKind) (U : PoolSet)
    (m : ChangeMode) :
    m ∈ sc.oneOutputModes k U ↔ m ∈ sc.changeModes k U ∧ m.IsOneOutput := by
  rw [oneOutputModes, List.mem_filter, decide_eq_true_iff]

/-- Under the guarantees, every listed change mode has one change output, so
`sc.oneOutputModes k U` is the list `sc.changeModes k U`. -/
theorem oneOutputModes_of_guarantees (hg : sc.Guarantees) (k : AttemptKind) (U : PoolSet) :
    sc.oneOutputModes k U = sc.changeModes k U :=
  List.filter_eq_self.mpr fun m hm => decide_eq_true (hg.oneOutput k U m hm)

/-- The pairs of `a :: l` are the pairs of `a`, in the order of the change strategy, followed by the
pairs of `l`. -/
theorem pairsFrom_cons (sc : SearchContext) (a : Attempt) (l : List Attempt) :
    sc.pairsFrom (a :: l) =
      (sc.oneOutputModes a.kind a.sources).map (Prod.mk a) ++ sc.pairsFrom l :=
  List.flatMap_cons

/-- The pairs of `l ++ l'` are the pairs of `l` followed by the pairs of `l'`. -/
theorem pairsFrom_append (sc : SearchContext) (l l' : List Attempt) :
    sc.pairsFrom (l ++ l') = sc.pairsFrom l ++ sc.pairsFrom l' :=
  List.flatMap_append

/-- A pair is in `sc.pairsFrom l` exactly when its attempt is in `l` and its change mode is in
`sc.oneOutputModes` for the kind and the source value pools of its attempt. -/
theorem mem_pairsFrom_iff (sc : SearchContext) (l : List Attempt) (p : Attempt × ChangeMode) :
    p ∈ sc.pairsFrom l ↔ p.1 ∈ l ∧ p.2 ∈ sc.oneOutputModes p.1.kind p.1.sources := by
  rw [pairsFrom, List.mem_flatMap]
  constructor
  · intro ⟨a, ha, hp⟩
    obtain ⟨m, hm, hpm⟩ := List.mem_map.mp hp
    rw [← hpm]
    exact ⟨ha, hm⟩
  · intro ⟨ha, hm⟩
    exact ⟨p.1, ha, List.mem_map.mpr ⟨p.2, hm, rfl⟩⟩

/-- The pairs of the all-notes calls. A pair is in `sc.allNotesPairs lists` exactly when its attempt
is an attempt of the list, the change strategy lists its change mode for the kind and the source
value pools of its attempt, and its change mode has one change output. -/
theorem mem_allNotesPairs_iff (sc : SearchContext) (lists : SearchLists)
    (p : Attempt × ChangeMode) :
    p ∈ sc.allNotesPairs lists ↔
      p.1 ∈ sc.attempts lists ∧ p.2 ∈ sc.changeModes p.1.kind p.1.sources ∧ p.2.IsOneOutput := by
  rw [allNotesPairs, mem_pairsFrom_iff, mem_oneOutputModes_iff]

/-- The order of the pairs. If the list of the attempts is `pre ++ a :: post`, then the pairs are
the pairs of the attempts of `pre`, then the pairs of `a` in the order of the change strategy, then
the pairs of the attempts of `post`. -/
theorem allNotesPairs_eq_of_attempts_eq {pre post : List Attempt} {a : Attempt}
    (h : sc.attempts lists = pre ++ a :: post) :
    sc.allNotesPairs lists =
      sc.pairsFrom pre ++ (sc.oneOutputModes a.kind a.sources).map (Prod.mk a) ++
        sc.pairsFrom post := by
  rw [allNotesPairs, h, pairsFrom_append, pairsFrom_cons, List.append_assoc]

/-- No pair. The list of the pairs is empty exactly when the change strategy lists no change mode
with one change output for any attempt of the list. -/
theorem allNotesPairs_eq_nil_iff (sc : SearchContext) (lists : SearchLists) :
    sc.allNotesPairs lists = [] ↔
      ∀ a ∈ sc.attempts lists, ∀ m ∈ sc.changeModes a.kind a.sources, ¬ m.IsOneOutput := by
  rw [List.eq_nil_iff_forall_not_mem]
  constructor
  · intro h a ha m hm hone
    exact h (a, m) ((sc.mem_allNotesPairs_iff lists (a, m)).mpr ⟨ha, hm, hone⟩)
  · intro h p hp
    obtain ⟨ha, hm, hone⟩ := (sc.mem_allNotesPairs_iff lists p).mp hp
    exact h p.1 ha p.2 hm hone

/-- No pair under the guarantees. Under the guarantees, the list of the pairs is empty exactly when
the list of the attempts is empty. -/
theorem allNotesPairs_eq_nil_iff_of_guarantees (hg : sc.Guarantees) (lists : SearchLists) :
    sc.allNotesPairs lists = [] ↔ sc.attempts lists = [] := by
  rw [allNotesPairs_eq_nil_iff]
  constructor
  · intro h
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro a ha
    obtain ⟨m, hm⟩ := List.exists_mem_of_ne_nil _ (changeModes_ne_nil_of_mem_attempts ha)
    exact h a ha m hm (hg.oneOutput a.kind a.sources m hm)
  · intro h a ha
    rw [h] at ha
    exact absurd ha List.not_mem_nil

end SearchContext

end InputSelection
