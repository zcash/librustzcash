import InputSelection.RoundsSearch

/-!
# The pairs of the all-notes calls

When the search over the attempts of a request has no result and no record, the wallet makes the
all-notes calls to find the reason of its report. This module defines the pairs of an attempt and a
change mode for which the wallet makes such a call (`SearchContext.allNotesPairs`).

A pair holds an attempt of the report (`SearchContext.reportAttempts`) and a change mode that the
change strategy lists for the kind and the source summary of the attempt and that is not a split
(`SearchContext.baseModes`). The pairs come in the order of the attempts, and for one attempt in the
order of the change strategy. The call for a pair is in the module `ReportCalls`.

The module holds these theorems: membership (`SearchContext.mem_allNotesPairs_iff`), the order
(`SearchContext.allNotesPairs_eq_of_reportAttempts_eq`), and the condition for no pair
(`SearchContext.allNotesPairs_eq_nil_iff`, and under the guarantees
`SearchContext.allNotesPairs_eq_nil_iff_of_guarantees`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The pairs -/

/-- The listed change modes that are not splits. The argument `sc` is the fixed context, `k` is the
kind of an attempt, and `src` is a source summary. The result holds the change modes of
`sc.listedModes k src` that are not splits, in the order of the change strategy. -/
def baseModes (sc : SearchContext) (k : AttemptKind) (src : SourceSummary) : List ChangeMode :=
  (sc.listedModes k src).filter fun m => decide (¬ m.IsSplit)

/-- The pairs of a list of attempts. The argument `sc` is the fixed context, and `l` is a list of
attempts. The result holds, for each attempt `a` of `l` in order, the pair `(a, m)` for each change
mode `m` of `sc.baseModes a.kind a.sourceSummary` in order. -/
def pairsFrom (sc : SearchContext) (l : List Attempt) : List (Attempt × ChangeMode) :=
  l.flatMap fun a => (sc.baseModes a.kind a.sourceSummary).map (Prod.mk a)

/-- The pairs of the all-notes calls. The argument `sc` is the fixed context, and `lists` is the
note lists of the search. The result is the pairs of the attempts of the report,
`sc.pairsFrom (sc.reportAttempts lists)`: for each group of lock classes, the attempts of its last
round. Each pair holds an attempt and a change mode that is not a split that the change strategy
lists for that attempt. -/
def allNotesPairs (sc : SearchContext) (lists : SearchLists) : List (Attempt × ChangeMode) :=
  sc.pairsFrom (sc.reportAttempts lists)

variable {sc : SearchContext} {lists : SearchLists}

/-- A change mode is in `sc.baseModes k src` exactly when the change strategy lists it for `k` and
`src` and it is not a split. -/
theorem mem_baseModes_iff (sc : SearchContext) (k : AttemptKind) (src : SourceSummary)
    (m : ChangeMode) :
    m ∈ sc.baseModes k src ↔ m ∈ sc.listedModes k src ∧ ¬ m.IsSplit := by
  rw [baseModes, List.mem_filter, decide_eq_true_iff]

/-- The pairs of `a :: l` are the pairs of `a`, in the order of the change strategy, followed by the
pairs of `l`. -/
theorem pairsFrom_cons (sc : SearchContext) (a : Attempt) (l : List Attempt) :
    sc.pairsFrom (a :: l) =
      (sc.baseModes a.kind a.sourceSummary).map (Prod.mk a) ++ sc.pairsFrom l :=
  List.flatMap_cons

/-- The pairs of `l ++ l'` are the pairs of `l` followed by the pairs of `l'`. -/
theorem pairsFrom_append (sc : SearchContext) (l l' : List Attempt) :
    sc.pairsFrom (l ++ l') = sc.pairsFrom l ++ sc.pairsFrom l' :=
  List.flatMap_append

/-- A pair is in `sc.pairsFrom l` exactly when its attempt is in `l` and its change mode is in
`sc.baseModes` for the kind and the source summary of its attempt. -/
theorem mem_pairsFrom_iff (sc : SearchContext) (l : List Attempt) (p : Attempt × ChangeMode) :
    p ∈ sc.pairsFrom l ↔ p.1 ∈ l ∧ p.2 ∈ sc.baseModes p.1.kind p.1.sourceSummary := by
  rw [pairsFrom, List.mem_flatMap]
  constructor
  · intro ⟨a, ha, hp⟩
    obtain ⟨m, hm, hpm⟩ := List.mem_map.mp hp
    rw [← hpm]
    exact ⟨ha, hm⟩
  · intro ⟨ha, hm⟩
    exact ⟨p.1, ha, List.mem_map.mpr ⟨p.2, hm, rfl⟩⟩

/-- The pairs of the all-notes calls. A pair is in `sc.allNotesPairs lists` exactly when its attempt
is an attempt of the report, the change strategy lists its change mode for the kind and the source
summary of its attempt, and its change mode is not a split. -/
theorem mem_allNotesPairs_iff (sc : SearchContext) (lists : SearchLists)
    (p : Attempt × ChangeMode) :
    p ∈ sc.allNotesPairs lists ↔
      p.1 ∈ sc.reportAttempts lists ∧ p.2 ∈ sc.listedModes p.1.kind p.1.sourceSummary ∧
        ¬ p.2.IsSplit := by
  rw [allNotesPairs, mem_pairsFrom_iff, mem_baseModes_iff]

/-- The order of the pairs. If the list of the attempts of the report is `pre ++ a :: post`, then
the pairs are the pairs of the attempts of `pre`, then the pairs of `a` in the order of the change
strategy, then the pairs of the attempts of `post`. -/
theorem allNotesPairs_eq_of_reportAttempts_eq {pre post : List Attempt} {a : Attempt}
    (h : sc.reportAttempts lists = pre ++ a :: post) :
    sc.allNotesPairs lists =
      sc.pairsFrom pre ++ (sc.baseModes a.kind a.sourceSummary).map (Prod.mk a) ++
        sc.pairsFrom post := by
  rw [allNotesPairs, h, pairsFrom_append, pairsFrom_cons, List.append_assoc]

/-- No pair. The list of the pairs is empty exactly when the change strategy lists no change mode
that is not a split for any attempt of the report. -/
theorem allNotesPairs_eq_nil_iff (sc : SearchContext) (lists : SearchLists) :
    sc.allNotesPairs lists = [] ↔
      ∀ a ∈ sc.reportAttempts lists, ∀ m ∈ sc.listedModes a.kind a.sourceSummary, m.IsSplit := by
  rw [List.eq_nil_iff_forall_not_mem]
  constructor
  · intro h a ha m hm
    exact Decidable.byContradiction fun hnot =>
      h (a, m) ((sc.mem_allNotesPairs_iff lists (a, m)).mpr ⟨ha, hm, hnot⟩)
  · intro h p hp
    obtain ⟨ha, hm, hnot⟩ := (sc.mem_allNotesPairs_iff lists p).mp hp
    exact hnot (h p.1 ha p.2 hm)

/-- No pair under the guarantees. Under the guarantees, the list of the pairs is empty exactly when
the report has no attempt. -/
theorem allNotesPairs_eq_nil_iff_of_guarantees (hg : sc.Guarantees) (lists : SearchLists) :
    sc.allNotesPairs lists = [] ↔ sc.reportAttempts lists = [] := by
  rw [allNotesPairs_eq_nil_iff]
  constructor
  · intro h
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro a ha
    obtain ⟨m, hm⟩ := List.exists_mem_of_ne_nil _
      (changeModes_ne_nil_of_mem_attempts (mem_attempts_of_mem_reportAttempts ha))
    exact (hg.baseLists a.kind a.sourceSummary).noSplit m hm (h a ha m hm)
  · intro h a ha
    rw [h] at ha
    exact absurd ha List.not_mem_nil

end SearchContext

end InputSelection
