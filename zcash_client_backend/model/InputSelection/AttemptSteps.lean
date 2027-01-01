import InputSelection.AttemptSequence

/-!
# The steps of a search within an attempt

A search within an attempt goes through steps (`AttemptStep`). A step is the error of a search for a
least count, with which the wallet ends the search within the attempt, or a list of candidates, each
as its notes in each value pool, that the wallet evaluates in order (`SearchContext.runStep`). The
candidates of a list of steps are the candidates of its steps up to the first error
(`AttemptStep.candidatesOf`), and the first error is `AttemptStep.firstError?`. The steps do not
depend on the records: the wallet computes a step from the note lists, the fixed context and the
attempt, and the records enter only the run of the step.

The module holds these theorems:

* the sequence of the runs of a list of steps is the run over the candidates of the steps, followed
  by the first error if the run has no result (`SearchContext.seq_map_runStep`);
* so the outcome of the sequence does not depend on the records
  (`SearchContext.seq_map_runStep_outcome_eq`); the record of a kind after the sequence is the
  record of that kind given to it, if any, and otherwise the first record of that kind that an
  evaluated candidate sets (`SearchContext.seq_map_runStep_record`); the sequence has a result
  exactly when the run over the candidates has one
  (`SearchContext.seq_map_runStep_outcome_eq_result_iff`); it has no result exactly when the run
  over the candidates has none and no step is an error
  (`SearchContext.seq_map_runStep_outcome_eq_noResult_iff`); and it ends with an error exactly when
  the run over the candidates does, or the run has no result and a step is an error, the first of
  them with that error (`SearchContext.seq_map_runStep_outcome_eq_error_iff`);
* the candidates and the first error of the steps (`AttemptStep.candidatesOf_append_of_none`,
  `AttemptStep.firstError?_eq_some_iff`, `AttemptStep.exists_of_firstError?_map_eq_some` and the
  theorems after them).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The steps of a search within an attempt -/

/-- A step of a search within an attempt. A step is the error `.error e` of a search for a least
count, with which the wallet ends the search within the attempt, or the notes `.ok l` of a list of
candidates, each as its notes in each value pool, that the wallet evaluates in order. -/
abbrev AttemptStep : Type :=
  Except SearchError (List (Pool → List Note))

namespace AttemptStep

/-- The candidates of a list of steps, up to the first error. The argument is the list of steps.
The result is the concatenation of the lists of candidates of the steps before the first step that
is an error, in order. -/
def candidatesOf : List AttemptStep → List (Pool → List Note)
  | [] => []
  | .error _ :: _ => []
  | .ok l :: rest => l ++ candidatesOf rest

/-- The first error of a list of steps. The argument is the list of steps. The result is `some e`
for the first step `.error e` of the list, and `none` when no step is an error. -/
def firstError? : List AttemptStep → Option SearchError
  | [] => none
  | .error e :: _ => some e
  | .ok _ :: rest => firstError? rest

/-- A list of steps has no error exactly when every step of the list is a list of candidates. -/
theorem firstError?_eq_none_iff :
    ∀ steps : List AttemptStep, firstError? steps = none ↔ ∀ s ∈ steps, ∃ l, s = .ok l
  | [] => ⟨fun _ _ h => absurd h List.not_mem_nil, fun _ => rfl⟩
  | .error e :: _ => ⟨fun h => (nomatch h), fun h => by
      obtain ⟨l, hl⟩ := h (.error e) List.mem_cons_self
      nomatch hl⟩
  | .ok l :: rest => by
    show firstError? rest = none ↔ _
    rw [firstError?_eq_none_iff rest]
    constructor
    · intro h s hs
      cases List.mem_cons.mp hs with
      | inl heq => exact ⟨l, heq⟩
      | inr hmem => exact h s hmem
    · intro h s hs
      exact h s (List.mem_cons_of_mem _ hs)

/-- The first error of a list of steps is `e` exactly when the list is `pre ++ .error e :: post`
and no step of `pre` is an error. -/
theorem firstError?_eq_some_iff (e : SearchError) :
    ∀ steps : List AttemptStep, firstError? steps = some e ↔
      ∃ pre post, steps = pre ++ .error e :: post ∧ firstError? pre = none
  | [] => ⟨fun h => (nomatch h), fun ⟨pre, post, h, _⟩ => absurd h.symm
      (List.append_ne_nil_of_right_ne_nil pre (List.cons_ne_nil _ post))⟩
  | .error e' :: rest => by
    constructor
    · intro h
      have he : e' = e := Option.some.inj h
      rw [he]
      exact ⟨[], rest, rfl, rfl⟩
    · intro ⟨pre, post, hsplit, hpre⟩
      cases pre with
      | nil =>
        obtain ⟨he, _⟩ := List.cons.inj hsplit
        rw [he]
        rfl
      | cons s pre' =>
        obtain ⟨hs, _⟩ := List.cons.inj hsplit
        rw [← hs] at hpre
        nomatch hpre
  | .ok l :: rest => by
    show firstError? rest = some e ↔ _
    rw [firstError?_eq_some_iff e rest]
    constructor
    · intro ⟨pre, post, hsplit, hpre⟩
      exact ⟨.ok l :: pre, post, by rw [hsplit]; rfl, hpre⟩
    · intro ⟨pre, post, hsplit, hpre⟩
      cases pre with
      | nil =>
        obtain ⟨hs, _⟩ := List.cons.inj hsplit
        nomatch hs
      | cons s pre' =>
        obtain ⟨hs, hrest⟩ := List.cons.inj hsplit
        rw [← hs] at hpre
        exact ⟨pre', post, hrest, hpre⟩

/-- The candidates of `pre ++ rest`, when no step of `pre` is an error, are the candidates of `pre`
followed by the candidates of `rest`. -/
theorem candidatesOf_append_of_none :
    ∀ {pre : List AttemptStep}, firstError? pre = none → ∀ rest : List AttemptStep,
      candidatesOf (pre ++ rest) = candidatesOf pre ++ candidatesOf rest
  | [], _, _ => rfl
  | .error _ :: _, h, _ => nomatch h
  | .ok l :: pre, h, rest => by
    show l ++ candidatesOf (pre ++ rest) = (l ++ candidatesOf pre) ++ candidatesOf rest
    rw [candidatesOf_append_of_none (pre := pre) h rest, List.append_assoc]

/-- The candidates of `pre ++ .error e :: post`, when no step of `pre` is an error, are the
candidates of `pre`. -/
theorem candidatesOf_append_error {pre : List AttemptStep} (h : firstError? pre = none)
    (e : SearchError) (post : List AttemptStep) :
    candidatesOf (pre ++ .error e :: post) = candidatesOf pre := by
  rw [candidatesOf_append_of_none h, candidatesOf, List.append_nil]

/-- Every candidate of a list of steps is a candidate of a step of the list. -/
theorem exists_of_mem_candidatesOf {notes : Pool → List Note} :
    ∀ {steps : List AttemptStep}, notes ∈ candidatesOf steps → ∃ l, .ok l ∈ steps ∧ notes ∈ l
  | [], h => absurd h List.not_mem_nil
  | .error _ :: _, h => absurd h List.not_mem_nil
  | .ok l :: rest, h => by
    cases List.mem_append.mp h with
    | inl hl => exact ⟨l, List.mem_cons_self, hl⟩
    | inr hrest =>
      obtain ⟨l', hl', hn⟩ := exists_of_mem_candidatesOf hrest
      exact ⟨l', List.mem_cons_of_mem _ hl', hn⟩

/-- In a list of steps without an error, every candidate of a step is a candidate of the list. -/
theorem mem_candidatesOf_of_none {notes : Pool → List Note} {l : List (Pool → List Note)} :
    ∀ {steps : List AttemptStep}, firstError? steps = none → .ok l ∈ steps → notes ∈ l →
      notes ∈ candidatesOf steps
  | [], _, h, _ => absurd h List.not_mem_nil
  | .error _ :: _, h, _, _ => nomatch h
  | .ok l' :: rest, h, hmem, hn => by
    rw [candidatesOf, List.mem_append]
    cases List.mem_cons.mp hmem with
    | inl heq =>
      rw [← Except.ok.inj heq]
      exact Or.inl hn
    | inr hrest => exact Or.inr (mem_candidatesOf_of_none h hrest hn)

/-- The first error of `l₁ ++ l₂` is the first error of `l₁`, or the first error of `l₂` when `l₁`
has none. -/
theorem firstError?_append :
    ∀ l₁ l₂ : List AttemptStep, firstError? (l₁ ++ l₂) = (firstError? l₁).or (firstError? l₂)
  | [], _ => rfl
  | .error _ :: _, _ => rfl
  | .ok _ :: rest, l₂ => firstError?_append rest l₂

/-- The position of the first error of the steps of the elements of a list. Let `g` give the step
of each element. If the first error of `l.map g` is `e`, then `l` is `pre ++ i :: post`, no step of
an element of `pre` is an error, and the step `g i` is `.error e`. -/
theorem exists_of_firstError?_map_eq_some {ι : Type} (g : ι → AttemptStep) {e : SearchError} :
    ∀ {l : List ι}, firstError? (l.map g) = some e →
      ∃ pre i post, l = pre ++ i :: post ∧ firstError? (pre.map g) = none ∧ g i = .error e
  | [], h => nomatch h
  | i :: rest, h => by
    rw [List.map_cons] at h
    cases hg : g i with
    | error e' =>
      rw [hg] at h
      have he : e' = e := Option.some.inj h
      exact ⟨[], i, rest, rfl, rfl, by rw [hg, he]⟩
    | ok l =>
      rw [hg] at h
      obtain ⟨pre, j, post, hsplit, hpre, hj⟩ :=
        exists_of_firstError?_map_eq_some g (h : firstError? (rest.map g) = some e)
      refine ⟨i :: pre, j, post, by rw [hsplit]; rfl, ?_, hj⟩
      show firstError? (g i :: pre.map g) = none
      rw [hg]
      exact hpre

end AttemptStep

namespace SearchContext

variable {sc : SearchContext} {a : Attempt}

/-- The run of a step. The argument `sc` is the fixed context, `a` is the attempt, the step is the
second argument, and `records` holds the records before the step. For the step `.error e`, the
result is `AttemptRun.ofError e records`: the search ends with `e` and keeps the records. For the
step `.ok l`, the result is the run over the candidates `l` with `records`
(`SearchContext.runCandidates`). -/
def runStep (sc : SearchContext) (a : Attempt) : AttemptStep → Records SurplusRecord → AttemptRun
  | .error e, records => AttemptRun.ofError e records
  | .ok l, records => sc.runCandidates a l records

/-- The sequence of the runs of a list of steps is the run over the candidates of the steps,
followed by the first error of the steps when that run has no result. The run is over
`AttemptStep.candidatesOf steps` with `records`, and the further search after it
(`AttemptRun.andThen`) is `AttemptRun.ofError? (AttemptStep.firstError? steps)`. -/
theorem seq_map_runStep (sc : SearchContext) (a : Attempt) :
    ∀ (steps : List AttemptStep) (records : Records SurplusRecord),
      AttemptRun.seq (steps.map (sc.runStep a)) records =
        (sc.runCandidates a (AttemptStep.candidatesOf steps) records).andThen
          (AttemptRun.ofError? (AttemptStep.firstError? steps))
  | [], _ => rfl
  | .error e :: rest, records => by
    rw [List.map_cons, AttemptRun.seq_cons, runStep, AttemptRun.ofError_andThen]
    rfl
  | .ok l :: rest, records => by
    have hrest : AttemptRun.seq (rest.map (sc.runStep a)) = fun r =>
        (sc.runCandidates a (AttemptStep.candidatesOf rest) r).andThen
          (AttemptRun.ofError? (AttemptStep.firstError? rest)) :=
      funext (seq_map_runStep sc a rest)
    rw [List.map_cons, AttemptRun.seq_cons, runStep, hrest, AttemptStep.candidatesOf,
      AttemptStep.firstError?, runCandidates_append, AttemptRun.andThen_assoc]

/-- The outcome of the sequence of the runs of a list of steps does not depend on the records before
the first step: the sequences from `r` and from `r'` have the same outcome. -/
theorem seq_map_runStep_outcome_eq (sc : SearchContext) (a : Attempt) (steps : List AttemptStep)
    (r r' : Records SurplusRecord) :
    (AttemptRun.seq (steps.map (sc.runStep a)) r).outcome =
      (AttemptRun.seq (steps.map (sc.runStep a)) r').outcome := by
  rw [seq_map_runStep, seq_map_runStep]
  have h := runCandidates_outcome_eq sc a (AttemptStep.candidatesOf steps) r r'
  by_cases hn : (sc.runCandidates a (AttemptStep.candidatesOf steps) r).outcome = .noResult
  · rw [AttemptRun.andThen_of_noResult hn, AttemptRun.andThen_of_noResult (h.symm.trans hn)]
    cases AttemptStep.firstError? steps with
    | none => rfl
    | some e => rfl
  · rw [AttemptRun.andThen_of_ne hn, AttemptRun.andThen_of_ne (fun h' => hn (h.trans h'))]
    exact h

/-- The record of the kind `k` after the sequence of the runs of a list of steps that starts with
`records` is that of `records` when `records` has one. Otherwise it is the record of the kind `k` of
the first candidate that the wallet evaluates, in the order of the candidates of the steps, whose
evaluation sets one. -/
theorem seq_map_runStep_record (sc : SearchContext) (a : Attempt) (steps : List AttemptStep)
    (records : Records SurplusRecord) (k : RecordKind) :
    (AttemptRun.seq (steps.map (sc.runStep a)) records).records.get k =
      (records.get k).or ((sc.runEvaluated a (AttemptStep.candidatesOf steps)).findSome?
        fun notes => (sc.candidateRecords a notes).get k) := by
  rw [seq_map_runStep, AttemptRun.andThen_ofError?_records, runCandidates_record]

/-- The sequence of the runs of a list of steps has the outcome `.result notes m b` exactly when the
run over the candidates of the steps has it. -/
theorem seq_map_runStep_outcome_eq_result_iff (sc : SearchContext) (a : Attempt)
    (steps : List AttemptStep) (records : Records SurplusRecord) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    (AttemptRun.seq (steps.map (sc.runStep a)) records).outcome = .result notes m b ↔
      (sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome =
        .result notes m b := by
  rw [seq_map_runStep]
  by_cases h : (sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome = .noResult
  · rw [AttemptRun.andThen_of_noResult h, h]
    cases AttemptStep.firstError? steps with
    | none => exact ⟨fun h' => (nomatch h'), fun h' => (nomatch h')⟩
    | some e => exact ⟨fun h' => (nomatch h'), fun h' => (nomatch h')⟩
  · rw [AttemptRun.andThen_of_ne h]

/-- The sequence of the runs of a list of steps has no result exactly when the run over the
candidates of the steps has no result and no step is an error. -/
theorem seq_map_runStep_outcome_eq_noResult_iff (sc : SearchContext) (a : Attempt)
    (steps : List AttemptStep) (records : Records SurplusRecord) :
    (AttemptRun.seq (steps.map (sc.runStep a)) records).outcome = .noResult ↔
      (sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome = .noResult ∧
        AttemptStep.firstError? steps = none := by
  rw [seq_map_runStep]
  by_cases h : (sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome = .noResult
  · rw [AttemptRun.andThen_of_noResult h]
    cases AttemptStep.firstError? steps with
    | none => exact ⟨fun _ => ⟨h, rfl⟩, fun _ => rfl⟩
    | some e => exact ⟨fun h' => (nomatch h'), fun ⟨_, h'⟩ => (nomatch h')⟩
  · rw [AttemptRun.andThen_of_ne h]
    exact ⟨fun h' => absurd h' h, fun ⟨h', _⟩ => absurd h' h⟩

/-- The sequence of the runs of a list of steps ends with the error `e` exactly when the run over
the candidates of the steps ends with `e`, or that run has no result and the first error of the
steps is `e`. -/
theorem seq_map_runStep_outcome_eq_error_iff (sc : SearchContext) (a : Attempt)
    (steps : List AttemptStep) (records : Records SurplusRecord) (e : SearchError) :
    (AttemptRun.seq (steps.map (sc.runStep a)) records).outcome = .error e ↔
      (sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome = .error e ∨
        ((sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome = .noResult ∧
          AttemptStep.firstError? steps = some e) := by
  rw [seq_map_runStep]
  by_cases h : (sc.runCandidates a (AttemptStep.candidatesOf steps) records).outcome = .noResult
  · rw [AttemptRun.andThen_of_noResult h, h]
    cases AttemptStep.firstError? steps with
    | none =>
      exact ⟨fun h' => (nomatch h'), fun h' => h'.elim (fun h'' => nomatch h'')
        fun ⟨_, h''⟩ => (nomatch h'')⟩
    | some e' =>
      refine ⟨fun h' => Or.inr ⟨rfl, ?_⟩, fun h' => ?_⟩
      · rw [AttemptOutcome.error.inj h']
      · cases h' with
        | inl h'' => nomatch h''
        | inr h'' =>
          rw [Option.some.inj h''.2]
          rfl
  · rw [AttemptRun.andThen_of_ne h]
    exact ⟨Or.inl, fun h' => h'.elim id fun ⟨h'', _⟩ => absurd h'' h⟩

end SearchContext

end InputSelection
