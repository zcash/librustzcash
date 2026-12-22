import InputSelection.RunResults

/-!
# Sequences of searches, and the steps of a search within an attempt

This module defines a search without a result that keeps the record (`AttemptRun.start`), the end
of a search with an error when one is given (`AttemptRun.ofError?`), and a sequence of searches
(`AttemptRun.seq`): the wallet runs each search with the record after the searches before it, and
stops at the first search with a result or an error.

A search within an attempt goes through steps (`AttemptStep`). A step is the error of a search for
a least count, with which the wallet ends the search within the attempt, or a list of candidates,
each as its notes in each value pool, that the wallet evaluates in order (`SearchContext.runStep`).
The candidates of a list of steps are the candidates of its steps up to the first error
(`AttemptStep.candidatesOf`), and the first error is `AttemptStep.firstError?`. The steps do not
depend on the record: the wallet computes a step from the note lists, the fixed context and the
attempt, and the record enters only the run of the step.

The module holds these theorems:

* the sequence of searches: its value for no search, for a first search and for two lists of
  searches, and the sequence of sequences (`AttemptRun.seq_nil`, `AttemptRun.seq_cons`,
  `AttemptRun.seq_append`, `AttemptRun.seq_map_seq`); it has no result exactly when every search
  has no result when it runs (`AttemptRun.seq_outcome_eq_noResult_iff`); a result or an error is
  that of one search, run with the record after the searches before it, which have no result
  (`AttemptRun.seq_eq_of_ne_noResult`, `AttemptRun.seq_result`, `AttemptRun.seq_error`); and the
  record after it, for searches whose outcome does not depend on the record and that keep a record
  they are given (`AttemptRun.seq_record_eq_or`);
* the sequence of the runs of a list of steps is the run over the candidates of the steps, followed
  by the first error if the run has no result (`SearchContext.seq_map_runStep`);
* so the outcome of the sequence does not depend on the record
  (`SearchContext.seq_map_runStep_outcome_eq`); the record after the sequence is the record given
  to it when it holds one, and otherwise the first record that an evaluated candidate sets
  (`SearchContext.seq_map_runStep_record`); the
  sequence has a result exactly when the run over the candidates has one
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

namespace AttemptRun

/-! ## A search without a result, and a sequence of searches -/

/-- The value of a search without a result that keeps the record. The argument `record` is the
record before the search. The outcome is `.noResult`, and the record is `record`. -/
def start (record : Option DustRecord) : AttemptRun :=
  { outcome := .noResult, record := record }

/-- The value `start record` followed by a further search is the further search with `record`. -/
theorem start_andThen (record : Option DustRecord) (k : Option DustRecord → AttemptRun) :
    (start record).andThen k = k record :=
  rfl

/-- A search followed by `start` has the value of the search. -/
theorem andThen_start (r : AttemptRun) : r.andThen start = r := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h, start]
    cases r
    rw [AttemptRun.mk.injEq]
    exact ⟨h.symm, rfl⟩
  · exact andThen_of_ne h start

/-- The value of a search that ends with an error when an error is given. The argument `e?` is
the error, if any, and `record` is the record before the search. The result is `start record` for
`none`, and `ofError e record` for `some e`. -/
def ofError? : Option SearchError → Option DustRecord → AttemptRun
  | none, record => start record
  | some e, record => ofError e record

/-- The record after a search followed by `ofError? e?` is the record after the search. -/
theorem andThen_ofError?_record (r : AttemptRun) (e? : Option SearchError) :
    (r.andThen (ofError? e?)).record = r.record := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h]
    cases e? with
    | none => rfl
    | some e => rfl
  · rw [andThen_of_ne h]

/-- A sequence of searches. The argument `steps` holds the searches, each as a function of the
record before it, in order, and `record` is the record before the first search. The result is the
left fold of `andThen` over `steps` from `start record`. The wallet runs each search with the record
after the searches before it, and stops at the first search with a result or an error. -/
def seq (steps : List (Option DustRecord → AttemptRun)) (record : Option DustRecord) :
    AttemptRun :=
  steps.foldl andThen (start record)

/-- The fold of `andThen` over `steps` from a value `r` is `r` followed by the sequence of the
searches of `steps`. -/
theorem foldl_andThen (steps : List (Option DustRecord → AttemptRun)) :
    ∀ r : AttemptRun, steps.foldl andThen r = r.andThen (seq steps) := by
  induction steps with
  | nil =>
    intro r
    rw [List.foldl_nil]
    exact (andThen_start r).symm
  | cons k rest ih =>
    intro r
    have hseq : (fun record => (k record).andThen (seq rest)) = seq (k :: rest) := by
      funext record
      rw [seq, List.foldl_cons, start_andThen, ih]
    rw [List.foldl_cons, ih, andThen_assoc, hseq]

/-- The sequence of no search is `start record`. -/
theorem seq_nil (record : Option DustRecord) : seq [] record = start record :=
  rfl

/-- The sequence of `k :: steps` is the search `k` with the record, followed by the sequence of
`steps`. -/
theorem seq_cons (k : Option DustRecord → AttemptRun)
    (steps : List (Option DustRecord → AttemptRun)) (record : Option DustRecord) :
    seq (k :: steps) record = (k record).andThen (seq steps) := by
  rw [seq, List.foldl_cons, start_andThen, foldl_andThen]

/-- The sequence of `l₁ ++ l₂` is the sequence of `l₁`, followed by the sequence of `l₂`. -/
theorem seq_append (l₁ l₂ : List (Option DustRecord → AttemptRun)) (record : Option DustRecord) :
    seq (l₁ ++ l₂) record = (seq l₁ record).andThen (seq l₂) := by
  rw [seq, List.foldl_append, ← seq, foldl_andThen]

/-- A sequence of sequences is the sequence of their searches in order. For a list `l` and a list of
searches `f i` for each element `i` of `l`, the sequence of the sequences `seq (f i)` is the
sequence of `l.flatMap f`. -/
theorem seq_map_seq {ι : Type} (f : ι → List (Option DustRecord → AttemptRun)) :
    ∀ (l : List ι) (record : Option DustRecord),
      seq (l.map fun i => seq (f i)) record = seq (l.flatMap f) record
  | [], _ => rfl
  | i :: rest, record => by
    have hrest : seq (rest.map fun i => seq (f i)) = seq (rest.flatMap f) :=
      funext (seq_map_seq f rest)
    rw [List.map_cons, seq_cons, List.flatMap_cons, seq_append, hrest]

/-- The sequence has no result exactly when every search has no result when it runs: for every
search `k` of `steps`, with the searches `pre` before it, `k` with the record after the sequence of
`pre` has the outcome `.noResult`. -/
theorem seq_outcome_eq_noResult_iff :
    ∀ (steps : List (Option DustRecord → AttemptRun)) (record : Option DustRecord),
      (seq steps record).outcome = .noResult ↔
        ∀ pre k post, steps = pre ++ k :: post → (k (seq pre record).record).outcome = .noResult
  | [], _ => ⟨fun _ pre k post h => absurd h.symm
      (List.append_ne_nil_of_right_ne_nil pre (List.cons_ne_nil k post)), fun _ => rfl⟩
  | k :: rest, record => by
    rw [seq_cons]
    by_cases hk : (k record).outcome = .noResult
    · rw [andThen_of_noResult hk, seq_outcome_eq_noResult_iff rest]
      constructor
      · intro h pre k' post hsplit
        cases pre with
        | nil =>
          obtain ⟨hkk, _⟩ := List.cons.inj hsplit
          rw [← hkk]
          exact hk
        | cons p pre' =>
          obtain ⟨hkp, hrest⟩ := List.cons.inj hsplit
          rw [seq_cons, ← hkp, andThen_of_noResult hk]
          exact h pre' k' post hrest
      · intro h pre k' post hsplit
        have hk' := h (k :: pre) k' post (by rw [hsplit]; rfl)
        rw [seq_cons, andThen_of_noResult hk] at hk'
        exact hk'
    · rw [andThen_of_ne hk]
      exact ⟨fun h => absurd h hk, fun h => absurd (h [] k rest rfl) hk⟩

/-- A sequence with a result or an error has the value of one of its searches. If the outcome of
the sequence is not `.noResult`, then `steps` is `pre ++ k :: post`, the sequence of `pre` has no
result, and the sequence has the value of `k` with the record after the sequence of `pre`, whose
outcome is not `.noResult`. -/
theorem seq_eq_of_ne_noResult :
    ∀ (steps : List (Option DustRecord → AttemptRun)) (record : Option DustRecord),
      (seq steps record).outcome ≠ .noResult →
        ∃ pre k post, steps = pre ++ k :: post ∧ (seq pre record).outcome = .noResult ∧
          (k (seq pre record).record).outcome ≠ .noResult ∧
          seq steps record = k (seq pre record).record
  | [], _, h => absurd rfl h
  | k :: rest, record, h => by
    rw [seq_cons] at h ⊢
    by_cases hk : (k record).outcome = .noResult
    · rw [andThen_of_noResult hk] at h ⊢
      obtain ⟨pre, k', post, hsplit, hpre, hk', heq⟩ := seq_eq_of_ne_noResult rest _ h
      have hseq : seq (k :: pre) record = seq pre (k record).record := by
        rw [seq_cons, andThen_of_noResult hk]
      refine ⟨k :: pre, k', post, by rw [hsplit]; rfl, ?_, ?_, ?_⟩
      · rw [hseq]
        exact hpre
      · rw [hseq]
        exact hk'
      · rw [hseq]
        exact heq
    · rw [andThen_of_ne hk]
      exact ⟨[], k, rest, rfl, rfl, hk, rfl⟩

/-- A result of the sequence is a result of one of its searches. If the sequence returns
`.result notes m b`, then `steps` is `pre ++ k :: post`, the sequence of `pre` has no result, and
`k` with the record after the sequence of `pre` returns `.result notes m b`. -/
theorem seq_result {steps : List (Option DustRecord → AttemptRun)} {record : Option DustRecord}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : (seq steps record).outcome = .result notes m b) :
    ∃ pre k post, steps = pre ++ k :: post ∧ (seq pre record).outcome = .noResult ∧
      (k (seq pre record).record).outcome = .result notes m b := by
  obtain ⟨pre, k, post, hsplit, hpre, _, heq⟩ :=
    seq_eq_of_ne_noResult steps record (fun h' => AttemptOutcome.noConfusion (h.symm.trans h'))
  rw [heq] at h
  exact ⟨pre, k, post, hsplit, hpre, h⟩

/-- An error of the sequence is an error of one of its searches. If the sequence returns
`.error e`, then `steps` is `pre ++ k :: post`, the sequence of `pre` has no result, and `k` with
the record after the sequence of `pre` returns `.error e`, with the record of the sequence. -/
theorem seq_error {steps : List (Option DustRecord → AttemptRun)} {record : Option DustRecord}
    {e : SearchError} (h : (seq steps record).outcome = .error e) :
    ∃ pre k post, steps = pre ++ k :: post ∧ (seq pre record).outcome = .noResult ∧
      (k (seq pre record).record).outcome = .error e ∧
      (seq steps record).record = (k (seq pre record).record).record := by
  obtain ⟨pre, k, post, hsplit, hpre, _, heq⟩ :=
    seq_eq_of_ne_noResult steps record (fun h' => AttemptOutcome.noConfusion (h.symm.trans h'))
  rw [heq] at h ⊢
  exact ⟨pre, k, post, hsplit, hpre, h, rfl⟩

/-- The record after the sequence. Let every search of `steps` have an outcome that does not depend
on the record it is given, and keep the record it is given when it holds one: the record after `k`
with `r` is `r.or` the record after `k` with no record. Then the record after the sequence with
`record` is `record.or` the record after the sequence with no record. -/
theorem seq_record_eq_or :
    ∀ (steps : List (Option DustRecord → AttemptRun)),
      (∀ k ∈ steps, ∀ r r' : Option DustRecord, (k r).outcome = (k r').outcome) →
      (∀ k ∈ steps, ∀ r : Option DustRecord, (k r).record = r.or (k none).record) →
      ∀ record : Option DustRecord, (seq steps record).record = record.or (seq steps none).record
  | [], _, _, record => by rw [seq_nil, seq_nil, start, start, Option.or_none]
  | k :: rest, hout, hrec, record => by
    have hout' : ∀ k' ∈ rest, ∀ r r' : Option DustRecord, (k' r).outcome = (k' r').outcome :=
      fun k' hk' => hout k' (List.mem_cons_of_mem k hk')
    have hrec' : ∀ k' ∈ rest, ∀ r : Option DustRecord, (k' r).record = r.or (k' none).record :=
      fun k' hk' => hrec k' (List.mem_cons_of_mem k hk')
    have hk := hrec k List.mem_cons_self record
    rw [seq_cons, seq_cons]
    by_cases hnone : (k none).outcome = .noResult
    · have hrecord : (k record).outcome = .noResult :=
        (hout k List.mem_cons_self record none).trans hnone
      rw [andThen_of_noResult hrecord, andThen_of_noResult hnone,
        seq_record_eq_or rest hout' hrec' (k record).record,
        seq_record_eq_or rest hout' hrec' (k none).record, hk, Option.or_assoc]
    · have hrecord : (k record).outcome ≠ .noResult := fun h =>
        hnone ((hout k List.mem_cons_self none record).trans h)
      rw [andThen_of_ne hrecord, andThen_of_ne hnone]
      exact hk

end AttemptRun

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
second argument, and `record` is the record before the step. For the step `.error e`, the result is
`AttemptRun.ofError e record`: the search ends with `e` and keeps the record. For the step `.ok l`,
the result is the run over the candidates `l` with `record` (`SearchContext.runCandidates`). -/
def runStep (sc : SearchContext) (a : Attempt) : AttemptStep → Option DustRecord → AttemptRun
  | .error e, record => AttemptRun.ofError e record
  | .ok l, record => sc.runCandidates a l record

/-- The sequence of the runs of a list of steps is the run over the candidates of the steps,
followed by the first error of the steps when that run has no result. The run is over
`AttemptStep.candidatesOf steps` with `record`, and the further search after it
(`AttemptRun.andThen`) is `AttemptRun.ofError? (AttemptStep.firstError? steps)`. -/
theorem seq_map_runStep (sc : SearchContext) (a : Attempt) :
    ∀ (steps : List AttemptStep) (record : Option DustRecord),
      AttemptRun.seq (steps.map (sc.runStep a)) record =
        (sc.runCandidates a (AttemptStep.candidatesOf steps) record).andThen
          (AttemptRun.ofError? (AttemptStep.firstError? steps))
  | [], _ => rfl
  | .error e :: rest, record => by
    rw [List.map_cons, AttemptRun.seq_cons, runStep, AttemptRun.ofError_andThen]
    rfl
  | .ok l :: rest, record => by
    have hrest : AttemptRun.seq (rest.map (sc.runStep a)) = fun r =>
        (sc.runCandidates a (AttemptStep.candidatesOf rest) r).andThen
          (AttemptRun.ofError? (AttemptStep.firstError? rest)) :=
      funext (seq_map_runStep sc a rest)
    rw [List.map_cons, AttemptRun.seq_cons, runStep, hrest, AttemptStep.candidatesOf,
      AttemptStep.firstError?, runCandidates_append, AttemptRun.andThen_assoc]

/-- The outcome of the sequence of the runs of a list of steps does not depend on the record that
it is given: the sequences from `r` and from `r'` have the same outcome. -/
theorem seq_map_runStep_outcome_eq (sc : SearchContext) (a : Attempt) (steps : List AttemptStep)
    (r r' : Option DustRecord) :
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

/-- The record after the sequence of the runs of a list of steps that starts with `record` is
`record` when `record` holds a record. Otherwise it is the record of the first candidate that the
wallet evaluates, in the order of the candidates of the steps, whose evaluation sets one. -/
theorem seq_map_runStep_record (sc : SearchContext) (a : Attempt) (steps : List AttemptStep)
    (record : Option DustRecord) :
    (AttemptRun.seq (steps.map (sc.runStep a)) record).record =
      record.or ((sc.runEvaluated a (AttemptStep.candidatesOf steps)).findSome?
        (sc.candidateRecord a)) := by
  rw [seq_map_runStep, AttemptRun.andThen_ofError?_record, runCandidates_record]

/-- The sequence of the runs of a list of steps has the outcome `.result notes m b` exactly when the
run over the candidates of the steps has it. -/
theorem seq_map_runStep_outcome_eq_result_iff (sc : SearchContext) (a : Attempt)
    (steps : List AttemptStep) (record : Option DustRecord) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) :
    (AttemptRun.seq (steps.map (sc.runStep a)) record).outcome = .result notes m b ↔
      (sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .result notes m b := by
  rw [seq_map_runStep]
  by_cases h : (sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .noResult
  · rw [AttemptRun.andThen_of_noResult h, h]
    cases AttemptStep.firstError? steps with
    | none => exact ⟨fun h' => (nomatch h'), fun h' => (nomatch h')⟩
    | some e => exact ⟨fun h' => (nomatch h'), fun h' => (nomatch h')⟩
  · rw [AttemptRun.andThen_of_ne h]

/-- The sequence of the runs of a list of steps has no result exactly when the run over the
candidates of the steps has no result and no step is an error. -/
theorem seq_map_runStep_outcome_eq_noResult_iff (sc : SearchContext) (a : Attempt)
    (steps : List AttemptStep) (record : Option DustRecord) :
    (AttemptRun.seq (steps.map (sc.runStep a)) record).outcome = .noResult ↔
      (sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .noResult ∧
        AttemptStep.firstError? steps = none := by
  rw [seq_map_runStep]
  by_cases h : (sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .noResult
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
    (steps : List AttemptStep) (record : Option DustRecord) (e : SearchError) :
    (AttemptRun.seq (steps.map (sc.runStep a)) record).outcome = .error e ↔
      (sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .error e ∨
        ((sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .noResult ∧
          AttemptStep.firstError? steps = some e) := by
  rw [seq_map_runStep]
  by_cases h : (sc.runCandidates a (AttemptStep.candidatesOf steps) record).outcome = .noResult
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
