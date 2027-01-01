import InputSelection.RunResults

/-!
# Sequences of searches

This module defines a search without a result that keeps the records (`AttemptRun.start`), the end
of a search with an error when one is given (`AttemptRun.ofError?`), and a sequence of searches
(`AttemptRun.seq`): the wallet runs each search with the records after the searches before it, and
stops at the first search with a result or an error.

The module holds the theorems about a sequence of searches:

* its value for no search, for a first search and for two lists of searches, and the sequence of
  sequences (`AttemptRun.seq_nil`, `AttemptRun.seq_cons`, `AttemptRun.seq_append`,
  `AttemptRun.seq_map_seq`); it has no result exactly when every search has no result when it runs
  (`AttemptRun.seq_outcome_eq_noResult_iff`); a result or an error is that of one search, run with
  the records after the searches before it, which have no result
  (`AttemptRun.seq_eq_of_ne_noResult`, `AttemptRun.seq_result`, `AttemptRun.seq_error`); and the
  records after it, for searches whose outcome does not depend on the records and that keep each
  record that they are given (`AttemptRun.seq_records_eq_or`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace AttemptRun

/-! ## A search without a result, and a sequence of searches -/

/-- The value of a search without a result that keeps the records. The argument `records` holds the
records before the search. The outcome is `.noResult`, and the records are `records`. -/
def start (records : Records SurplusRecord) : AttemptRun :=
  { outcome := .noResult, records := records }

/-- The value `start records` followed by a further search is the further search with `records`. -/
theorem start_andThen (records : Records SurplusRecord) (k : Records SurplusRecord → AttemptRun) :
    (start records).andThen k = k records :=
  rfl

/-- A search followed by `start` has the value of the search. -/
theorem andThen_start (r : AttemptRun) : r.andThen start = r := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h, start]
    cases r
    rw [AttemptRun.mk.injEq]
    exact ⟨h.symm, rfl⟩
  · exact andThen_of_ne h start

/-- The value of a search that ends with an error when an error is given. The argument `e?` is the
error, if any, and `records` holds the records before the search. The result is `start records` for
`none`, and `ofError e records` for `some e`. -/
def ofError? : Option SearchError → Records SurplusRecord → AttemptRun
  | none, records => start records
  | some e, records => ofError e records

/-- The records after a search followed by `ofError? e?` are the records after the search. -/
theorem andThen_ofError?_records (r : AttemptRun) (e? : Option SearchError) :
    (r.andThen (ofError? e?)).records = r.records := by
  by_cases h : r.outcome = .noResult
  · rw [andThen_of_noResult h]
    cases e? with
    | none => rfl
    | some e => rfl
  · rw [andThen_of_ne h]

/-- A sequence of searches. The argument `steps` holds the searches, each as a function of the
records before it, in order, and `records` holds the records before the first search. The result is
the left fold of `andThen` over `steps` from `start records`. The wallet runs each search with the
records after the searches before it, and stops at the first search with a result or an error. -/
def seq (steps : List (Records SurplusRecord → AttemptRun)) (records : Records SurplusRecord) :
    AttemptRun :=
  steps.foldl andThen (start records)

/-- The fold of `andThen` over `steps` from a value `r` is `r` followed by the sequence of the
searches of `steps`. -/
theorem foldl_andThen (steps : List (Records SurplusRecord → AttemptRun)) :
    ∀ r : AttemptRun, steps.foldl andThen r = r.andThen (seq steps) := by
  induction steps with
  | nil =>
    intro r
    rw [List.foldl_nil]
    exact (andThen_start r).symm
  | cons k rest ih =>
    intro r
    have hseq : (fun records => (k records).andThen (seq rest)) = seq (k :: rest) := by
      funext records
      rw [seq, List.foldl_cons, start_andThen, ih]
    rw [List.foldl_cons, ih, andThen_assoc, hseq]

/-- The sequence of no search is `start records`. -/
theorem seq_nil (records : Records SurplusRecord) : seq [] records = start records :=
  rfl

/-- The sequence of `k :: steps` is the search `k` with `records`, followed by the sequence of
`steps`. -/
theorem seq_cons (k : Records SurplusRecord → AttemptRun)
    (steps : List (Records SurplusRecord → AttemptRun)) (records : Records SurplusRecord) :
    seq (k :: steps) records = (k records).andThen (seq steps) := by
  rw [seq, List.foldl_cons, start_andThen, foldl_andThen]

/-- The sequence of `l₁ ++ l₂` is the sequence of `l₁`, followed by the sequence of `l₂`. -/
theorem seq_append (l₁ l₂ : List (Records SurplusRecord → AttemptRun))
    (records : Records SurplusRecord) :
    seq (l₁ ++ l₂) records = (seq l₁ records).andThen (seq l₂) := by
  rw [seq, List.foldl_append, ← seq, foldl_andThen]

/-- A sequence of sequences is the sequence of their searches in order. For a list `l` and a list of
searches `f i` for each element `i` of `l`, the sequence of the sequences `seq (f i)` is the
sequence of `l.flatMap f`. -/
theorem seq_map_seq {ι : Type} (f : ι → List (Records SurplusRecord → AttemptRun)) :
    ∀ (l : List ι) (records : Records SurplusRecord),
      seq (l.map fun i => seq (f i)) records = seq (l.flatMap f) records
  | [], _ => rfl
  | i :: rest, records => by
    have hrest : seq (rest.map fun i => seq (f i)) = seq (rest.flatMap f) :=
      funext (seq_map_seq f rest)
    rw [List.map_cons, seq_cons, List.flatMap_cons, seq_append, hrest]

/-- The sequence has no result exactly when every search has no result when it runs: for every
search `k` of `steps`, with the searches `pre` before it, `k` with the records after the sequence of
`pre` has the outcome `.noResult`. -/
theorem seq_outcome_eq_noResult_iff :
    ∀ (steps : List (Records SurplusRecord → AttemptRun)) (records : Records SurplusRecord),
      (seq steps records).outcome = .noResult ↔
        ∀ pre k post, steps = pre ++ k :: post → (k (seq pre records).records).outcome = .noResult
  | [], _ => ⟨fun _ pre k post h => absurd h.symm
      (List.append_ne_nil_of_right_ne_nil pre (List.cons_ne_nil k post)), fun _ => rfl⟩
  | k :: rest, records => by
    rw [seq_cons]
    by_cases hk : (k records).outcome = .noResult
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

/-- A sequence with a result or an error has the value of one of its searches. If the outcome of the
sequence is not `.noResult`, then `steps` is `pre ++ k :: post`, the sequence of `pre` has no
result, and the sequence has the value of `k` with the records after the sequence of `pre`, whose
outcome is not `.noResult`. -/
theorem seq_eq_of_ne_noResult :
    ∀ (steps : List (Records SurplusRecord → AttemptRun)) (records : Records SurplusRecord),
      (seq steps records).outcome ≠ .noResult →
        ∃ pre k post, steps = pre ++ k :: post ∧ (seq pre records).outcome = .noResult ∧
          (k (seq pre records).records).outcome ≠ .noResult ∧
          seq steps records = k (seq pre records).records
  | [], _, h => absurd rfl h
  | k :: rest, records, h => by
    rw [seq_cons] at h ⊢
    by_cases hk : (k records).outcome = .noResult
    · rw [andThen_of_noResult hk] at h ⊢
      obtain ⟨pre, k', post, hsplit, hpre, hk', heq⟩ := seq_eq_of_ne_noResult rest _ h
      have hseq : seq (k :: pre) records = seq pre (k records).records := by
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
`k` with the records after the sequence of `pre` returns `.result notes m b`. -/
theorem seq_result {steps : List (Records SurplusRecord → AttemptRun)}
    {records : Records SurplusRecord}
    {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}
    (h : (seq steps records).outcome = .result notes m b) :
    ∃ pre k post, steps = pre ++ k :: post ∧ (seq pre records).outcome = .noResult ∧
      (k (seq pre records).records).outcome = .result notes m b := by
  obtain ⟨pre, k, post, hsplit, hpre, _, heq⟩ :=
    seq_eq_of_ne_noResult steps records (fun h' => AttemptOutcome.noConfusion (h.symm.trans h'))
  rw [heq] at h
  exact ⟨pre, k, post, hsplit, hpre, h⟩

/-- An error of the sequence is an error of one of its searches. If the sequence returns `.error e`,
then `steps` is `pre ++ k :: post`, the sequence of `pre` has no result, and `k` with the records
after the sequence of `pre` returns `.error e`, with the records of the sequence. -/
theorem seq_error {steps : List (Records SurplusRecord → AttemptRun)}
    {records : Records SurplusRecord}
    {e : SearchError} (h : (seq steps records).outcome = .error e) :
    ∃ pre k post, steps = pre ++ k :: post ∧ (seq pre records).outcome = .noResult ∧
      (k (seq pre records).records).outcome = .error e ∧
      (seq steps records).records = (k (seq pre records).records).records := by
  obtain ⟨pre, k, post, hsplit, hpre, _, heq⟩ :=
    seq_eq_of_ne_noResult steps records (fun h' => AttemptOutcome.noConfusion (h.symm.trans h'))
  rw [heq] at h ⊢
  exact ⟨pre, k, post, hsplit, hpre, h, rfl⟩

/-- The records after the sequence. Let every search of `steps` have an outcome that does not depend
on the records before the search, and keep each record before the search: the records after `k` with
`r` are those of `r`, completed with the records after `k` with no record (`Records.or`). Then the
records after the sequence with `records` are those of `records`, completed with the records after
the sequence with no record. -/
theorem seq_records_eq_or :
    ∀ (steps : List (Records SurplusRecord → AttemptRun)),
      (∀ k ∈ steps, ∀ r r' : Records SurplusRecord, (k r).outcome = (k r').outcome) →
      (∀ k ∈ steps, ∀ r : Records SurplusRecord, (k r).records = r.or (k .empty).records) →
      ∀ records : Records SurplusRecord,
        (seq steps records).records = records.or (seq steps .empty).records
  | [], _, _, records => by rw [seq_nil, seq_nil, start, start, Records.or_empty]
  | k :: rest, hout, hrec, records => by
    have hout' : ∀ k' ∈ rest, ∀ r r' : Records SurplusRecord, (k' r).outcome = (k' r').outcome :=
      fun k' hk' => hout k' (List.mem_cons_of_mem k hk')
    have hrec' : ∀ k' ∈ rest, ∀ r : Records SurplusRecord,
        (k' r).records = r.or (k' .empty).records :=
      fun k' hk' => hrec k' (List.mem_cons_of_mem k hk')
    have hk := hrec k List.mem_cons_self records
    rw [seq_cons, seq_cons]
    by_cases hnone : (k .empty).outcome = .noResult
    · have hrecord : (k records).outcome = .noResult :=
        (hout k List.mem_cons_self records .empty).trans hnone
      rw [andThen_of_noResult hrecord, andThen_of_noResult hnone,
        seq_records_eq_or rest hout' hrec' (k records).records,
        seq_records_eq_or rest hout' hrec' (k .empty).records, hk, Records.or_assoc]
    · have hrecord : (k records).outcome ≠ .noResult := fun h =>
        hnone ((hout k List.mem_cons_self .empty records).trans h)
      rw [andThen_of_ne hrecord, andThen_of_ne hnone]
      exact hk

end AttemptRun

end InputSelection
