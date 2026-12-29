import InputSelection.AttemptsSearch
import InputSelection.RoundOrder

/-!
# The search of a request over its rounds

This module defines the search over a list of rounds (`SearchContext.searchRounds`) and the search
of a request (`SearchContext.search`), which goes through the rounds `SearchContext.rounds` in
order. In each round, the wallet runs the search over the attempts of the round. The wallet stops at
the first round whose search returns a result or ends with an error.

The wallet keeps the records of a round for the report of a failed search only when no later round
has the same lock classes and another set of transparent outputs (`Round.keepsRecords`). So the
records that stay at the end of a search without a result are those of the last round of each group
(`Round.lastRounds`).

The module holds these theorems:

* the rule for the records as a condition on the later rounds (`Round.keepsRecords_eq_true_iff`),
  and the rounds whose records stay as rounds of the list, in the same order
  (`Round.lastRounds_sublist`);
* the outcome of the search over a list of rounds is that of the search over the list of all their
  attempts (`SearchContext.searchRounds_outcome`); without a result, its records are those of the
  search over the attempts of the rounds whose records stay (`SearchContext.searchRounds_records`);
* the last round of each group (`SearchContext.lastRounds`) is a round of the request
  (`SearchContext.mem_rounds_of_mem_lastRounds`), and for a request without a source class these are
  all its rounds (`SearchContext.lastRounds_of_no_sources`). For the rounds of a request, the rounds
  whose records stay are these, also when the last round of a group has no attempt
  (`Round.lastRounds_append_cons`, `SearchContext.lastRounds_rounds`);
* for a list without two rounds of the same lock classes and different sets of outputs, all records
  stay (`Round.lastRounds_eq_self`), and the search over the rounds is the search over the list of
  all their attempts, with the same outcome and the same records (`SearchContext.searchRounds_eq`);
  the search of a request without a source class is such a search
  (`SearchContext.search_of_no_sources`);
* the attempts of the report (`SearchContext.reportAttempts`) are attempts of the list
  (`SearchContext.mem_attempts_of_mem_reportAttempts`), all of them for a request without a source
  class (`SearchContext.reportAttempts_of_no_sources`), and without a result, the records of the
  search of a request are those of the search over these attempts
  (`SearchContext.search_noResult_reportAttempts`);
* the three outcomes of the search of a request (`SearchContext.search_outcome`,
  `SearchContext.search_result`, `SearchContext.search_error`, `SearchContext.search_noResult`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The rounds whose records stay -/

namespace Round

/-- Whether the wallet keeps the records of a round. The argument `r` is the round, and `later` is
the list of the rounds after it. The wallet discards the records of a round when a later round has
the same lock classes and another set of transparent outputs. For the rounds of a request, it
therefore keeps the records of the last round of each group. The result is `false` when some round
of `later` has the lock classes of `r` and another list of outputs, and `true` otherwise. The rule
is about the later rounds and not about their attempts: the wallet discards the records of `r` also
when the change strategy lists no change mode for any attempt of the later round. The records of the
attempt with the outputs of a round alone stay for the attempts with notes of the same round,
because both belong to one round. -/
def keepsRecords (r : Round) (later : List Round) : Bool :=
  !later.any fun r' => decide (r'.locks = r.locks ∧ r'.outputs ≠ r.outputs)

/-- The rounds of a list whose records stay at the end of a search without a result. The argument is
the list of rounds. The result holds each round for which `Round.keepsRecords` is `true` with the
rounds after it, in the same order: for the rounds of a request, the last round of each group. -/
def lastRounds : List Round → List Round
  | [] => []
  | r :: rest => if r.keepsRecords rest then r :: lastRounds rest else lastRounds rest

/-- The wallet keeps the records of the round `r` exactly when every later round with the lock
classes of `r` has the outputs of `r`. -/
theorem keepsRecords_eq_true_iff (r : Round) (later : List Round) :
    r.keepsRecords later = true ↔
      ∀ r' ∈ later, r'.locks = r.locks → r'.outputs = r.outputs := by
  rw [keepsRecords, Bool.not_eq_true', List.any_eq_false]
  refine forall_congr' fun r' => forall_congr' fun _ => ?_
  rw [decide_eq_true_iff]
  exact ⟨fun h hl => Decidable.byContradiction fun ho => h ⟨hl, ho⟩, fun h hc => hc.2 (h hc.1)⟩

/-- The rounds whose records stay are rounds of the list, in the same order. -/
theorem lastRounds_sublist : ∀ rs : List Round, (lastRounds rs).Sublist rs
  | [] => List.Sublist.slnil
  | r :: rest => by
    unfold lastRounds
    split
    · exact (lastRounds_sublist rest).cons_cons r
    · exact (lastRounds_sublist rest).cons r

/-- The rounds whose records stay, for a list with the round `r` after the rounds `init` and before
the rounds `rest`. Let every round of `init` have the lock classes of `r` and another set of
outputs, and let no round of `rest` have the lock classes of `r`. Then the records of `r` stay,
those of `init` do not, and for `rest` the rule decides. -/
theorem lastRounds_append_cons {r : Round} {rest : List Round} : ∀ {init : List Round},
    (∀ r' ∈ init, r.locks = r'.locks ∧ r.outputs ≠ r'.outputs) →
      (∀ r' ∈ rest, r'.locks ≠ r.locks) →
        lastRounds (init ++ r :: rest) = r :: lastRounds rest
  | [], _, hrest => by
    rw [List.nil_append, lastRounds]
    exact ite_eq_left ((r.keepsRecords_eq_true_iff rest).mpr fun r' hr' hl =>
      absurd hl (hrest r' hr'))
  | r₀ :: init, hinit, hrest => by
    rw [List.cons_append, lastRounds, ite_eq_right fun h => ?_]
    · exact lastRounds_append_cons (fun r' hr' => hinit r' (List.mem_cons_of_mem _ hr')) hrest
    · obtain ⟨hl, ho⟩ := hinit r₀ List.mem_cons_self
      exact ho ((r₀.keepsRecords_eq_true_iff _).mp h r
        (List.mem_append_right _ List.mem_cons_self) hl)

/-- When each two rounds of a list with the same lock classes have the same outputs, the records of
every round stay. -/
theorem lastRounds_eq_self : ∀ {rs : List Round},
    rs.Pairwise (fun r r' => r.locks = r'.locks → r.outputs = r'.outputs) → lastRounds rs = rs
  | [], _ => rfl
  | r :: rest, h => by
    obtain ⟨hr, hrest⟩ := List.pairwise_cons.mp h
    rw [lastRounds, lastRounds_eq_self hrest,
      ite_eq_left ((r.keepsRecords_eq_true_iff rest).mpr fun r' hr' hl =>
        (hr r' hr' hl.symm).symm)]

end Round

/-! ## The search over the rounds -/

namespace SearchContext

/-- The search over a list of rounds. The argument `sc` is the fixed context, `lists` is the note
lists, `pools L` is the set of the value pools with queries that have an eligible note in the lock
classes `L`, and the list holds the rounds in the order of the search. For the empty list, the
outcome is `.noResult` and there is no record. For a list `r :: rest`, the wallet runs the search
over the attempts of `r` (`SearchContext.roundAttempts`, `SearchContext.searchFrom`):

* if it returns a result or ends with an error, the value is that of this search;
* if it returns no result, the value is the search over `rest`, after the records of the search over
  the attempts of `r` when the wallet keeps them (`Round.keepsRecords`), and after no record
  otherwise (`SearchRun.afterRecords`). -/
def searchRounds (sc : SearchContext) (lists : SearchLists) (pools : AttemptLocks → PoolSet) :
    List Round → SearchRun
  | [] => { outcome := .noResult, records := .empty }
  | r :: rest =>
    let s := sc.searchFrom lists (sc.roundAttempts (pools r.locks) r)
    match s.outcome with
    | .noResult =>
      (searchRounds sc lists pools rest).afterRecords
        (if r.keepsRecords rest then s.records else .empty)
    | _ => s

/-- The search of a request. The argument `sc` is the fixed context, and `lists` is the lists of the
search. The result is the search over the rounds `sc.rounds lists`, in their order, with the value
pools that the wallet computes from the lists (`SearchContext.eligiblePools`). -/
def search (sc : SearchContext) (lists : SearchLists) : SearchRun :=
  sc.searchRounds lists (sc.eligiblePools lists) (sc.rounds lists)

/-- The last round of each group of a request, in the order of the groups. The argument `sc` is the
fixed context, and `lists` is the lists of the search. For the lock classes `L` of each group of the
policy, the result holds the round with `L`, with the last set of transparent outputs of the group
(`SearchContext.lastSet`), and with notes. -/
def lastRounds (sc : SearchContext) (lists : SearchLists) : List Round :=
  sc.policy.attemptLocks.map fun L =>
    { locks := L, outputs := sc.lastSet lists L, withNotes := true }

/-- The attempts of the report of a search without a result. The argument `sc` is the fixed context,
and `lists` is the lists of the search. The result is the attempts of the last round of each group
(`SearchContext.lastRounds`), in the order of the search. When the last round of a group has no
attempt, the result has no attempt of an earlier round of the group in its place. The attempts of a
round also depend on the value pools with eligible notes and on the change modes that the change
strategy lists. -/
def reportAttempts (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.attemptsFrom (sc.eligiblePools lists) (sc.lastRounds lists)

/-- The attempts that the wallet searches for a request:
`sc.searchedFrom lists (sc.attempts lists)`. The arguments are those of `SearchContext.search`. -/
def searched (sc : SearchContext) (lists : SearchLists) : List Attempt :=
  sc.searchedFrom lists (sc.attempts lists)

variable {sc : SearchContext} {lists : SearchLists}

/-- The search over a list of rounds has the outcome of the search over the list of all their
attempts, in the order of the rounds. -/
theorem searchRounds_outcome (sc : SearchContext) (lists : SearchLists)
    (pools : AttemptLocks → PoolSet) : ∀ rs : List Round,
      (sc.searchRounds lists pools rs).outcome =
        (sc.searchFrom lists (sc.attemptsFrom pools rs)).outcome
  | [] => rfl
  | r :: rest => by
    rw [attemptsFrom, List.flatMap_cons, searchFrom_append_outcome, searchRounds]
    cases h : (sc.searchFrom lists (sc.roundAttempts (pools r.locks) r)).outcome with
    | noResult => exact searchRounds_outcome sc lists pools rest
    | result _ _ _ _ => exact h
    | error _ => exact h

/-- The records of a search without a result. If the search over the rounds `rs` returns no result,
then its records are those of the search over the attempts of the rounds whose records stay,
`Round.lastRounds rs`. -/
theorem searchRounds_records {pools : AttemptLocks → PoolSet} : ∀ {rs : List Round},
    (sc.searchRounds lists pools rs).outcome = .noResult →
      (sc.searchRounds lists pools rs).records =
        (sc.searchFrom lists (sc.attemptsFrom pools (Round.lastRounds rs))).records
  | [], _ => rfl
  | r :: rest, h => by
    have h' := h
    rw [searchRounds_outcome, attemptsFrom, List.flatMap_cons, searchFrom_append_outcome] at h'
    cases hr : (sc.searchFrom lists (sc.roundAttempts (pools r.locks) r)).outcome with
    | noResult =>
      rw [hr] at h'
      have ih := searchRounds_records (pools := pools) (rs := rest)
        ((searchRounds_outcome sc lists pools rest).trans h')
      rw [searchRounds, hr]
      show Records.or _ _ = _
      rw [ih, Round.lastRounds]
      by_cases hk : r.keepsRecords rest = true
      · rw [ite_eq_left hk, ite_eq_left hk, attemptsFrom, attemptsFrom, List.flatMap_cons,
          searchFrom_append_records hr]
      · rw [ite_eq_right hk, ite_eq_right hk, Records.empty_or]
    | result _ _ _ _ =>
      rw [hr] at h'
      nomatch h'
    | error _ =>
      rw [hr] at h'
      nomatch h'

/-- When each two rounds of a list with the same lock classes have the same outputs, the search over
the rounds is the search over the list of all their attempts, with the same outcome and the same
records. -/
theorem searchRounds_eq {pools : AttemptLocks → PoolSet} : ∀ {rs : List Round},
    rs.Pairwise (fun r r' => r.locks = r'.locks → r.outputs = r'.outputs) →
      sc.searchRounds lists pools rs = sc.searchFrom lists (sc.attemptsFrom pools rs)
  | [], _ => rfl
  | r :: rest, h => by
    obtain ⟨hr, hrest⟩ := List.pairwise_cons.mp h
    have hk : r.keepsRecords rest = true :=
      (r.keepsRecords_eq_true_iff rest).mpr fun r' hr' hl => (hr r' hr' hl.symm).symm
    have hout := searchFrom_append_outcome sc lists (sc.roundAttempts (pools r.locks) r)
      (sc.attemptsFrom pools rest)
    rw [attemptsFrom, List.flatMap_cons, searchRounds]
    cases hg : (sc.searchFrom lists (sc.roundAttempts (pools r.locks) r)).outcome with
    | noResult =>
      rw [hg] at hout
      have hrec := searchFrom_append_records hg (sc.attemptsFrom pools rest)
      show SearchRun.mk _ _ = _
      rw [ite_eq_left hk, searchRounds_eq hrest]
      exact (congr (congrArg SearchRun.mk hout) hrec).symm
    | result _ _ _ _ =>
      exact (searchFrom_append_of_ne (fun h0 => nomatch h0.symm.trans hg) _).1.symm
    | error _ => exact (searchFrom_append_of_ne (fun h0 => nomatch h0.symm.trans hg) _).1.symm

/-! ## The search of a request -/

/-- The rounds of a request whose records stay at the end of a search without a result are the last
round of each group (`SearchContext.lastRounds`). The statement holds also when the last round of a
group has no attempt. -/
theorem lastRounds_rounds (sc : SearchContext) (lists : SearchLists) :
    Round.lastRounds (sc.rounds lists) = sc.lastRounds lists := by
  have hlast : ∀ L, ∃ init, sc.groupRounds lists L =
      init ++ [{ locks := L, outputs := sc.lastSet lists L, withNotes := true }] := by
    intro L
    unfold groupRounds lastSet
    cases hg : (sc.laterSets lists L).getLast? with
    | none =>
      rw [List.getLast?_eq_none_iff.mp hg]
      exact ⟨_, rfl⟩
    | some X =>
      obtain ⟨init, hinit⟩ := List.getLast?_eq_some_iff.mp hg
      rw [hinit, ← List.cons_append, List.map_append, ← List.append_assoc]
      exact ⟨_, rfl⟩
  have hflat : ∀ Ls : List AttemptLocks, Ls.Nodup →
      Round.lastRounds (Ls.flatMap (sc.groupRounds lists)) = Ls.map fun L =>
        { locks := L, outputs := sc.lastSet lists L, withNotes := true } := by
    intro Ls
    induction Ls with
    | nil => exact fun _ => rfl
    | cons L rest ih =>
      intro hnodup
      obtain ⟨hL, hrest⟩ := List.nodup_cons.mp hnodup
      obtain ⟨init, hinit⟩ := hlast L
      have hgrow := sc.groupRounds_pairwise lists L
      have hlocks : ∀ r ∈ sc.groupRounds lists L, r.locks = L := fun r hr =>
        ((sc.mem_groupRounds_iff lists L r).mp hr).1
      rw [hinit] at hgrow hlocks
      rw [List.flatMap_cons, List.map_cons, hinit, List.append_assoc, List.singleton_append,
        Round.lastRounds_append_cons, ih hrest]
      · intro r hr
        obtain ⟨s, hs, hout⟩ := (List.pairwise_append.mp hgrow).2.2 r hr _ List.mem_cons_self
        refine ⟨(hlocks r (List.mem_append_left _ hr)).symm, fun h => hs ?_⟩
        exact List.append_right_eq_self.mp (hout.symm.trans h)
      · intro r hr hl
        obtain ⟨L', hL', hr'⟩ := List.mem_flatMap.mp hr
        rw [((sc.mem_groupRounds_iff lists L' r).mp hr').1] at hl
        have hl' : L' = L := hl
        exact hL (hl' ▸ hL')
  exact hflat _ sc.policy.nodup_attemptLocks

/-- Each two rounds of a request without a source class with the same lock classes have the same
transparent outputs: each group has one round. -/
theorem rounds_pairwise_eq_of_no_sources (h : ∀ t, sc.isSourceClass t = false)
    (lists : SearchLists) :
    (sc.rounds lists).Pairwise (fun r r' => r.locks = r'.locks → r.outputs = r'.outputs) := by
  rw [rounds_of_no_sources h, List.pairwise_map]
  exact sc.policy.nodup_attemptLocks.imp fun _ _ => rfl

/-- The search of a request without a source class is the search over the list of its attempts, with
the same outcome and the same records: each group has one round, so the records of every round
stay. -/
theorem search_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.search lists = sc.searchFrom lists (sc.attempts lists) :=
  searchRounds_eq (rounds_pairwise_eq_of_no_sources h lists)

/-- The outcome of the search of a request is that of the search over the list of its attempts. -/
theorem search_outcome (sc : SearchContext) (lists : SearchLists) :
    (sc.search lists).outcome = (sc.searchFrom lists (sc.attempts lists)).outcome :=
  searchRounds_outcome ..

/-- The last round of a group is a round of the request. -/
theorem mem_rounds_of_mem_lastRounds {r : Round} (h : r ∈ sc.lastRounds lists) :
    r ∈ sc.rounds lists := by
  obtain ⟨L, hL, rfl⟩ := List.mem_map.mp h
  refine List.mem_flatMap.mpr
    ⟨L, hL, (sc.mem_groupRounds_iff lists L _).mpr ⟨rfl, .inr ⟨rfl, ?_⟩⟩⟩
  dsimp only [lastSet]
  cases hlast : (sc.laterSets lists L).getLast? with
  | none => exact .inl rfl
  | some X => exact .inr (List.mem_of_getLast? hlast)

/-- The last rounds of a request without a source class are all its rounds: each group has one
round. -/
theorem lastRounds_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.lastRounds lists = sc.rounds lists := by
  rw [rounds_of_no_sources h, lastRounds]
  refine List.map_congr_left fun L _ => ?_
  rw [lastSet, laterSets_of_no_sources h, lastFirstSet_of_no_sources h]
  rfl

/-- Every attempt of the report is an attempt of the list. -/
theorem mem_attempts_of_mem_reportAttempts {a : Attempt} (h : a ∈ sc.reportAttempts lists) :
    a ∈ sc.attempts lists := by
  obtain ⟨r, hr, ha⟩ := List.mem_flatMap.mp h
  exact List.mem_flatMap.mpr ⟨r, mem_rounds_of_mem_lastRounds hr, ha⟩

/-- The attempts of the report of a request without a source class are all its attempts: each group
has one round. -/
theorem reportAttempts_of_no_sources (h : ∀ t, sc.isSourceClass t = false) (lists : SearchLists) :
    sc.reportAttempts lists = sc.attempts lists := by
  rw [reportAttempts, lastRounds_of_no_sources h, attempts]

/-- The records of a search without a result. If the search of a request returns no result, then the
search over the attempts of the report returns no result, the wallet searches each of them, and the
records of the search of the request are those of the search over these attempts. -/
theorem search_noResult_reportAttempts (h : (sc.search lists).outcome = .noResult) :
    (sc.searchFrom lists (sc.reportAttempts lists)).outcome = .noResult ∧
      sc.searchedFrom lists (sc.reportAttempts lists) = sc.reportAttempts lists ∧
      (sc.search lists).records = (sc.searchFrom lists (sc.reportAttempts lists)).records := by
  obtain ⟨hall, _⟩ := searchFrom_noResult ((search_outcome sc lists).symm.trans h)
  have hno : (sc.searchFrom lists (sc.reportAttempts lists)).outcome = .noResult :=
    (searchFrom_outcome_eq_noResult_iff ..).mpr fun a ha =>
      hall a (mem_attempts_of_mem_reportAttempts ha)
  refine ⟨hno, (searchFrom_noResult hno).2, (searchRounds_records h).trans ?_⟩
  rw [lastRounds_rounds, reportAttempts]

/-- A result of the search over the attempts of a request. If the search returns
`.result a notes m b`, then the list of the attempts is `pre ++ a :: post`, the search within every
attempt of `pre` returns no result, and the search within `a` returns `.result notes m b`. The
wallet searches the attempts of `pre` and `a`, and no attempt after `a`. -/
theorem search_result {a : Attempt} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} (h : (sc.search lists).outcome = .result a notes m b) :
    ∃ pre post, sc.attempts lists = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .result notes m b ∧ sc.searched lists = pre ++ [a] :=
  searchFrom_result ((search_outcome sc lists).symm.trans h)

/-- An error of the search over the attempts of a request. If the search ends with `.error e`, then
the list of the attempts is `pre ++ a :: post`, the search within every attempt of `pre` returns no
result, and the search within `a` ends with `e`. The wallet searches the attempts of `pre` and `a`,
and no attempt after `a`. -/
theorem search_error {e : SearchError} (h : (sc.search lists).outcome = .error e) :
    ∃ pre a post, sc.attempts lists = pre ++ a :: post ∧
      (∀ a' ∈ pre, sc.attemptOutcome lists a' = .noResult) ∧
      sc.attemptOutcome lists a = .error e ∧ sc.searched lists = pre ++ [a] :=
  searchFrom_error ((search_outcome sc lists).symm.trans h)

/-- No result of the search over the attempts of a request. If the search returns `.noResult`, then
the search within every attempt of the list returns no result, and the wallet searches every attempt
of the list. -/
theorem search_noResult (h : (sc.search lists).outcome = .noResult) :
    (∀ a ∈ sc.attempts lists, sc.attemptOutcome lists a = .noResult) ∧
      sc.searched lists = sc.attempts lists :=
  searchFrom_noResult ((search_outcome sc lists).symm.trans h)

end SearchContext

end InputSelection
