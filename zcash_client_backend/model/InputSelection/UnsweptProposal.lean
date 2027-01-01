import InputSelection.ChangeChoice
import InputSelection.ReportDust

/-!
# The unswept proposal of a result

This module defines the change mode and the balance of the unswept proposal of a result of the
function for a request (`SearchContext.unsweptProposal`). The unswept proposal is the proposal of
the wallet before the wallet adds further inputs to it. After the search has a result, the wallet
asks storage for the data from which the change strategy lists splits. When storage gives the
answer, the change strategy lists its change modes for the attempt of the result with two or more
change outputs: a list with splits (`ListWithSplits`). The wallet then chooses the change mode for
the candidate of the result over that list (`SearchContext.chooseChangeMode`). When storage gives no
answer, the wallet keeps the change mode and the balance of the result. The unswept proposal is the
attempt and the notes of the result with the change mode and the balance that the wallet keeps or
chooses.

The module holds these theorems:

* the choice for the candidate of a passing evaluation always returns a change mode, over every list
  with splits for the list of the attempt: the change mode of the evaluation with its balance, or a
  split before it (`SearchContext.chooseChangeMode_of_evaluate_passes`); so the unswept proposal of
  a result always has a change mode (`SearchContext.runRequest_chooseChangeMode`,
  `SearchContext.runRequest_unsweptProposal_passes`);
* when the wallet goes past every split, the choice returns the change mode and the balance of the
  evaluation, and no other change mode that is not a split
  (`SearchContext.chooseChangeMode_eq_of_goesPast_splits`);
* without an answer from storage, and over the list of the attempt itself under the guarantees, the
  unswept proposal has the change mode and the balance of the result
  (`SearchContext.unsweptProposal_none`, `SearchContext.runRequest_unsweptProposal_changeModes`);
* for the reason "change would be dust", when the candidate of the record is sufficient with the
  dust action `allowDustChange` and its change mode is a lower-bound mode for an attempt with two or
  more source value pools, the request with that dust action has a result whose unswept proposal has
  a change mode, when the fee rule returns no error
  (`SearchContext.DustReportFacts.unsweptProposal_passes`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {a : Attempt} {c : Candidate}

/-! ## The choice for the candidate of a passing evaluation -/

/-- The choice returns a change mode for the candidate of a passing evaluation.

Hypotheses: the evaluation of the candidate `c` in the attempt `a` returns the change mode `m` and
the balance `b`; and `modes` is a list with splits for the list of the change strategy for `a`.

Conclusion: the choice over `modes` returns a change mode `m'` with a balance `b'`. Either `m'` is
`m` and `b'` is `b`, or `m'` is a split and `modes` is `pre ++ m' :: post` with `m` in `post`. -/
theorem chooseChangeMode_of_evaluate_passes {records : Records SurplusRecord} {m : ChangeMode}
    {b : TransactionBalance} {modes : List ChangeMode}
    (hev : (sc.evaluate a c records).outcome = .passes m b)
    (hmodes : ListWithSplits (sc.listedModes a.kind a.sourceSummary) modes) :
    ∃ m' b', sc.chooseChangeMode a c modes = .passes m' b' ∧
      ((m' = m ∧ b' = b) ∨
        (m'.IsSplit ∧ ∃ pre post, modes = pre ++ m' :: post ∧ m ∈ post)) := by
  obtain ⟨lpre, lpost, hl, hlpre, hlim, hb, _, _⟩ := evaluate_passes hev
  have hsum : sumClasses c.totals ≤ MAX_MONEY := (evaluate_passes_admissible hev).inRange
  have hfilter := hmodes.baseModes
  rw [hl] at hfilter
  obtain ⟨l₁, l₂, hl12, hf1, hf2⟩ := List.filter_eq_append_iff.mp hfilter
  obtain ⟨k₁, k₂, hk, hk1, _, _⟩ := List.filter_eq_cons_iff.mp hf2
  have hPQ : modes = (l₁ ++ k₁) ++ m :: k₂ := by rw [hl12, hk, List.append_assoc]
  have hns : ∀ x ∈ l₁ ++ k₁, ¬ x.IsSplit → sc.FailsTests a c x := by
    intro x hx hxone
    rcases List.mem_append.mp hx with h1 | h2
    · refine hlpre x ?_
      rw [← hf1]
      exact List.mem_filter.mpr ⟨h1, decide_eq_true hxone⟩
    · exact absurd (decide_eq_true hxone) (hk1 x h2)
  cases hfind : (l₁ ++ k₁).find? (fun x => !decide (sc.GoesPast a c x)) with
  | none =>
    have hall : ∀ x ∈ l₁ ++ k₁, sc.GoesPast a c x := fun x hx =>
      Decidable.byContradiction fun hg => List.find?_eq_none.mp hfind x hx (by
        rw [decide_eq_false hg]
        rfl)
    exact ⟨m, b, (chooseChangeMode_eq_passes_iff ..).mpr ⟨_, _, hPQ, hall, hlim, hb⟩,
      Or.inl ⟨rfl, rfl⟩⟩
  | some x =>
    obtain ⟨hx, P1, P2, hP12, hP1⟩ := List.find?_eq_some_iff_append.mp hfind
    have hnot : ¬ sc.GoesPast a c x := fun hg => by
      rw [decide_eq_true hg] at hx
      nomatch hx
    have hxmem : x ∈ l₁ ++ k₁ := by
      rw [hP12]
      exact List.mem_append_right P1 List.mem_cons_self
    have hsplit : x.IsSplit :=
      Decidable.byContradiction fun hxone => hnot (Or.inl (hns x hxmem hxone))
    have hpre : ∀ y ∈ P1, sc.GoesPast a c y := fun y hy => by
      have hy' := hP1 y hy
      rw [Bool.not_not] at hy'
      exact of_decide_eq_true hy'
    have hmodes' : modes = P1 ++ x :: (P2 ++ m :: k₂) := by
      rw [hPQ, hP12, List.append_assoc, List.cons_append]
    obtain ⟨hxlim, hcall⟩ := (not_failsTests_iff ..).mp fun hf => hnot (Or.inl hf)
    rcases hcall with ⟨b', hb'⟩ | ⟨e, he⟩
    · exact ⟨x, b', (chooseChangeMode_eq_passes_iff ..).mpr ⟨P1, _, hmodes', hpre, hxlim, hb'⟩,
        Or.inr ⟨hsplit, P1, _, hmodes', List.mem_append_right P2 List.mem_cons_self⟩⟩
    · obtain ⟨he', _⟩ := Candidate.eq_feeUnavailable_of_balanceCall_eq_ends hsum he
      rw [he'] at he
      exact absurd (Or.inr ⟨hxlim, hsplit, he⟩) hnot

/-- The order of preference when every split is gone past. Let the evaluation of the candidate `c`
in the attempt `a` return the change mode `m` and the balance `b`, let `modes` be a list with splits
for the list of the change strategy for `a`, and let the wallet go past every split of `modes`. Then
the choice over `modes` returns `m` and `b`. -/
theorem chooseChangeMode_eq_of_goesPast_splits {records : Records SurplusRecord} {m : ChangeMode}
    {b : TransactionBalance} {modes : List ChangeMode}
    (hev : (sc.evaluate a c records).outcome = .passes m b)
    (hmodes : ListWithSplits (sc.listedModes a.kind a.sourceSummary) modes)
    (hsplits : ∀ m' ∈ modes, m'.IsSplit → sc.GoesPast a c m') :
    sc.chooseChangeMode a c modes = .passes m b := by
  obtain ⟨m', b', hch, hcases⟩ := chooseChangeMode_of_evaluate_passes hev hmodes
  rcases hcases with ⟨hm, hb⟩ | ⟨hsplit, _⟩
  · rw [hch, hm, hb]
  · obtain ⟨pre, post, hl, _, hlim, hb', _⟩ := chooseChangeMode_passes_facts hch
    have hmem : m' ∈ modes := by
      rw [hl]
      exact List.mem_append_right pre List.mem_cons_self
    exact absurd (hsplits m' hmem hsplit) (not_goesPast_of_balanceCall_eq_ok hlim hb')

/-! ## The unswept proposal -/

/-- The change mode and the balance of the unswept proposal of a result. The unswept proposal of a
result is the proposal of the wallet before the wallet adds further inputs to it: the attempt and
the notes of the result, with the change mode and the balance that the wallet keeps or chooses for
the candidate of the notes. The argument `sc` is the fixed context. The arguments `a`, `notes`, `m`
and `b` are the attempt, the notes, the change mode and the balance of the result
`.result a notes m b` of the function for a request. The argument `modes?` is the list with splits
that the change strategy lists for `a`, or `none` when storage gives no answer to the wallet. The
function returns:

* `.passes m b` for `none`: the wallet keeps the change mode and the balance of the result;
* the choice `sc.chooseChangeMode a (Candidate.ofNotes notes a.outputs) modes` for `some modes`.

The value `.passes m' b'` holds the change mode `m'` and the balance `b'` of the unswept proposal.
For a result, the function returns `.passes m' b'` for some `m'` and `b'`
(`SearchContext.runRequest_unsweptProposal_passes`). -/
def unsweptProposal (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) : Option (List ChangeMode) → EvaluationOutcome
  | none => .passes m b
  | some modes => sc.chooseChangeMode a (Candidate.ofNotes notes a.outputs) modes

/-- Without an answer from storage, the unswept proposal has the change mode and the balance of the
result. -/
theorem unsweptProposal_none (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) : sc.unsweptProposal a notes m b none = .passes m b :=
  rfl

/-- With the list `modes` from the change strategy, the unswept proposal is the choice over
`modes` for the candidate of the notes. -/
theorem unsweptProposal_some (sc : SearchContext) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (b : TransactionBalance) (modes : List ChangeMode) :
    sc.unsweptProposal a notes m b (some modes) =
      sc.chooseChangeMode a (Candidate.ofNotes notes a.outputs) modes :=
  rfl

variable {lists : SearchLists}

/-- The choice for the candidate of a result returns a change mode.

Hypotheses: the function for a request returns the value `r` of a search; the outcome of `r` is
`.result a notes m b`; and `modes` is a list with splits for the list of the change strategy for
`a`.

Conclusion: the choice over `modes` for the candidate `Candidate.ofNotes notes a.outputs` returns a
change mode `m'` with a balance `b'`. Either `m'` is `m` and `b'` is `b`, or `m'` is a split and
`modes` is `pre ++ m' :: post` with `m` in `post`. -/
theorem runRequest_chooseChangeMode {r : SearchRun} {notes : Pool → List Note} {m : ChangeMode}
    {b : TransactionBalance} {modes : List ChangeMode} (h : sc.runRequest lists = .ok r)
    (hr : r.outcome = .result a notes m b)
    (hmodes : ListWithSplits (sc.listedModes a.kind a.sourceSummary) modes) :
    ∃ m' b', sc.chooseChangeMode a (Candidate.ofNotes notes a.outputs) modes = .passes m' b' ∧
      ((m' = m ∧ b' = b) ∨
        (m'.IsSplit ∧ ∃ pre post, modes = pre ++ m' :: post ∧ m ∈ post)) :=
  chooseChangeMode_of_evaluate_passes (runRequest_result_candidateOutcome h hr) hmodes

/-- The unswept proposal of a result has a change mode.

Hypotheses: the function for a request returns the value `r` of a search; the outcome of `r` is
`.result a notes m b`; and `modes?` is `none`, or a list with splits for the list of the change
strategy for `a`.

Conclusion: the unswept proposal is `.passes m' b'`. Either `m'` is `m` and `b'` is `b`, or `m'` is
a split, and `modes?` is a list `pre ++ m' :: post` with `m` in `post`. -/
theorem runRequest_unsweptProposal_passes {r : SearchRun} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} {modes? : Option (List ChangeMode)}
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m b)
    (hmodes : ∀ modes ∈ modes?, ListWithSplits (sc.listedModes a.kind a.sourceSummary) modes) :
    ∃ m' b', sc.unsweptProposal a notes m b modes? = .passes m' b' ∧
      ((m' = m ∧ b' = b) ∨ (m'.IsSplit ∧
        ∃ modes pre post, modes? = some modes ∧ modes = pre ++ m' :: post ∧ m ∈ post)) := by
  cases modes? with
  | none => exact ⟨m, b, rfl, Or.inl ⟨rfl, rfl⟩⟩
  | some modes =>
    obtain ⟨m', b', hch, hcases⟩ := runRequest_chooseChangeMode h hr (hmodes modes rfl)
    refine ⟨m', b', hch, ?_⟩
    rcases hcases with hsame | ⟨hsplit, pre, post, hl, hm⟩
    · exact Or.inl hsame
    · exact Or.inr ⟨hsplit, modes, pre, post, rfl, hl, hm⟩

/-- The list of the attempt itself. Let the fixed context have the guarantees, let the function for
a request return the value `r` of a search, and let the outcome of `r` be `.result a notes m b`.
Then the unswept proposal for the list of the change strategy for `a` is `.passes m b`. -/
theorem runRequest_unsweptProposal_changeModes {r : SearchRun} {notes : Pool → List Note}
    {m : ChangeMode} {b : TransactionBalance} (hg : sc.Guarantees)
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m b) :
    sc.unsweptProposal a notes m b
      (some (sc.listedModes a.kind a.sourceSummary)) = .passes m b := by
  rw [unsweptProposal_some, chooseChangeMode_changeModes hg a _ .empty]
  exact runRequest_result_candidateOutcome h hr

/-! ## The reason "change would be dust" -/

variable {v : WalletView}

/-- The unswept proposal for the reason "change would be dust".

Hypotheses: the facts of a report "change would be dust" hold (`SearchContext.DustReportFacts`); in
the rule context of the attempt of its record with the dust action `.allowDustChange`, the candidate
of the record is sufficient in the change mode of the record; that change mode is a lower-bound mode
for the attempt of the record when that attempt has two or more source value pools; and no call of
the wallet in the search within an attempt that the wallet searches for the fixed context
`sc.withDustAction .allowDustChange` returns the error of the fee rule.

Conclusion: the function for a request for `sc.withDustAction .allowDustChange` returns a value `r`
of a search with a result `.result a notes m b`. For `none` and for every list with splits for the
list of the change strategy for `a`, the unswept proposal of the result is `.passes m' b'` for a
change mode `m'` and a balance `b'`. -/
theorem DustReportFacts.unsweptProposal_passes {run : SearchRun} {rec : AttemptRecord}
    {surplus : Zatoshis} {threshold : Option Zatoshis}
    (hfacts : sc.DustReportFacts lists v run rec surplus threshold)
    (hsuff : Sufficient ((sc.attemptContext rec.attempt).withDustAction .allowDustChange)
      rec.record.candidate rec.record.changeMode)
    (hlb : 2 ≤ rec.attempt.sources.card →
      sc.LowerBoundModeFor rec.attempt rec.record.changeMode)
    (hnofee : ∀ a' ∈ (sc.withDustAction .allowDustChange).searched lists,
      ¬ (sc.withDustAction .allowDustChange).FeeErrorCall lists a') :
    ∃ r a notes m b, (sc.withDustAction .allowDustChange).runRequest lists = .ok r ∧
      r.outcome = .result a notes m b ∧
      ∀ modes? : Option (List ChangeMode),
        (∀ modes ∈ modes?, ListWithSplits
          ((sc.withDustAction .allowDustChange).listedModes a.kind a.sourceSummary) modes) →
        ∃ m' b', (sc.withDustAction .allowDustChange).unsweptProposal a notes m b modes? =
          .passes m' b' := by
  obtain ⟨r, hrun, a, notes, m, b, hr⟩ := (hfacts.allowDustRequest hsuff hlb).2 hnofee
  refine ⟨r, a, notes, m, b, hrun, hr, fun modes? hmodes => ?_⟩
  obtain ⟨m', b', hp, _⟩ := runRequest_unsweptProposal_passes hrun hr hmodes
  exact ⟨m', b', hp⟩

end SearchContext

end InputSelection
