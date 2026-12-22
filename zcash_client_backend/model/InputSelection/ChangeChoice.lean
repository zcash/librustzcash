import InputSelection.ListWithSplits
import InputSelection.EvaluationRecord

/-!
# The choice of the change mode for a candidate

This module defines the choice of the change mode for a candidate of an attempt over a list of
change modes (`SearchContext.chooseChangeMode`). The wallet goes through the list in order, and
applies the limit test and then the balance test to each change mode, as in the evaluation of a
candidate (`SearchContext.evaluateFrom`). The first change mode that passes both tests is the
change mode of the choice, with the balance of its call. A change mode with two or more change
outputs whose call ends with the error of the fee rule does not end the choice: the wallet skips it
(`SearchContext.SkipsSplit`), and goes on to the next change mode. Every other call that ends the
search ends the choice with its error. The wallet sets no record. The value of the choice is
an outcome of an evaluation (`EvaluationOutcome`): a change mode with its balance, no change mode,
or an error. The wallet goes past a change mode when the change mode fails a test without an error
that ends the search, or when the wallet skips it (`SearchContext.GoesPast`).

The module holds these theorems:

* a change mode whose call returns a balance or a failed test is not skipped, and the wallet does
  not go past a change mode that passes both tests
  (`SearchContext.not_skipsSplit_of_balanceCall_eq_ok`,
  `SearchContext.not_skipsSplit_of_balanceCall_eq_fails`,
  `SearchContext.not_goesPast_of_balanceCall_eq_ok`);
* the value of the choice for each first change mode of the list
  (`SearchContext.chooseChangeMode_nil` and the lemmas after it);
* the choice over a list is the outcome of the evaluation over the change modes of the list that
  the wallet does not skip (`SearchContext.chooseChangeMode_eq_evaluateFrom`), so the choice over a
  list in which every change mode has one change output is the evaluation over the list
  (`SearchContext.chooseChangeMode_eq_evaluateFrom_of_isOneOutput`), and under the guarantees the
  choice over the list of an attempt is the evaluation of the candidate
  (`SearchContext.chooseChangeMode_changeModes`);
* the outcome of the choice: a change mode with its balance, an error, or no change mode, each
  with its conditions (`SearchContext.chooseChangeMode_eq_passes_iff`,
  `SearchContext.chooseChangeMode_eq_error_iff`,
  `SearchContext.chooseChangeMode_eq_noChangeMode_iff`);
* a change mode of a choice is in the list, the candidate passes the limit test in it and is
  admissible in it, and for no change mode before it is the candidate both within the limits and
  admissible (`SearchContext.chooseChangeMode_passes_facts`); for a list with splits, a change mode
  of a choice with two or more change outputs comes before the change mode with one change output
  and the same change target (`SearchContext.chooseChangeMode_passes_split`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The change modes that the wallet skips or goes past -/

/-- The wallet skips a change mode in the choice. The argument `sc` is the fixed context, `a` is the
attempt, `c` is the candidate, and `m` is the change mode. The proposition is that `m` passes the
limit test, `m` does not have one change output, and the call of the balance function for `m` ends
the search with `.feeUnavailable`. -/
def SkipsSplit (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) : Prop :=
  sc.PassesLimitTest a c m ∧ ¬ m.IsOneOutput ∧ sc.balanceCall a c m = .ends .feeUnavailable

/-- `SkipsSplit` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) :
    Decidable (sc.SkipsSplit a c m) :=
  inferInstanceAs (Decidable (sc.PassesLimitTest a c m ∧ ¬ m.IsOneOutput ∧
    sc.balanceCall a c m = .ends .feeUnavailable))

/-- The wallet goes past a change mode in the choice. The argument `sc` is the fixed context, `a` is
the attempt, `c` is the candidate, and `m` is the change mode. The proposition is that `m` fails a
test without an error that ends the search (`SearchContext.FailsTests`), or the wallet skips `m`
(`SearchContext.SkipsSplit`). -/
def GoesPast (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) : Prop :=
  sc.FailsTests a c m ∨ sc.SkipsSplit a c m

/-- `GoesPast` is decidable. -/
instance (sc : SearchContext) (a : Attempt) (c : Candidate) (m : ChangeMode) :
    Decidable (sc.GoesPast a c m) :=
  inferInstanceAs (Decidable (sc.FailsTests a c m ∨ sc.SkipsSplit a c m))

/-- The change modes of a list that the wallet does not skip. The argument `sc` is the fixed
context, `a` is the attempt, `c` is the candidate, and `l` is the list. The result is the list `l`
without the change modes `m` with `sc.SkipsSplit a c m`, in the order of `l`. -/
def withoutSkipped (sc : SearchContext) (a : Attempt) (c : Candidate) (l : List ChangeMode) :
    List ChangeMode :=
  l.filter fun m => !decide (sc.SkipsSplit a c m)

variable {sc : SearchContext} {a : Attempt} {c : Candidate} {m : ChangeMode}

/-- A change mode that the wallet does not skip stays in `withoutSkipped`. -/
theorem withoutSkipped_cons_of_not (h : ¬ sc.SkipsSplit a c m) (rest : List ChangeMode) :
    sc.withoutSkipped a c (m :: rest) = m :: sc.withoutSkipped a c rest :=
  List.filter_cons_of_pos (show (!decide (sc.SkipsSplit a c m)) = true by
    rw [decide_eq_false h]
    rfl)

/-- A change mode that the wallet skips leaves `withoutSkipped`. -/
theorem withoutSkipped_cons_of_skipsSplit (h : sc.SkipsSplit a c m) (rest : List ChangeMode) :
    sc.withoutSkipped a c (m :: rest) = sc.withoutSkipped a c rest :=
  List.filter_cons_of_neg (show ¬ (!decide (sc.SkipsSplit a c m)) = true by
    rw [decide_eq_true h]
    exact Bool.false_ne_true)

/-- `m` is in `sc.withoutSkipped a c l` exactly when `m` is in `l` and the wallet does not skip
`m`. -/
theorem mem_withoutSkipped_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (l : List ChangeMode) (m : ChangeMode) :
    m ∈ sc.withoutSkipped a c l ↔ m ∈ l ∧ ¬ sc.SkipsSplit a c m := by
  rw [withoutSkipped, List.mem_filter, Bool.not_eq_true', decide_eq_false_iff_not]

/-- A change mode whose call returns a balance is not skipped. -/
theorem not_skipsSplit_of_balanceCall_eq_ok {b : TransactionBalance}
    (hb : sc.balanceCall a c m = .ok b) : ¬ sc.SkipsSplit a c m := fun ⟨_, _, he⟩ => by
  rw [hb] at he
  nomatch he

/-- A change mode whose call returns a failed test is not skipped. -/
theorem not_skipsSplit_of_balanceCall_eq_fails {err : ModeError}
    (hf : sc.balanceCall a c m = .fails err) : ¬ sc.SkipsSplit a c m := fun ⟨_, _, he⟩ => by
  rw [hf] at he
  nomatch he

/-- A change mode with one change output is not skipped. -/
theorem not_skipsSplit_of_isOneOutput (sc : SearchContext) (a : Attempt) (c : Candidate)
    (h : m.IsOneOutput) : ¬ sc.SkipsSplit a c m :=
  fun ⟨_, hsplit, _⟩ => hsplit h

/-- A list in which every change mode has one change output is its own `withoutSkipped`. -/
theorem withoutSkipped_eq_self (sc : SearchContext) (a : Attempt) (c : Candidate)
    {l : List ChangeMode} (h : ∀ m ∈ l, m.IsOneOutput) : sc.withoutSkipped a c l = l :=
  List.filter_eq_self.mpr fun m hm => by
    rw [decide_eq_false (not_skipsSplit_of_isOneOutput sc a c (h m hm))]
    rfl

/-- A change mode that the wallet goes past does not pass both tests: the candidate is not both
within the limits and admissible in it, for the rule context of the attempt. -/
theorem GoesPast.not_admissible (h : sc.GoesPast a c m) :
    ¬ (sc.PassesLimitTest a c m ∧ Admissible (sc.attemptContext a) c m) := by
  rcases h with hf | ⟨_, _, he⟩
  · exact hf.not_admissible
  · intro ⟨_, hadm⟩
    obtain ⟨b, hb⟩ :=
      (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) c m).mpr hadm
    have hb' : sc.balanceCall a c m = .ok b := hb
    rw [hb'] at he
    nomatch he

/-- The wallet does not go past a change mode that passes both tests: if `m` passes the limit test
and the call for `m` returns a balance, then `sc.GoesPast a c m` does not hold. -/
theorem not_goesPast_of_balanceCall_eq_ok {b : TransactionBalance}
    (hlim : sc.PassesLimitTest a c m) (hb : sc.balanceCall a c m = .ok b) :
    ¬ sc.GoesPast a c m := fun hg => hg.not_admissible
  ⟨hlim, (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) c m).mp ⟨b, hb⟩⟩

/-! ## The choice -/

/-- The choice of the change mode for a candidate. The argument `sc` is the fixed context, `a` is
the attempt, `c` is the candidate, and the list holds the change modes in the order in which the
wallet goes through them. For the empty list, the result is `.noChangeMode`. For a list `m :: rest`:

* if `m` does not pass the limit test, the result is the choice over `rest`;
* if the call returns the balance `b`, the result is `.passes m b`;
* if the call returns a failed test, the result is the choice over `rest`;
* if the call ends the search with `e`, `m` does not have one change output, and `e` is
  `.feeUnavailable`, the result is the choice over `rest`;
* if the call ends the search with `e` in every other case, the result is `.error e`. -/
def chooseChangeMode (sc : SearchContext) (a : Attempt) (c : Candidate) :
    List ChangeMode → EvaluationOutcome
  | [] => .noChangeMode
  | m :: rest =>
    if sc.PassesLimitTest a c m then
      match sc.balanceCall a c m with
      | .ok b => .passes m b
      | .fails _ => chooseChangeMode sc a c rest
      | .ends e =>
        if ¬ m.IsOneOutput ∧ e = .feeUnavailable then chooseChangeMode sc a c rest else .error e
    else
      chooseChangeMode sc a c rest

/-! ### The value for each first change mode -/

/-- For the empty list, the choice returns `.noChangeMode`. -/
theorem chooseChangeMode_nil (sc : SearchContext) (a : Attempt) (c : Candidate) :
    sc.chooseChangeMode a c [] = .noChangeMode :=
  rfl

/-- A change mode that does not pass the limit test: the wallet goes on with the rest of the
list. -/
theorem chooseChangeMode_cons_of_not_passesLimitTest (h : ¬ sc.PassesLimitTest a c m)
    (rest : List ChangeMode) : sc.chooseChangeMode a c (m :: rest) = sc.chooseChangeMode a c rest :=
  by rw [chooseChangeMode, ite_eq_right h]

/-- A change mode that passes both tests: the choice returns `.passes m b`. -/
theorem chooseChangeMode_cons_of_ok {b : TransactionBalance} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .ok b) (rest : List ChangeMode) :
    sc.chooseChangeMode a c (m :: rest) = .passes m b := by
  rw [chooseChangeMode, ite_eq_left h, hc]

/-- A change mode that fails the balance test: the wallet goes on with the rest of the list. -/
theorem chooseChangeMode_cons_of_fails {err : ModeError} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .fails err) (rest : List ChangeMode) :
    sc.chooseChangeMode a c (m :: rest) = sc.chooseChangeMode a c rest := by
  rw [chooseChangeMode, ite_eq_left h, hc]

/-- A change mode that the wallet skips: the wallet goes on with the rest of the list. -/
theorem chooseChangeMode_cons_of_skipsSplit (h : sc.SkipsSplit a c m) (rest : List ChangeMode) :
    sc.chooseChangeMode a c (m :: rest) = sc.chooseChangeMode a c rest := by
  obtain ⟨hlim, hsplit, hc⟩ := h
  rw [chooseChangeMode, ite_eq_left hlim, hc]
  exact ite_eq_left ⟨hsplit, rfl⟩

/-- A change mode that passes the limit test, whose call ends the search with `e`, and that the
wallet does not skip: the choice returns `.error e`. -/
theorem chooseChangeMode_cons_of_ends {e : SearchError} (h : sc.PassesLimitTest a c m)
    (hc : sc.balanceCall a c m = .ends e) (hnot : ¬ sc.SkipsSplit a c m)
    (rest : List ChangeMode) : sc.chooseChangeMode a c (m :: rest) = .error e := by
  rw [chooseChangeMode, ite_eq_left h, hc]
  refine ite_eq_right fun ⟨hsplit, he⟩ => hnot ⟨h, hsplit, ?_⟩
  rw [hc, he]

/-! ### The choice and the evaluation -/

/-- The choice over a list is the outcome of the evaluation over the change modes of the list that
the wallet does not skip, for every record before the evaluation. -/
theorem chooseChangeMode_eq_evaluateFrom (sc : SearchContext) (a : Attempt) (c : Candidate) :
    ∀ (l : List ChangeMode) (record : Option DustRecord),
      sc.chooseChangeMode a c l = (sc.evaluateFrom a c (sc.withoutSkipped a c l) record).outcome
  | [], _ => rfl
  | m :: rest, record => by
    by_cases hlim : sc.PassesLimitTest a c m
    · cases hc : sc.balanceCall a c m with
      | ok b =>
        rw [chooseChangeMode_cons_of_ok hlim hc,
          withoutSkipped_cons_of_not (not_skipsSplit_of_balanceCall_eq_ok hc),
          evaluateFrom_cons_of_ok hlim hc]
      | fails err =>
        rw [chooseChangeMode_cons_of_fails hlim hc,
          withoutSkipped_cons_of_not (not_skipsSplit_of_balanceCall_eq_fails hc),
          evaluateFrom_cons_of_fails hlim hc]
        exact chooseChangeMode_eq_evaluateFrom sc a c rest _
      | ends e =>
        by_cases hskip : sc.SkipsSplit a c m
        · rw [chooseChangeMode_cons_of_skipsSplit hskip, withoutSkipped_cons_of_skipsSplit hskip]
          exact chooseChangeMode_eq_evaluateFrom sc a c rest record
        · rw [chooseChangeMode_cons_of_ends hlim hc hskip, withoutSkipped_cons_of_not hskip,
            evaluateFrom_cons_of_ends hlim hc]
    · rw [chooseChangeMode_cons_of_not_passesLimitTest hlim,
        withoutSkipped_cons_of_not fun ⟨h, _⟩ => hlim h,
        evaluateFrom_cons_of_not_passesLimitTest hlim]
      exact chooseChangeMode_eq_evaluateFrom sc a c rest record

/-- The choice over a list in which every change mode has one change output is the outcome of the
evaluation over the list, for every record before the evaluation. -/
theorem chooseChangeMode_eq_evaluateFrom_of_isOneOutput (sc : SearchContext) (a : Attempt)
    (c : Candidate) {l : List ChangeMode} (h : ∀ m ∈ l, m.IsOneOutput)
    (record : Option DustRecord) :
    sc.chooseChangeMode a c l = (sc.evaluateFrom a c l record).outcome := by
  rw [chooseChangeMode_eq_evaluateFrom sc a c l record, withoutSkipped_eq_self sc a c h]

/-- The choice without splits is the evaluation. Under the guarantees, the choice over the list of
the change strategy for the attempt is the outcome of the evaluation of the candidate, for every
record before the evaluation: the same change mode and balance, the same error, or no change
mode. -/
theorem chooseChangeMode_changeModes (hg : sc.Guarantees) (a : Attempt) (c : Candidate)
    (record : Option DustRecord) :
    sc.chooseChangeMode a c (sc.changeModes a.kind a.sources) = (sc.evaluate a c record).outcome :=
  chooseChangeMode_eq_evaluateFrom_of_isOneOutput sc a c (hg.oneOutput a.kind a.sources) record

/-! ### The outcome of the choice -/

/-- A decomposition of the change modes that the wallet does not skip, for the list. Let the change
modes of `l` that the wallet does not skip be `pre' ++ m :: post'`, and let every change mode of
`pre'` fail a test without an error that ends the search. Then `l` is `pre ++ m :: post`, the wallet
goes past every change mode of `pre`, the wallet does not skip `m`, and the change modes of `post`
that the wallet does not skip are `post'`. -/
theorem exists_of_withoutSkipped_eq {l pre' post' : List ChangeMode}
    (hl : sc.withoutSkipped a c l = pre' ++ m :: post')
    (hpre' : ∀ m' ∈ pre', sc.FailsTests a c m') :
    ∃ pre post, l = pre ++ m :: post ∧ (∀ m' ∈ pre, sc.GoesPast a c m') ∧
      ¬ sc.SkipsSplit a c m ∧ sc.withoutSkipped a c post = post' := by
  obtain ⟨l₁, l₂, hl12, hf1, hf2⟩ := List.filter_eq_append_iff.mp hl
  obtain ⟨k₁, k₂, hk, hk1, hkm, hf⟩ := List.filter_eq_cons_iff.mp hf2
  refine ⟨l₁ ++ k₁, k₂, by rw [hl12, hk, List.append_assoc], fun m' hm' => ?_, ?_, hf⟩
  · by_cases hs : sc.SkipsSplit a c m'
    · exact Or.inr hs
    · rcases List.mem_append.mp hm' with h1 | h2
      · refine Or.inl (hpre' m' ?_)
        rw [← hf1]
        exact (mem_withoutSkipped_iff sc a c l₁ m').mpr ⟨h1, hs⟩
      · refine absurd ?_ (hk1 m' h2)
        rw [decide_eq_false hs]
        rfl
  · intro hs
    rw [decide_eq_true hs] at hkm
    nomatch hkm

/-- The converse of `SearchContext.exists_of_withoutSkipped_eq`. Let the wallet go past every
change mode of `pre`, and let it not skip `m`. Then the change modes of `pre ++ m :: post` that the
wallet does not skip are `pre' ++ m :: sc.withoutSkipped a c post`, for a list `pre'` whose change
modes fail a test without an error that ends the search. -/
theorem withoutSkipped_append_cons {pre : List ChangeMode} (hpre : ∀ m' ∈ pre, sc.GoesPast a c m')
    (hm : ¬ sc.SkipsSplit a c m) (post : List ChangeMode) :
    ∃ pre', sc.withoutSkipped a c (pre ++ m :: post) = pre' ++ m :: sc.withoutSkipped a c post ∧
      ∀ m' ∈ pre', sc.FailsTests a c m' := by
  refine ⟨sc.withoutSkipped a c pre, ?_, fun m' hm' => ?_⟩
  · rw [withoutSkipped, List.filter_append]
    exact congrArg _ (withoutSkipped_cons_of_not hm post)
  · obtain ⟨hmem, hs⟩ := (mem_withoutSkipped_iff sc a c pre m').mp hm'
    rcases hpre m' hmem with hf | hskip
    · exact hf
    · exact absurd hskip hs

/-- The choice returns `.passes m b` exactly when the list is `pre ++ m :: post`, the wallet goes
past every change mode of `pre`, `m` passes the limit test, and the call for `m` returns `b`. -/
theorem chooseChangeMode_eq_passes_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (l : List ChangeMode) (m : ChangeMode) (b : TransactionBalance) :
    sc.chooseChangeMode a c l = .passes m b ↔
      ∃ pre post, l = pre ++ m :: post ∧ (∀ m' ∈ pre, sc.GoesPast a c m') ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .ok b := by
  rw [chooseChangeMode_eq_evaluateFrom sc a c l none]
  constructor
  · intro h
    obtain ⟨pre', post', hl, hpre', hlim, hb⟩ := (evaluateFrom_outcome_eq_passes_iff ..).mp h
    obtain ⟨pre, post, hlist, hpre, _, _⟩ := exists_of_withoutSkipped_eq hl hpre'
    exact ⟨pre, post, hlist, hpre, hlim, hb⟩
  · intro ⟨pre, post, hl, hpre, hlim, hb⟩
    obtain ⟨pre', heq, hpre'⟩ :=
      withoutSkipped_append_cons hpre (not_skipsSplit_of_balanceCall_eq_ok hb) post
    rw [hl, heq]
    exact (evaluateFrom_outcome_eq_passes_iff ..).mpr ⟨pre', _, rfl, hpre', hlim, hb⟩

/-- The choice returns `.error e` exactly when the list is `pre ++ m :: post`, the wallet goes past
every change mode of `pre`, `m` passes the limit test, the call for `m` ends the search with `e`,
and the wallet does not skip `m`. -/
theorem chooseChangeMode_eq_error_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (l : List ChangeMode) (e : SearchError) :
    sc.chooseChangeMode a c l = .error e ↔
      ∃ pre m post, l = pre ++ m :: post ∧ (∀ m' ∈ pre, sc.GoesPast a c m') ∧
        sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .ends e ∧ ¬ sc.SkipsSplit a c m := by
  rw [chooseChangeMode_eq_evaluateFrom sc a c l none]
  constructor
  · intro h
    obtain ⟨pre', m, post', hl, hpre', hlim, he⟩ := (evaluateFrom_outcome_eq_error_iff ..).mp h
    obtain ⟨pre, post, hlist, hpre, hnot, _⟩ := exists_of_withoutSkipped_eq hl hpre'
    exact ⟨pre, m, post, hlist, hpre, hlim, he, hnot⟩
  · intro ⟨pre, m, post, hl, hpre, hlim, he, hnot⟩
    obtain ⟨pre', heq, hpre'⟩ := withoutSkipped_append_cons hpre hnot post
    rw [hl, heq]
    exact (evaluateFrom_outcome_eq_error_iff ..).mpr ⟨pre', m, _, rfl, hpre', hlim, he⟩

/-- The choice returns `.noChangeMode` exactly when the wallet goes past every change mode of the
list. -/
theorem chooseChangeMode_eq_noChangeMode_iff (sc : SearchContext) (a : Attempt) (c : Candidate)
    (l : List ChangeMode) :
    sc.chooseChangeMode a c l = .noChangeMode ↔ ∀ m ∈ l, sc.GoesPast a c m := by
  rw [chooseChangeMode_eq_evaluateFrom sc a c l none, evaluateFrom_outcome_eq_noChangeMode_iff]
  constructor
  · intro h m hm
    by_cases hs : sc.SkipsSplit a c m
    · exact Or.inr hs
    · exact Or.inl (h m ((mem_withoutSkipped_iff sc a c l m).mpr ⟨hm, hs⟩))
  · intro h m hm
    obtain ⟨hmem, hs⟩ := (mem_withoutSkipped_iff sc a c l m).mp hm
    rcases h m hmem with hf | hskip
    · exact hf
    · exact absurd hskip hs

/-! ### A change mode of a choice -/

/-- The facts of a choice. If the choice over `l` returns the change mode `m` and the balance `b`,
then `l` is `pre ++ m :: post`; for no change mode of `pre` is the candidate both within the limits
and admissible; the candidate passes the limit test in `m`; the call for `m` returns `b`; and the
candidate is admissible in `m`, in the rule context of the attempt. -/
theorem chooseChangeMode_passes_facts {l : List ChangeMode} {b : TransactionBalance}
    (h : sc.chooseChangeMode a c l = .passes m b) :
    ∃ pre post, l = pre ++ m :: post ∧
      (∀ m' ∈ pre, ¬ (sc.PassesLimitTest a c m' ∧ Admissible (sc.attemptContext a) c m')) ∧
      sc.PassesLimitTest a c m ∧ sc.balanceCall a c m = .ok b ∧
      Admissible (sc.attemptContext a) c m := by
  obtain ⟨pre, post, hl, hpre, hlim, hb⟩ := (chooseChangeMode_eq_passes_iff ..).mp h
  exact ⟨pre, post, hl, fun m' hm' => (hpre m' hm').not_admissible, hlim, hb,
    (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee a.kind) c m).mp ⟨b, hb⟩⟩

/-- The order of preference. Let `modes` be a list with splits for `base`, and let the choice over
`modes` return a change mode `m` with two or more change outputs. Then `modes` is
`pre ++ m :: post`; for no change mode of `pre` is the candidate both within the limits and
admissible; and the change mode of `base` with the change target of `m` is in `post`. -/
theorem chooseChangeMode_passes_split {base modes : List ChangeMode} {b : TransactionBalance}
    (hmodes : ListWithSplits base modes) (h : sc.chooseChangeMode a c modes = .passes m b)
    (hsplit : ¬ m.IsOneOutput) :
    ∃ pre post, modes = pre ++ m :: post ∧
      (∀ m' ∈ pre, ¬ (sc.PassesLimitTest a c m' ∧ Admissible (sc.attemptContext a) c m')) ∧
      ∃ m₀ ∈ post, m₀ ∈ base ∧ m₀.target = m.target := by
  obtain ⟨pre, post, hl, hpre, _⟩ := chooseChangeMode_passes_facts h
  exact ⟨pre, post, hl, hpre, hmodes.exists_after hl hsplit⟩

end SearchContext

end InputSelection
