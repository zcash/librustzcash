import InputSelection.RequestProposal
import InputSelection.ChangeStrategyFacts

/-!
# The functions for a request with a change strategy

This module defines the functions for a request whose lists of change modes are those of a change
strategy (`SearchContext.withStrategy`): the function for a request
(`SearchContext.runRequestFor`), the function with its report (`SearchContext.runRequestReportFor`)
and the proposal (`SearchContext.proposeRequestFor`). Each is the function of the fixed context
`sc.withStrategy s`, with one change of its error. The check of the change modes can fail because
the caller gave a change memo: a change memo needs a shielded change output. When the check would
pass without the change memo (`SearchContext.withMemo`), the error is
`RequestError.noChangeOutputForMemo` in place of `RequestError.noPotentialChangeMode`
(`SearchContext.strategyError`). The error of the first check that fails, with this change, is
`SearchContext.checkErrorFor?`.

The module holds these theorems about `SearchContext.checkErrorFor?`:

* it is `none` exactly when every check passes (`SearchContext.checkErrorFor?_eq_none_iff`);
* it is `RequestError.noChangeOutputForMemo` exactly when the checks before the check of the change
  modes pass, and that check fails with the change strategy and passes without the change memo
  (`SearchContext.checkErrorFor?_eq_noChangeOutputForMemo_iff`);
* it is `RequestError.noPotentialChangeMode` exactly when the checks before pass, that check fails,
  and the request with the change strategy has no potential attempt
  (`SearchContext.checkErrorFor?_eq_noPotentialChangeMode_iff`);
* every other error is that of `SearchContext.checkError?`
  (`SearchContext.checkErrorFor?_eq_some_iff_of_ne`);
* a request without a change memo never has the error
  `RequestError.noChangeOutputForMemo` (`SearchContext.checkErrorFor?_of_not_hasMemo`);
* when the error is `RequestError.noChangeOutputForMemo`, no change mode that the change strategy
  lists without the change memo for a potential attempt of the request has a shielded change output
  (`SearchContext.changePool_eq_none_of_noChangeOutputForMemo`).

Without a change memo, the check of the change modes passes exactly when the request with the change
strategy has a potential attempt (`SearchContext.hasPotentialChangeMode_withStrategy_iff`), because
no list of a change strategy is then empty. With a change memo and the policy
`requireTransparentChange`, it always fails
(`SearchContext.not_hasPotentialChangeMode_of_requireTransparentChange`), because every list is then
empty.

The errors of the three functions are those of `SearchContext.checkErrorFor?` and of the test of the
range (`SearchContext.runRequestFor_eq_error_iff`, `SearchContext.runRequestReportFor_eq`,
`SearchContext.proposeRequestFor_eq`). With the policy `requireTransparentChange`, the proposal does
not depend on the sweep plan (`SearchContext.proposeRequestFor_of_requireTransparentChange`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

/-! ## The error of a request with a change strategy -/

/-- The error of a request with a change strategy. The argument `sc` is the fixed context, `s` is
the change strategy, and the last argument is an error of the function for the fixed context
`sc.withStrategy s`. The error `.noPotentialChangeMode` becomes `.noChangeOutputForMemo` when `s`
lists a change mode for some potential attempt of the fixed context without a change memo
(`SearchContext.withMemo`). Every other error stays. -/
def strategyError (sc : SearchContext) (s : ChangeStrategy) : RequestError → RequestError
  | .noPotentialChangeMode =>
    if ((sc.withMemo false).withStrategy s).HasPotentialChangeMode then .noChangeOutputForMemo
    else .noPotentialChangeMode
  | e => e

/-- The error of the first check of a request that fails, for a request with a change strategy. The
argument `sc` is the fixed context, and `s` is the change strategy. The result is the error
`(sc.withStrategy s).checkError?`, changed by `sc.strategyError s`, and `none` when every check
passes. -/
def checkErrorFor? (sc : SearchContext) (s : ChangeStrategy) : Option RequestError :=
  (sc.withStrategy s).checkError?.map (sc.strategyError s)

/-- No check fails exactly when the fixed context with the lists of the change strategy passes the
checks. -/
theorem checkErrorFor?_eq_none_iff (sc : SearchContext) (s : ChangeStrategy) :
    sc.checkErrorFor? s = none ↔ (sc.withStrategy s).PassesChecks := by
  rw [checkErrorFor?, Option.map_eq_none_iff, checkError?_eq_none_iff]

/-- The error `e'` of `sc.strategyError s e`. Either `e` is `.noPotentialChangeMode` and the case of
the change memo decides, or `e` stays. -/
theorem strategyError_eq_iff (sc : SearchContext) (s : ChangeStrategy) (e e' : RequestError) :
    sc.strategyError s e = e' ↔
      (e = .noPotentialChangeMode ∧
        (((sc.withMemo false).withStrategy s).HasPotentialChangeMode ∧
            e' = .noChangeOutputForMemo ∨
          ¬ ((sc.withMemo false).withStrategy s).HasPotentialChangeMode ∧
            e' = .noPotentialChangeMode)) ∨
      (e ≠ .noPotentialChangeMode ∧ e = e') := by
  by_cases he : e = .noPotentialChangeMode
  · subst he
    unfold strategyError
    by_cases h : ((sc.withMemo false).withStrategy s).HasPotentialChangeMode
    · simp only [h, ite_true, true_and, not_true_eq_false, false_and, or_false, ne_eq]
      exact eq_comm
    · simp only [h, ite_false, false_and, not_false_eq_true, true_and, false_or, ne_eq,
        not_true_eq_false, or_false]
      exact eq_comm
  · have hstay : sc.strategyError s e = e := by
      cases e <;> first | rfl | exact absurd rfl he
    rw [hstay]
    exact ⟨fun h => .inr ⟨he, h⟩, fun h => h.elim (fun h => absurd h.1 he) fun h => h.2⟩

/-- The function `checkError?` never returns the error of the change memo. -/
theorem checkError?_ne_noChangeOutputForMemo (sc : SearchContext) :
    sc.checkError? ≠ some .noChangeOutputForMemo := by
  intro h
  simp only [checkError?_eq_some_iff, reduceCtorEq, and_false, exists_false, or_self] at h

/-- The error of the change memo. It is the result exactly when the checks before the check of the
change modes pass, the change strategy lists no change mode for any potential attempt, and it lists
one without the change memo. -/
theorem checkErrorFor?_eq_noChangeOutputForMemo_iff (sc : SearchContext) (s : ChangeStrategy) :
    sc.checkErrorFor? s = some .noChangeOutputForMemo ↔
      (sc.withStrategy s).checkError? = some .noPotentialChangeMode ∧
        ((sc.withMemo false).withStrategy s).HasPotentialChangeMode := by
  rw [checkErrorFor?, Option.map_eq_some_iff]
  constructor
  · intro ⟨e, he, heq⟩
    rcases (sc.strategyError_eq_iff s e _).mp heq with ⟨rfl, ⟨h, _⟩ | ⟨_, h⟩⟩ | ⟨_, rfl⟩
    · exact ⟨he, h⟩
    · nomatch h
    · exact absurd he (checkError?_ne_noChangeOutputForMemo _)
  · intro ⟨he, h⟩
    exact ⟨_, he, (sc.strategyError_eq_iff s _ _).mpr (.inl ⟨rfl, .inl ⟨h, rfl⟩⟩)⟩

/-- The check of the change modes without a change memo. Let the caller give no change memo:
`sc.settings.hasMemo = false`. Then the change strategy `s` lists a change mode for some potential
attempt exactly when the request of `sc.withStrategy s` has a potential attempt: every list of `s`
starts with a change mode without a change output. -/
theorem hasPotentialChangeMode_withStrategy_iff {sc : SearchContext} (s : ChangeStrategy)
    (h : sc.settings.hasMemo = false) :
    (sc.withStrategy s).HasPotentialChangeMode ↔
      (sc.withStrategy s).potentialAttempts ≠ [] := by
  constructor
  · intro ⟨_, hp, _⟩
    exact List.ne_nil_of_mem hp
  · intro hne
    obtain ⟨p, hp⟩ := List.exists_mem_of_ne_nil _ hne
    refine ⟨p, hp, ?_⟩
    show s.modes (!sc.settings.hasMemo) sc.settings.hasMemo sc.closures sc.canReceiveChange p.kind
      p.sourceSummary ≠ []
    rw [h, Bool.not_false, ChangeStrategy.modes_of_startsWithoutChange]
    exact List.cons_ne_nil _ _

/-- The error of the change modes. It is the result exactly when the checks before the check of the
change modes pass, the change strategy lists no change mode for any potential attempt, and the
request of `sc.withStrategy s` has no potential attempt. The second fact follows from the third. -/
theorem checkErrorFor?_eq_noPotentialChangeMode_iff (sc : SearchContext) (s : ChangeStrategy) :
    sc.checkErrorFor? s = some .noPotentialChangeMode ↔
      (sc.withStrategy s).checkError? = some .noPotentialChangeMode ∧
        (sc.withStrategy s).potentialAttempts = [] := by
  have hwithout : ¬ ((sc.withMemo false).withStrategy s).HasPotentialChangeMode ↔
      (sc.withStrategy s).potentialAttempts = [] :=
    (not_congr (hasPotentialChangeMode_withStrategy_iff (sc := sc.withMemo false) s rfl)).trans
      Decidable.not_not
  rw [checkErrorFor?, Option.map_eq_some_iff, ← hwithout]
  constructor
  · intro ⟨e, he, heq⟩
    rcases (sc.strategyError_eq_iff s e _).mp heq with ⟨rfl, ⟨_, h⟩ | ⟨h, _⟩⟩ | ⟨hne, h⟩
    · nomatch h
    · exact ⟨he, h⟩
    · exact absurd h hne
  · intro ⟨he, h⟩
    exact ⟨_, he, (sc.strategyError_eq_iff s _ _).mpr (.inl ⟨rfl, .inr ⟨h, rfl⟩⟩)⟩

/-- Every error other than the two errors of the change modes is the error of the first check that
fails for the fixed context with the lists of the change strategy. -/
theorem checkErrorFor?_eq_some_iff_of_ne (sc : SearchContext) (s : ChangeStrategy)
    {e : RequestError} (h : e ≠ .noPotentialChangeMode) (h' : e ≠ .noChangeOutputForMemo) :
    sc.checkErrorFor? s = some e ↔ (sc.withStrategy s).checkError? = some e := by
  rw [checkErrorFor?, Option.map_eq_some_iff]
  constructor
  · intro ⟨e', he, heq⟩
    rcases (sc.strategyError_eq_iff s e' _).mp heq with ⟨_, ⟨_, hm⟩ | ⟨_, hm⟩⟩ | ⟨_, rfl⟩
    · exact absurd hm h'
    · exact absurd hm h
    · exact he
  · exact fun he => ⟨e, he, (sc.strategyError_eq_iff s _ _).mpr (.inr ⟨h, rfl⟩)⟩

/-- Without a change memo, the error is that of the fixed context with the lists of the change
strategy, so it is never the error of the change memo. -/
theorem checkErrorFor?_of_not_hasMemo {sc : SearchContext} (s : ChangeStrategy)
    (h : sc.settings.hasMemo = false) : sc.checkErrorFor? s = (sc.withStrategy s).checkError? := by
  cases he : (sc.withStrategy s).checkError? with
  | none => rw [checkErrorFor?, he, Option.map_none]
  | some e =>
    rw [checkErrorFor?, he, Option.map_some]
    refine congrArg some ((sc.strategyError_eq_iff s e e).mpr ?_)
    by_cases hp : e = .noPotentialChangeMode
    · subst hp
      have hmodes := ((checkError?_eq_noPotentialChangeMode_iff _).mp he).2.2.2.2.2.2
      exact .inl ⟨rfl, .inr ⟨(withMemo_eq_self h).symm ▸ hmodes, rfl⟩⟩
    · exact .inr ⟨hp, rfl⟩

/-- The meaning of the error of the change memo. When the result is that error, every change mode
that the change strategy lists without the change memo for a potential attempt of
`sc.withStrategy s` has no shielded change output: it has transparent change or no change output. A
change memo needs a shielded change output, so no change output that the request can have carries
it. -/
theorem changePool_eq_none_of_noChangeOutputForMemo {sc : SearchContext} {s : ChangeStrategy}
    (h : sc.checkErrorFor? s = some .noChangeOutputForMemo) {p : PotentialAttempt}
    (hp : p ∈ (sc.withStrategy s).potentialAttempts) {m : ChangeMode}
    (hm : m ∈ ((sc.withMemo false).withStrategy s).listedModes p.kind p.sourceSummary) :
    changePool m.destination = none := by
  obtain ⟨herror, hwithout⟩ := (sc.checkErrorFor?_eq_noChangeOutputForMemo_iff s).mp h
  have hfails := ((checkError?_eq_noPotentialChangeMode_iff _).mp herror).2.2.2.2.2.2
  have hmemo : sc.settings.hasMemo = true := by
    cases hs : sc.settings.hasMemo with
    | true => rfl
    | false =>
      exact absurd (withMemo_eq_self hs ▸ hwithout) hfails
  have hempty : (sc.withStrategy s).listedModes p.kind p.sourceSummary = [] :=
    Decidable.byContradiction fun hne => hfails ⟨p, hp, hne⟩
  cases hc : changePool m.destination with
  | none => rfl
  | some x =>
    have hp : s.policy ≠ .requireTransparentChange := fun hp => by
      rw [ChangeStrategy.changePool_eq_none_of_mem_modes hp hm] at hc
      nomatch hc
    have hx : x ∈ s.changePools sc.closures sc.canReceiveChange p.kind p.sourceSummary :=
      ChangeStrategy.mem_changePools_of_mem_modes hm hc
    unfold withStrategy ChangeStrategy.modes at hempty
    dsimp only at hempty
    rw [hmemo, Bool.not_true, baseListOf_false,
      ChangeStrategy.changeOutputs_of_coinbase_or_memo hp (.inr rfl), List.map_eq_nil_iff] at hempty
    exact absurd (List.map_eq_nil_iff.mp hempty ▸ hx) List.not_mem_nil

/-- With the policy `requireTransparentChange` and a change memo, the check of the change modes
fails. Let the policy of `s` be `requireTransparentChange`, and let the caller give a change memo:
`sc.settings.hasMemo = true`. Then the change strategy lists no change mode for any potential
attempt. -/
theorem not_hasPotentialChangeMode_of_requireTransparentChange {sc : SearchContext}
    {s : ChangeStrategy} (hp : s.policy = .requireTransparentChange)
    (hmemo : sc.settings.hasMemo = true) : ¬ (sc.withStrategy s).HasPotentialChangeMode :=
  fun ⟨_, _, hne⟩ => hne (ChangeStrategy.modes_eq_nil_of_requireTransparentChange hp
    (by rw [hmemo, Bool.not_true]) hmemo)

/-! ## The functions for a request with a change strategy -/

/-- The function for a request with a change strategy. The argument `sc` is the fixed context, `s`
is the change strategy, and `lists` is the lists of the search. The result is that of
`(sc.withStrategy s).runRequest lists`, with its error changed by `sc.strategyError s`. -/
def runRequestFor (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists) :
    Except RequestError SearchRun :=
  ((sc.withStrategy s).runRequest lists).mapError (sc.strategyError s)

/-- The function for a request with its report and a change strategy. The arguments are those of
`SearchContext.runRequestFor`. The result is that of `(sc.withStrategy s).runRequestReport lists`,
with its error changed by `sc.strategyError s`. -/
def runRequestReportFor (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists) :
    Except RequestError RequestOutcome :=
  ((sc.withStrategy s).runRequestReport lists).mapError (sc.strategyError s)

/-- The proposal of a request with a change strategy. The arguments `sc`, `s` and `lists` are those
of `SearchContext.runRequestFor`, and `splitsOf` and `sweep?` are those of
`SearchContext.proposeRequest`. The result is that of `(sc.withStrategy s).proposeRequest`, with its
error changed by `sc.strategyError s`. -/
def proposeRequestFor (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) : Except RequestError RequestOutcome :=
  ((sc.withStrategy s).proposeRequest lists splitsOf sweep?).mapError (sc.strategyError s)

/-- The function for a request with a change strategy returns the value `r` of a search exactly when
the function for the fixed context with the lists of the change strategy returns it. -/
theorem runRequestFor_eq_ok_iff (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists)
    (r : SearchRun) :
    sc.runRequestFor s lists = .ok r ↔ (sc.withStrategy s).runRequest lists = .ok r := by
  unfold runRequestFor
  cases (sc.withStrategy s).runRequest lists with
  | ok r' => exact Iff.rfl
  | error e => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩

/-- The errors of the function for a request with a change strategy: the error of the first check
that fails (`SearchContext.checkErrorFor?`), or `.inputsOutOfRange` when the checks pass and the
lists fail the test of the range. -/
theorem runRequestFor_eq_error_iff (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists)
    (e : RequestError) :
    sc.runRequestFor s lists = .error e ↔
      sc.checkErrorFor? s = some e ∨
        (e = .inputsOutOfRange ∧ (sc.withStrategy s).PassesChecks ∧
          (sc.withStrategy s).passesRange lists = false) := by
  have hmap : sc.runRequestFor s lists = .error e ↔
      ∃ e', (sc.withStrategy s).runRequest lists = .error e' ∧ sc.strategyError s e' = e := by
    unfold runRequestFor
    cases (sc.withStrategy s).runRequest lists with
    | ok r => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
    | error e' =>
      exact ⟨fun h => ⟨e', rfl, Except.error.inj h⟩, fun ⟨_, h, h'⟩ => by
        rw [← h', ← Except.error.inj h]
        rfl⟩
  rw [hmap, checkErrorFor?, Option.map_eq_some_iff]
  constructor
  · intro ⟨e', he, heq⟩
    rcases (runRequest_eq_error_iff _ lists e').mp he with h | ⟨rfl, hc, hr⟩
    · exact .inl ⟨e', h, heq⟩
    · exact .inr ⟨heq.symm, hc, hr⟩
  · intro h
    rcases h with ⟨e', h, heq⟩ | ⟨rfl, hc, hr⟩
    · exact ⟨e', (runRequest_eq_error_iff _ lists e').mpr (.inl h), heq⟩
    · exact ⟨_, (runRequest_eq_error_iff _ lists _).mpr (.inr ⟨rfl, hc, hr⟩), rfl⟩

/-- The function with its report has the errors of `sc.runRequestFor s lists`, and the outcome
`(sc.withStrategy s).reportOutcome` for the value of the search. -/
theorem runRequestReportFor_eq (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists) :
    sc.runRequestReportFor s lists =
      (sc.runRequestFor s lists).map ((sc.withStrategy s).reportOutcome lists) := by
  unfold runRequestReportFor runRequestFor runRequestReport
  cases (sc.withStrategy s).runRequest lists <;> rfl

/-- The proposal has the errors of `sc.runRequestReportFor s lists`, and the finished outcome
`(sc.withStrategy s).finishOutcome` for its outcome. -/
theorem proposeRequestFor_eq (sc : SearchContext) (s : ChangeStrategy) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) :
    sc.proposeRequestFor s lists splitsOf sweep? =
      (sc.runRequestReportFor s lists).map
        ((sc.withStrategy s).finishOutcome lists splitsOf sweep?) := by
  unfold proposeRequestFor runRequestReportFor proposeRequest
  cases (sc.withStrategy s).runRequestReport lists <;> rfl

/-- With the policy `requireTransparentChange`, a request has no sweep. Let the policy of `s` be
`requireTransparentChange`. Then the proposal of a request with the change strategy `s` is the same
for every sweep plan `sweep?` as for `none`. -/
theorem proposeRequestFor_of_requireTransparentChange (sc : SearchContext) {s : ChangeStrategy}
    (hp : s.policy = .requireTransparentChange) (lists : SearchLists)
    (splitsOf : List Note → Option (AttemptKind → SourceSummary → List ChangeMode))
    (sweep? : Option SweepPlan) :
    sc.proposeRequestFor s lists splitsOf sweep? = sc.proposeRequestFor s lists splitsOf none :=
  congrArg (Except.mapError (sc.strategyError s))
    (proposeRequest_of_requiresTransparentChange (decide_eq_true hp) lists splitsOf sweep?)

end SearchContext

end InputSelection
