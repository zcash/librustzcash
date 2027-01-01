import InputSelection.ReportClosed
import InputSelection.ChangeStrategyFacts

/-!
# The facts about the further attempts

This module holds the theorems about the attempt with the notes of one value pool alone
(`Attempt.further`) and the conditions under which the wallet makes it after the ordinary attempts
of a group (`SearchContext.FurtherPool`).

* A selection that passes rule V3 with its change in a value pool `x` in the first stage of closure
  has a note of `x`, under the guarantees (`SearchContext.notes_ne_nil_of_ruleV3`).
* Rule V2 for a selection of notes of one value pool `x` in the first stage of closure, with the
  change in `x`: under the guarantees, and when rules V0 and V3 hold, rule V2 holds exactly when the
  payouts with the ZIP 233 amount plus the mode fee are more than 0
  (`SearchContext.ruleV2Holds_further_iff`). So an all-notes call of a further attempt ends with the
  error "closed pool deposit" only when that sum is 0
  (`SearchContext.total_add_modeFee_eq_zero_of_closedPoolDeposit`).
* The fourth condition: let no payment go to `x`. An ordinary attempt of the group has the notes of
  `x` as its only source class exactly when `x` is the first value pool of the group and the last
  first set of transparent outputs is empty (`SearchContext.exists_ordinaryAttempt_single_iff`).
* Under the first three conditions, and without a payment in `x`, the list of the search has the
  attempt with the notes of `x` alone, as an ordinary attempt or as a further attempt
  (`SearchContext.further_mem_attempts`).
* The third condition for the lists of a change strategy of the wallet: for a value pool `x` in the
  first stage of closure, it holds exactly when the account can receive change in `x` and in no open
  value pool, and the policy is not `requireTransparentChange`
  (`SearchContext.exists_mem_listedModes_withStrategy_iff`).

No definition or theorem of this module names a particular value pool. -/

namespace InputSelection

/-- Without transparent outputs and with one source value pool `x`, the candidate of a selection has
no value in the input classes other than the notes of `x`. -/
theorem Selection.sumClassesExcept_totals_eq_zero {floor : Nat} {e : EligibleNotes floor} {x : Pool}
    (hsrc : e.attemptSources = PoolSet.single x) (houtputs : e.outputs = []) (s : Selection e) :
    sumClassesExcept s.candidate.totals (.notes x) = 0 := by
  refine sumClassesExcept_eq_zero fun j => InputClass.of_notes_of_pool?_eq_none
    (P := fun j => j ≠ .notes x → s.candidate.totals j = 0)
    (fun y hy => ?_) (fun k hk _ => ?_) j
  · refine (s.countsAgree_candidate (.notes y)).mp (s.counts_eq_zero_of_not_source ?_)
    rw [hsrc]
    exact (PoolSet.single_eq_false_iff x y).mpr fun h => hy (congrArg InputClass.notes h)
  · refine (s.countsAgree_candidate k).mp ?_
    cases k with
    | notes y => nomatch hk
    | transparent t =>
      show SpendableOutput.countIn e.outputs t = 0
      rw [houtputs]
      rfl

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {L : AttemptLocks} {x : Pool}

/-! ## The attempt with the notes of one value pool alone -/

/-- The fourth condition, for a value pool without a payment. Let the value pool `x` hold no
payment, and let the change strategy list a change mode for the notes of `x` alone. Then an ordinary
attempt of the group of `L` has the notes of `x` as its only source class exactly when two facts
hold: `x` is the first value pool of the group in the pool order, and the last first set of
transparent outputs of the group is empty (`SearchContext.lastFirstSet`). -/
theorem exists_ordinaryAttempt_single_iff (hpay : sc.payouts.payments x = [])
    (hlist : sc.listedModes .general (.ofPools (PoolSet.single x)) ≠ []) :
    (∃ a ∈ sc.ordinaryAttempts lists L,
        a.sources = PoolSet.single x ∧ a.outputs = []) ↔
      (sc.eligiblePools lists L).firstPools 1 = PoolSet.single x ∧
        sc.lastFirstSet lists L = [] := by
  constructor
  · intro ⟨a, ha, hsrc, hout⟩
    obtain ⟨r, hr, ha⟩ := List.mem_flatMap.mp ha
    obtain ⟨hlocks, hround⟩ := (sc.mem_groupRounds_iff lists L r).mp hr
    rw [hlocks] at ha
    obtain ⟨_, hmem⟩ := (sc.mem_roundAttempts_iff _ r a).mp ha
    rcases hmem with hmem | hmem
    · obtain ⟨_, rfl⟩ := (r.mem_toList_outputsAttempt?_iff a).mp hmem
      exact absurd ((congrFun hsrc x).trans (PoolSet.single_self x)) Bool.false_ne_true
    · obtain ⟨hnotes, ⟨_, y, hy, _, rfl⟩ | ⟨k, hk, hkc, rfl⟩⟩ :=
        (r.mem_notesAttempts_iff sc.payouts _ a).mp hmem
      · have hxy : x = y := (PoolSet.single_eq_true_iff y x).mp
          ((congrFun hsrc x).trans (PoolSet.single_self x))
        have hpos := hy.paymentCount_pos
        rw [← hxy, Payouts.paymentCount, hpay] at hpos
        exact absurd hpos (Nat.lt_irrefl 0)
      · have hcard := congrArg PoolSet.card hsrc
        rw [PoolSet.card_firstPools, PoolSet.card_single, Nat.min_eq_left hkc] at hcard
        refine ⟨hcard ▸ hsrc, ?_⟩
        rcases hround with ⟨hno, _⟩ | ⟨_, hlast | hlater⟩
        · exact absurd (hno.symm.trans hnotes) Bool.false_ne_true
        · exact hlast.symm.trans hout
        · obtain ⟨s, _, hs, heq, _⟩ := SpendableOutput.of_mem_growingSets hlater
          exact absurd (List.append_eq_nil_iff.mp (heq.symm.trans hout)).2 hs
  · intro ⟨hfirst, hlast⟩
    have hcard := congrArg PoolSet.card hfirst
    rw [PoolSet.card_firstPools, PoolSet.card_single] at hcard
    have hone : 1 ≤ (sc.eligiblePools lists L).card := by omega
    refine ⟨Attempt.further L x, List.mem_flatMap.mpr
      ⟨{ locks := L, outputs := [], withNotes := true }, ?_, ?_⟩, rfl, rfl⟩
    · exact (sc.mem_groupRounds_iff lists L _).mpr ⟨rfl, .inr ⟨rfl, .inl hlast.symm⟩⟩
    · refine (sc.mem_roundAttempts_iff _ _ _).mpr ⟨hlist, .inr ?_⟩
      refine (Round.mem_notesAttempts_iff _ sc.payouts _ _).mpr ⟨rfl, .inr
        ⟨1, Nat.le_refl 1, hone, ?_⟩⟩
      rw [hfirst]
      rfl

/-- The attempt with the notes of one value pool alone. Let `L` be the lock classes of a group of
the policy, and let the value pool `x` hold no payment and satisfy the first three conditions of
`SearchContext.FurtherPool`: `x` is in the first stage of closure, `x` is a value pool of the group,
and the change strategy lists a change mode whose change goes to `x` for the notes of `x` alone.
Then the attempt with the notes of `x` alone is in the list of the search: it is an ordinary attempt
of the group or a further attempt. -/
theorem further_mem_attempts (hL : L ∈ sc.policy.attemptLocks) (hx : sc.closures x = .firstStage)
    (hpay : sc.payouts.payments x = []) (hpool : sc.eligiblePools lists L x = true)
    (hlist : ∃ m ∈ sc.listedModes .general (.ofPools (PoolSet.single x)),
      changePool m.destination = some x) :
    Attempt.further L x ∈ sc.attempts lists := by
  refine (sc.mem_attempts_iff_group lists _).mpr ⟨L, hL, ?_⟩
  by_cases hord : Attempt.further L x ∈ sc.ordinaryAttempts lists L
  · exact .inl hord
  · refine .inr ((sc.mem_furtherAttempts_iff lists L _).mpr ⟨x, ⟨hx, hpool, hlist, ?_⟩, rfl⟩)
    intro a ha ⟨hsrc, hout⟩
    refine hord ?_
    have hkind : a.kind = .general := by
      cases hk : a.kind with
      | general => rfl
      | paymentPool =>
        obtain ⟨y, hy, _, hsrc', _⟩ := sources_eq_single_of_mem_attempts
          ((sc.mem_attempts_iff_group lists a).mpr ⟨L, hL, .inl ha⟩) hk
        have hxy : y = x := (PoolSet.single_eq_true_iff x y).mp
          ((congrFun (hsrc.symm.trans hsrc') y).trans (PoolSet.single_self y))
        have hpos := hy.paymentCount_pos
        rw [hxy, Payouts.paymentCount, hpay] at hpos
        exact absurd hpos (Nat.lt_irrefl 0)
    have hlocks := locks_of_mem_ordinaryAttempts ha
    obtain ⟨_, _, _, _⟩ := a
    subst hsrc hout hkind hlocks
    exact ha

/-! ## Rule V2 and the error "closed pool deposit" -/

/-- A selection with its change in a value pool in the first stage of closure has a note of that
value pool. Let the fixed context have the guarantees, let `x` be in the first stage of closure, and
let the change of `m` go to `x`. Let rule V3 hold for the candidate of the selection `s` in `m`, in
the rule context of the attempt `a`. Then `s` has a note of `x`. -/
theorem notes_ne_nil_of_ruleV3 (hg : sc.Guarantees) {a : Attempt}
    (hx : sc.closures x = .firstStage) {m : ChangeMode}
    (hdest : changePool m.destination = some x) {floor : Nat} {e : EligibleNotes floor}
    {s : Selection e} (hv3 : RuleV3 (sc.attemptContext a) s.candidate m) : s.notes x ≠ [] :=
  List.length_pos_iff.mp ((s.countsAgree_candidate.totals_pos_iff (.notes x)).mp
    (ruleV3_firstStage_source (hg.rules a.kind).listedFirstStageSource s.countsAgree_candidate hv3
      x hx hdest))

/-- Rule V2 for the notes of one value pool in the first stage of closure, with the change in that
value pool.

Hypotheses: the fixed context has the guarantees; the attempt with the notes of `x` alone is in the
list of the search; `x` is in the first stage of closure, and the change of `m` goes to `x`; and
rules V3 and V0 hold in `m` for the candidate of the selection `s` of the eligible notes of the
attempt. Such a selection has a note (`SearchContext.notes_ne_nil_of_ruleV3`).

Conclusion: rule V2 at the surplus holds exactly when the payouts, with the ZIP 233 amount, plus the
mode fee are more than 0. So the input total of the notes of `x` is in no bound of the rule. -/
theorem ruleV2Holds_further_iff (hg : sc.Guarantees) (ha : Attempt.further L x ∈ sc.attempts lists)
    (hx : sc.closures x = .firstStage) {m : ChangeMode} (hdest : changePool m.destination = some x)
    {s : Selection (v.attemptEligible sc.params.floor (PoolSet.single x) L)}
    (hv3 : RuleV3 (sc.attemptContext (.further L x)) s.candidate m)
    (hv0 : RuleV0 (sc.attemptContext (.further L x)) s.candidate m) :
    (sc.attemptContext (.further L x)).RuleV2Holds s.candidate m ↔
      0 < sc.payouts.total + (sc.attemptContext (.further L x)).modeFee m s.candidate.counts := by
  have hsources := Selection.sources_candidate_eq_of_ne_nil (s := s) fun y hy =>
    (PoolSet.single_eq_true_iff x y).mp hy ▸ notes_ne_nil_of_ruleV3 hg hx hdest hv3
  refine (ruleV2Holds_iff_of_changePool_firstStage (hg.rules .general) s.countsAgree_candidate
    (sourcesUsable_of_mem_attempts ha hsources) hv3 hv0 hx hdest).trans ?_
  rw [s.sumClassesExcept_totals_eq_zero rfl rfl]
  rfl

/-- The error "closed pool deposit" in a call for the notes of one value pool alone. Let the fixed
context have the guarantees, let the lists agree with the view and pass the test of the range, and
let the all-notes calls return the entries `entries`. Let the result of the entry `e` of `entries`
be the error `.closedPoolDeposit y`, for an attempt with the only source value pool `x` and without
a transparent output. Then the payouts, with the ZIP 233 amount, plus the mode fee of `e` are 0. -/
theorem total_add_modeFee_eq_zero_of_closedPoolDeposit {entries : List AllNotesEntry}
    {e : AllNotesEntry}
    (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (hpass : sc.passesRange lists = true) (h : sc.allNotesCalls lists = .ok entries)
    (he : e ∈ entries) {y : Pool}
    (hr : e.result = .error (.closedPoolDeposit y)) (hsrc : e.attempt.sources = PoolSet.single x)
    (houtputs : e.attempt.outputs = []) :
    sc.payouts.total +
      (sc.attemptContext e.attempt).modeFee e.changeMode e.candidate.counts = 0 := by
  have hfacts := closedPoolDeposit_facts_of_mem_allNotesCalls hagree hpass h he hr
  obtain ⟨_, hm, _⟩ := entry_pair_of_mem_allNotesCalls h he
  have hsy : e.attempt.sources y = true :=
    (hg.rules e.attempt.kind).listedFirstStageSource e.attempt.sourceSummary e.changeMode
      (by rw [ruleContext_changeModes]; exact hm) y (hfacts.changePoolEq hg) (hfacts.firstStage hg)
  rw [hsrc, PoolSet.single_eq_true_iff] at hsy
  have hle := hfacts.outflowLe hg
  rw [candidate_eq_of_mem_allNotesCalls hagree hpass h he, hsy,
    Selection.sumClassesExcept_totals_eq_zero hsrc houtputs] at hle
  rw [candidate_eq_of_mem_allNotesCalls hagree hpass h he]
  exact Nat.le_zero.mp hle

/-! ## The third condition for the lists of a change strategy -/

/-- The third condition of `SearchContext.FurtherPool` for the lists of the change strategy `s`. Let
the value pool `x` be in the first stage of closure. For the notes of `x` alone, the list has a
change mode whose change goes to `x` exactly when three facts hold: the policy is not
`requireTransparentChange`, the account can receive change in `x`, and the account can receive
change in no open value pool. -/
theorem exists_mem_listedModes_withStrategy_iff (sc : SearchContext) (s : ChangeStrategy)
    (hx : sc.closures x = .firstStage) :
    (∃ m ∈ (sc.withStrategy s).listedModes .general (.ofPools (PoolSet.single x)),
        changePool m.destination = some x) ↔
      s.policy ≠ .requireTransparentChange ∧ sc.canReceiveChange x = true ∧
        ∀ y, sc.canReceiveChange y = true → sc.closures y ≠ .notClosed := by
  have hU : ∃ y, (SourceSummary.ofPools (PoolSet.single x)).pools y = true :=
    ⟨x, PoolSet.single_self x⟩
  constructor
  · intro ⟨m, hm, hdest⟩
    refine ⟨fun hp => ?_, ChangeStrategy.canReceive_of_mem_modes hm hdest, fun y hy hopen => ?_⟩
    · exact Option.some_ne_none x
        (hdest.symm.trans (ChangeStrategy.changePool_eq_none_of_mem_modes hp hm))
    · have hmem := ChangeStrategy.mem_changePools_of_mem_modes hm hdest
      have hne : sc.closures.poolsIn .notClosed sc.canReceiveChange ≠ [] :=
        List.ne_nil_of_mem (PoolClosures.mem_poolsIn_iff.mpr ⟨hy, hopen⟩)
      rw [ChangeStrategy.changePools_general hU (.inl rfl),
        ChangeStrategy.generalPools_of_open hne] at hmem
      exact Closure.noConfusion (hx.symm.trans (PoolClosures.mem_poolsIn_iff.mp hmem).2)
  · intro ⟨hp, hrecv, hclosed⟩
    have hnil : sc.closures.poolsIn .notClosed sc.canReceiveChange = [] :=
      List.eq_nil_iff_forall_not_mem.mpr fun y hy =>
        have ⟨h, hopen⟩ := PoolClosures.mem_poolsIn_iff.mp hy
        hclosed y h hopen
    have hshielded : .shielded x ∈ s.shieldedChange sc.closures sc.canReceiveChange .general
        (.ofPools (PoolSet.single x)) := by
      refine List.mem_map.mpr ⟨x, ?_, rfl⟩
      rw [ChangeStrategy.changePools_general hU (.inl rfl),
        ChangeStrategy.generalPools_of_no_open hnil]
      exact PoolClosures.mem_poolsIn_iff.mpr
        ⟨Bool.and_eq_true_iff.mpr ⟨PoolSet.single_self x, hrecv⟩, hx⟩
    refine ⟨Successor.toMode (.shielded x), mem_baseListOf_iff.mpr (.inr ⟨_, ?_, rfl⟩), rfl⟩
    cases hpol : s.policy with
    | shieldChange => rwa [ChangeStrategy.changeOutputs_of_shieldChange hpol]
    | transparentChangeAllowed =>
      rw [ChangeStrategy.changeOutputs_of_transparentChangeAllowed hpol,
        ite_eq_right (List.ne_nil_of_mem hshielded)]
      exact hshielded
    | requireTransparentChange => exact absurd hpol hp

end SearchContext

end InputSelection
