import InputSelection.ClassReasons

/-!
# The values of the two stages of a request by class

This module holds the theorems on the values of the two stages of a request by class (module
`ClassSelections`), under the assumptions of `ClassRequest.Assumptions`:

* the first stage has selected inputs with at least the least value, or
  `ClassRequest.FirstSelectionFails` holds, or the stage ends with the error of the fee rule
  (`ClassRequest.firstStage_cases`);
* the second stage has a reason whose statement holds, or the selected inputs of the kept choice, or
  the error of the fee rule (`ClassRequest.secondStage_cases`).

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {notes : Pool → List Note}
  {use : ExcessUse} {reports : EverythingReports}

/-! ## The first stage -/

/-- The value of the first stage.

Hypotheses: the assumptions hold.

Conclusion: one of three statements holds. The stage has selected inputs with the facts of
`ClassRequest.IsSelection`, and the output of the request has at least its least value. Or the stage
has none, and `ClassRequest.FirstSelectionFails` holds. Or the stage ends with the error of the fee
rule, and `ClassRequest.FirstSelectionFails` does not hold. -/
theorem firstStage_cases (ha : q.Assumptions lists v) :
    (∃ s, q.firstStage lists = .ok (some s) ∧ q.IsSelection lists s ∧
        (q.leastValue : Int) ≤ q.valueOf lists s ∧ ¬ q.FirstSelectionFails lists) ∨
      (q.firstStage lists = .ok none ∧ q.FirstSelectionFails lists) ∨
      (q.firstStage lists = .error .feeUnavailable ∧ ¬ q.FirstSelectionFails lists) := by
  cases hnotes : q.exactNotes? (lists.eligibleByAge q.locks) with
  | none =>
    refine Or.inr (Or.inl ⟨by rw [firstStage, hnotes], fun notes use h => ?_⟩)
    nomatch hnotes.symm.trans h
  | some notes =>
    cases huse : q.exactUse? notes with
    | none =>
      refine Or.inr (Or.inl ⟨by simp only [firstStage, hnotes, huse], fun notes' use h h' => ?_⟩)
      cases hnotes.symm.trans h
      nomatch huse.symm.trans h'
    | some use =>
      have hstage : q.firstStage lists = q.firstStageWith lists notes use := by
        simp only [firstStage, hnotes, huse]
      let s := q.firstSelection lists notes use.mode
      let n := q.allPart.eligibleCounts lists
      cases hwithin : s.choiceWithinLimits n with
      | false =>
        refine Or.inr (Or.inl ⟨hstage.trans (ite_eq_right (Bool.eq_false_iff.mp hwithin)),
          fun notes' use' h h' => ?_⟩)
        cases hnotes.symm.trans h
        cases huse.symm.trans h'
        exact fun h => nomatch hwithin.symm.trans h
      | true =>
        have hstage := hstage.trans (ite_eq_left hwithin)
        by_cases hfee : s.modeFee (s.candidateOf n).counts ≤ MAX_MONEY
        · have hpart := ha.allPart
          have hlen := AllFundsRequest.le_lengths_of_hasLimitsOf (q := q.allPart)
            (s := s.toResidualContext) ⟨rfl, rfl, rfl⟩ hpart.agrees hpart.validEstimate
            hpart.coversTransparentInputs hpart.classSize_pos (fun _ => Nat.le_refl _)
            (fun _ => Nat.le_add_right ..) hwithin
          obtain ⟨hselection, hvalue⟩ := isSelection_of_withinLimits ha
            (q.withinTotals_eligibleByAge lists) hnotes huse
            (fun _ => AllFundsRequest.mem_classes_of_eligibleCounts_pos) hlen hwithin hfee
          have hprice : s.price n =
              .ok { counts := n, residual := s.residualOf (s.candidateOf n) } :=
            (CountSelection.price_eq_ok_iff n _).mpr ⟨rfl, hfee, sumClasses_totals_le_maxMoney ha
              (q.withinTotals_eligibleByAge lists) hnotes use.mode fun _ =>
                AllFundsRequest.mem_classes_of_eligibleCounts_pos, rfl⟩
          rw [show (q.firstSelection lists notes use.mode).price (q.allPart.eligibleCounts lists) =
            _ from hprice] at hstage
          dsimp only at hstage
          by_cases hle : (q.leastValue : Int) ≤ s.residualOf (s.candidateOf n)
          · refine Or.inl ⟨_, hstage.trans (ite_eq_left hle), hselection, hvalue ▸ hle, fun h => ?_⟩
            exact absurd (h notes use hnotes huse hwithin).2 (Int.not_lt.mpr hle)
          · refine Or.inr (Or.inl ⟨hstage.trans (ite_eq_right hle), fun notes' use' h h' _ => ?_⟩)
            cases hnotes.symm.trans h
            cases huse.symm.trans h'
            exact ⟨hfee, Int.not_le.mp hle⟩
        · refine Or.inr (Or.inr ⟨?_, fun h => hfee (h notes use hnotes huse hwithin).1⟩)
          rw [show (q.firstSelection lists notes use.mode).price (q.allPart.eligibleCounts lists) =
            _ from CountSelection.price_eq_feeUnavailable (Nat.lt_of_not_le hfee)] at hstage
          exact hstage

/-! ## The second stage -/

/-- The second stage, when every exact class gives notes and their excess has a use. -/
theorem SecondInputs.secondStage_eq (h : q.SecondInputs lists notes use) :
    q.secondStage lists = q.secondStageWith lists notes use := by
  simp only [secondStage, h.notes_eq, h.use_eq]

/-- The second stage has selected inputs when the second selection keeps a choice. The fixed inputs
are within the limits alone, when there are any, and the kept choice is `c`. The selected inputs
have the counts of `c`, and every eligible input of the classes with `everything`. The value of the
output has no part in the theorem. -/
theorem SecondInputs.secondStage_eq_selected (h : q.SecondInputs lists notes use)
    {c : PricedChoice}
    (hfits : (q.secondSelection lists notes use.mode).HasFixed →
      (q.secondSelection lists notes use.mode).withinLimits
        (q.secondSelection lists notes use.mode).fixed.counts = true)
    (hkept : (q.secondSelection lists notes use.mode).select = .ok (some c)) :
    q.secondStage lists = .selected
      { exactNotes := notes
        use := use
        counts := fun k => c.counts k + q.everythingPart.eligibleCounts lists k } := by
  refine h.secondStage_eq.trans ((ite_eq_right fun hover => ?_).trans ?_)
  · exact Bool.false_ne_true (hover.2.symm.trans (hfits hover.1))
  · rw [hkept]

/-- When an exact class gives no notes from its list by value, the reason for the first such class
has its limit. The size estimate covers the spends. -/
theorem exists_overCapReason?_eq_some (hvalid : q.context.layout.ValidEstimate)
    (h : q.exactNotes? (lists.eligibleByValue q.params q.locks) = none) :
    ∃ x limit, q.overCapReason? lists = some (.exactAmountOverCap x limit) ∧
      Note.valueSum (lists.eligibleByValue q.params q.locks x) < q.exactAmount x ∧
      (∀ y, y.index < x.index →
        q.exactAmount y ≤ Note.valueSum (lists.eligibleByValue q.params q.locks y)) ∧
      q.context.limits.firstBreak? q.context.layout (q.overCapLayout x) = some limit := by
  cases hfirst : Pool.first? fun x => (fewestNotesWorth? (q.exactAmount x)
      (lists.eligibleByValue q.params q.locks x)).isNone with
  | none =>
    obtain ⟨x, hx⟩ := exactNotes?_eq_none_iff.mp h
    have hnot := (Pool.first?_eq_none_iff _).mp hfirst x
    rw [hx] at hnot
    nomatch hnot
  | some x =>
    obtain ⟨hx, hbefore⟩ := (Pool.first?_eq_some_iff _ x).mp hfirst
    have hworth := fewestNotesWorth?_eq_none_iff.mp (Option.isNone_iff_eq_none.mp hx)
    have hrest : ∀ y, y.index < x.index →
        q.exactAmount y ≤ Note.valueSum (lists.eligibleByValue q.params q.locks y) := fun y hy =>
      Nat.le_of_not_lt fun hlt => by
        have hnot := hbefore y hy
        rw [fewestNotesWorth?_eq_none_iff.mpr hlt] at hnot
        nomatch hnot
    cases hbreak : q.context.limits.firstBreak? q.context.layout (q.overCapLayout x) with
    | some limit =>
      exact ⟨x, limit, by rw [overCapReason?, hfirst, Option.bind_some, hbreak]; rfl, hworth, hrest,
        hbreak⟩
    | none =>
      have hle := Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x)
        ((Limits.firstBreak?_eq_none_iff ..).mp hbreak)
      rw [SpendCounts.single_self] at hle
      exact absurd hle (Nat.not_succ_le_self _)

/-- The statement of the reason when the second selection has no fixed input and keeps no
choice. -/
theorem exists_limitExceeded_of_select_eq_none (ha : q.Assumptions lists v)
    (hpasses : q.PassesBeforeSelection reports lists) (hfirst : q.FirstSelectionFails lists)
    (hsecond : q.SecondInputs lists notes use)
    (hfixed : ¬ (q.secondSelection lists notes use.mode).HasFixed)
    (hnone : (q.secondSelection lists notes use.mode).select = .ok none) :
    ∃ limit, q.maxSpendablePart.noChoiceReason? lists = some (.limitExceeded limit) ∧
      q.ClassStates reports lists (.allFunds (.limitExceeded limit)) := by
  have hselection := secondSelection_eq_selection hsecond.notes_eq hsecond.use_eq hfixed
  obtain ⟨hamount, _, hcounts⟩ := of_not_hasFixed hsecond.notes_eq hfixed
  have hselect : q.maxSpendablePart.select lists = .ok none := by
    rw [hselection] at hnone
    exact hnone
  obtain ⟨reason, hreason⟩ :=
    AllFundsRequest.exists_noChoiceReason?_eq_some ha.maxSpendablePart hselect
  rcases AllFundsRequest.of_noChoiceReason?_eq_some hreason with
    ⟨_, hzero⟩ | ⟨_, ⟨k, hk⟩, hbound⟩ | ⟨k, limit, rfl, hk, hbreak⟩
  · rcases hpasses.exists_input with ⟨x, hx⟩ | ⟨k, hk⟩
    · exact absurd (hamount x) (Nat.ne_of_gt hx)
    · rw [eligibleCounts_allPart, hzero k, hcounts k] at hk
      exact absurd hk (Nat.lt_irrefl 0)
  · have hholds := AllFundsRequest.firstOneInputClass?_eq_none_iff.mp hbound k hk
    nomatch hholds
  · exact ⟨limit, hreason, .oneInputOverLimit hpasses hfirst hsecond hfixed
      (CountSelection.select_eq_none_iff.mp hnone) hk hbreak⟩

/-- The counts of a kept choice of the second selection, with those of the classes with
`everything`. Let the assumptions hold, and let the second selection for `notes` and `use` take the
choice `counts`. Then the counts of `counts` and the full numbers of eligible inputs of the classes
with `everything` together are of classes with "all" alone, and at most the lengths of the lists. -/
theorem of_mem_takenChoices_secondSelection (ha : q.Assumptions lists v) {counts : SpendCounts}
    (h : counts ∈ (q.secondSelection lists notes use.mode).takenChoices) :
    (∀ k, 0 < counts k + q.everythingPart.eligibleCounts lists k → k ∈ q.allPart.classes) ∧
      (∀ k, counts k + q.everythingPart.eligibleCounts lists k ≤ q.allPart.lengths lists k) ∧
      ∀ k, 0 < counts k → k ∈ q.maxSpendablePart.classes := by
  obtain ⟨hwithin, _, hclasses, hlen⟩ := CountSelection.of_mem_takenChoices
    (AllFundsRequest.nodup_classes q.maxSpendablePart) h
  have hpart := ha.everythingPart
  have heverything := AllFundsRequest.le_lengths_of_hasLimitsOf (q := q.everythingPart)
    (s := (q.secondSelection lists notes use.mode).toResidualContext) ⟨rfl, rfl, rfl⟩ hpart.agrees
    hpart.validEstimate hpart.coversTransparentInputs hpart.classSize_pos (fun _ => Nat.le_refl _)
    (fun k => Nat.le_trans (Nat.le_add_right _ ((Candidate.ofNotes notes []).counts k))
      (Nat.le_add_left _ (counts k))) hwithin
  have hzero : ∀ k, 0 < counts k → q.everythingPart.eligibleCounts lists k = 0 := fun k hk =>
    ite_eq_right (not_mem_everything_of_mem_maxSpendable k (hclasses k hk))
  refine ⟨fun k hk => (mem_allPart_iff k).mpr ?_, fun k => ?_, hclasses⟩ <;>
    by_cases hpos : 0 < counts k
  · exact Or.inl (hclasses k hpos)
  · rw [Nat.eq_zero_of_not_pos hpos, Nat.zero_add] at hk
    exact Or.inr (AllFundsRequest.mem_classes_of_eligibleCounts_pos hk)
  · rw [hzero k hpos]
    exact hlen k
  · rw [Nat.eq_zero_of_not_pos hpos, Nat.zero_add]
    exact heverything k

/-- The value of the second stage.

Hypotheses: the assumptions hold, no reason applies before the selections, and the first selection
fails.

Conclusion: one of three statements holds. The stage has the failure with a reason whose statement
holds. Or it has selected inputs with the facts of `ClassRequest.IsSelection`; they are those of the
kept choice `c` of the second selection, and the value of the output is the residual of `c`. Or it
ends with the error of the fee rule. -/
theorem secondStage_cases (ha : q.Assumptions lists v)
    (hpasses : q.PassesBeforeSelection reports lists) (hfirst : q.FirstSelectionFails lists) :
    (∃ reason, q.secondStage lists = .failure (some reason) ∧
        q.ClassStates reports lists reason) ∨
      (∃ notes use c s, q.secondStage lists = .selected s ∧ q.IsSelection lists s ∧
        q.SecondInputs lists notes use ∧
        ((q.secondSelection lists notes use.mode).HasFixed →
          (q.secondSelection lists notes use.mode).withinLimits
            (q.secondSelection lists notes use.mode).fixed.counts = true) ∧
        (q.secondSelection lists notes use.mode).select = .ok (some c) ∧
        q.valueOf lists s = c.residual) ∨
      q.secondStage lists = .error .feeUnavailable := by
  cases hnotes : q.exactNotes? (lists.eligibleByValue q.params q.locks) with
  | none =>
    obtain ⟨x, limit, hreason, hworth, hbefore, hbreak⟩ :=
      exists_overCapReason?_eq_some ha.validEstimate hnotes
    exact Or.inl ⟨_, by rw [secondStage, hnotes, ← hreason],
      .exactAmountOverCap hpasses hfirst hworth hbefore hbreak⟩
  | some notes =>
    cases huse : q.exactUse? notes with
    | none =>
      exact Or.inl ⟨_, by simp only [secondStage, hnotes, huse],
        .changeRefused hpasses hfirst hnotes huse⟩
    | some use =>
      have hsecond : q.SecondInputs lists notes use := ⟨hnotes, huse⟩
      have hstage := hsecond.secondStage_eq
      let s := q.secondSelection lists notes use.mode
      by_cases hover : s.HasFixed ∧ s.withinLimits s.fixed.counts = false
      · have hstage := hstage.trans (ite_eq_left hover)
        cases hbreak : s.limits.firstBreak? s.layout (s.layoutOf s.fixed.counts) with
        | none =>
          have hwithin := (s.withinLimits_eq_true_iff s.fixed.counts).mpr
            ⟨(Limits.firstBreak?_eq_none_iff ..).mp hbreak, rfl⟩
          nomatch hover.2.symm.trans hwithin
        | some limit =>
          refine Or.inl ⟨_, hstage.trans ?_, .fixedInputsOverLimit hpasses hfirst hsecond hover.1
            hbreak⟩
          exact congrArg (fun limit? => ClassStep.failure (Option.map _ limit?)) hbreak
      · have hstage := hstage.trans (ite_eq_right hover)
        have hfits : s.HasFixed → s.withinLimits s.fixed.counts = true := fun h =>
          (Bool.not_eq_false _).mp fun hfalse => hover ⟨h, hfalse⟩
        cases hselect : s.select with
        | error e =>
          rw [show (q.secondSelection lists notes use.mode).select = _ from hselect] at hstage
          obtain ⟨counts, hmem, hprice⟩ := CountSelection.exists_of_select_eq_error hselect
          rcases CountSelection.price_eq_error hprice with ⟨rfl, _⟩ | ⟨_, hrange⟩
          · exact Or.inr (Or.inr hstage)
          · obtain ⟨hclasses, _, hmax⟩ := of_mem_takenChoices_secondSelection ha hmem
            rw [candidateOf_eq_secondSelection hmax use.mode] at hrange
            exact absurd hrange (Nat.not_lt_of_le (sumClasses_totals_le_maxMoney ha
              (withinTotals_eligibleByValue ha.agrees) hnotes use.mode hclasses))
        | ok kept =>
          rw [show (q.secondSelection lists notes use.mode).select = _ from hselect] at hstage
          cases kept with
          | none =>
            have hfixed : ¬ s.HasFixed := fun hfixed => by
              have hmem : (fun _ => 0) ∈ s.takenChoices :=
                CountSelection.mem_takenChoices_iff.mpr (Or.inr ⟨rfl, hfixed, by
                  rw [CountSelection.choiceWithinLimits, show (s.candidateOf fun _ => 0).counts =
                    s.fixed.counts from funext fun _ => Nat.zero_add _]
                  exact hfits hfixed⟩)
              rw [CountSelection.select_eq_none_iff.mp hselect] at hmem
              exact absurd hmem List.not_mem_nil
            obtain ⟨limit, hreason, hstates⟩ :=
              exists_limitExceeded_of_select_eq_none ha hpasses hfirst hsecond hfixed hselect
            dsimp only at hstage
            rw [hreason] at hstage
            exact Or.inl ⟨_, hstage, hstates⟩
          | some c =>
            obtain ⟨pre, post, hsplit, hresidual, hfee, _⟩ := CountSelection.select_eq_some hselect
            have hmem : c.counts ∈ s.takenChoices :=
              hsplit ▸ List.mem_append_right pre List.mem_cons_self
            obtain ⟨hclasses, hlen, hmax⟩ := of_mem_takenChoices_secondSelection ha hmem
            have hwithin := (CountSelection.of_mem_takenChoices
              (AllFundsRequest.nodup_classes q.maxSpendablePart) hmem).1
            have hcandidate := candidateOf_eq_secondSelection (lists := lists) (notes := notes)
              hmax use.mode
            have hsame : ∀ c', s.residualOf c' =
                (q.firstSelection lists notes use.mode).residualOf c' := fun _ => rfl
            unfold CountSelection.choiceWithinLimits at hwithin
            rw [show s.candidateOf c.counts = _ from hcandidate] at hwithin hfee hresidual
            obtain ⟨hselection, hvalue⟩ := isSelection_of_withinLimits ha
              (withinTotals_eligibleByValue ha.agrees) hnotes huse hclasses hlen hwithin hfee
            exact Or.inr (Or.inl ⟨notes, use, c, _, hstage, hselection, hsecond, hfits, hselect,
              hvalue.trans hresidual.symm⟩)

end ClassRequest

end InputSelection
