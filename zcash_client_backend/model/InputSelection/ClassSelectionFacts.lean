import InputSelection.ClassSelections

/-!
# The facts of the two selections of a request by class

This module holds theorems on the two selections of a request by class (module `ClassSelections`):

* the notes of the exact classes: for each value pool, the fewest first notes of its list that are
  worth the amount (`ClassRequest.exactNotes?_eq_some_iff`), and so no note without an exact amount
  (`ClassRequest.eq_nil_of_exactAmount_eq_zero`). When the list by value of an exact class gives no
  notes, every set of its eligible notes in the view that is worth the amount has more notes than
  the cap (`ClassRequest.cap_lt_length_of_worth`);
* without fixed inputs, the second selection is the selection of the all-funds request over the
  classes with `maxSpendable` (`ClassRequest.secondSelection_eq_selection`). The two are equal as
  selections of counts, also when a class with `everything` has no eligible input;
* the kept choice of the second selection leaves the output of the request with the greatest value
  of all selections of eligible inputs of the classes with `maxSpendable`, with the same fixed
  inputs (`ClassRequest.secondSelection_greatest`);
* the candidate of the selected inputs is the candidate for which the wallet computes the price, in
  either selection (`ClassRequest.candidateOf_eq_firstSelection`,
  `ClassRequest.candidateOf_eq_secondSelection`). So an input of a class with `everything` counts
  once.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace ClassRequest

variable {q : ClassRequest} {lists : SearchLists} {v : WalletView} {notes : Pool → List Note}
  {use : ExcessUse}

/-! ## The notes of the exact classes -/

/-- The notes of the exact classes are `notes` exactly when, for each value pool, `notes` has the
fewest first notes of its list that are worth its exact amount. -/
theorem exactNotes?_eq_some_iff {list : Pool → List Note} :
    q.exactNotes? list = some notes ↔
      ∀ x, fewestNotesWorth? (q.exactAmount x) (list x) = some (notes x) := by
  unfold exactNotes?
  constructor
  · intro h x
    obtain ⟨hall, hnotes⟩ := Option.ite_none_right_eq_some.mp h
    obtain ⟨chosen, hchosen⟩ := Option.isSome_iff_exists.mp (hall x)
    have hx := congrFun (Option.some.inj hnotes) x
    rw [← hx, hchosen]
    rfl
  · intro h
    rw [ite_eq_left fun x => by rw [h x]; rfl]
    exact congrArg some (funext fun x => by rw [h x]; rfl)

/-- The notes of the exact classes are absent exactly when the list of some value pool is worth less
than its exact amount. -/
theorem exactNotes?_eq_none_iff {list : Pool → List Note} :
    q.exactNotes? list = none ↔ ∃ x, fewestNotesWorth? (q.exactAmount x) (list x) = none := by
  unfold exactNotes?
  constructor
  · intro h
    obtain ⟨x, hx⟩ := Decidable.not_forall.mp fun hall => by
      rw [ite_eq_left hall] at h
      nomatch h
    exact ⟨x, Option.not_isSome_iff_eq_none.mp hx⟩
  · intro ⟨x, hx⟩
    refine ite_eq_right fun hall => ?_
    have hsome := hall x
    rw [hx] at hsome
    nomatch hsome

/-- Without an exact amount for the value pool `x`, the notes of the exact classes have none of
`x`. -/
theorem eq_nil_of_exactAmount_eq_zero {list : Pool → List Note}
    (h : q.exactNotes? list = some notes) {x : Pool} (hx : q.exactAmount x = 0) : notes x = [] := by
  have hnotes := exactNotes?_eq_some_iff.mp h x
  rw [hx, fewestNotesWorth?_zero] at hnotes
  exact (Option.some.inj hnotes).symm

/-- The notes of the exact classes are worth at least the exact amount in each value pool. -/
theorem exactAmount_le_valueSum {list : Pool → List Note} (h : q.exactNotes? list = some notes)
    (x : Pool) : q.exactAmount x ≤ Note.valueSum (notes x) := by
  obtain ⟨hcount, htake⟩ := fewestNotesWorth?_eq_some_iff.mp (exactNotes?_eq_some_iff.mp h x)
  rw [← htake]
  exact (fewestCountWorth?_eq_some_iff.mp hcount).2.1

/-- An exact class is a named value pool, under the assumptions: the request names it, and the
checks of the request pass, so it is usable. -/
theorem namedPool_of_exactAmount_pos (ha : q.Assumptions lists v) {x : Pool}
    (hx : 0 < q.exactAmount x) : q.namedPart.namedPool x = true := by
  have hname : q.names x = true := by rw [names, decide_eq_true hx, Bool.or_true]
  exact Bool.and_eq_true_iff.mpr
    ⟨(checkError?_eq_none_iff.mp ha.passesChecks).2.2.1 x hname, hname⟩

/-- An exact amount that needs more notes than the cap.

Hypotheses: the assumptions hold; the list by value of the value pool `x` is worth less than the
exact amount of `x`; and `s` is distinct eligible notes of `x` in the view that are worth at least
the amount. The notes of `s` can be in no list.

Conclusion: `s` has more notes than the cap of `x`, also when the cap is 0. -/
theorem cap_lt_length_of_worth (ha : q.Assumptions lists v) {x : Pool}
    (h : fewestNotesWorth? (q.exactAmount x) (lists.eligibleByValue q.params q.locks x) = none)
    {s : List Note} (hs : Note.DistinctPositions s)
    (hsub : ∀ note ∈ s, note ∈ (v x).eligibleFor q.locks q.params.floor)
    (hworth : q.exactAmount x ≤ Note.valueSum s) : q.params.cap x < s.length := by
  have hx := namedPool_of_exactAmount_pos ha
    (Nat.lt_of_le_of_lt (Nat.zero_le _) (fewestNotesWorth?_eq_none_iff.mp h))
  rw [show lists.eligibleByValue q.params q.locks x = _ from
    AllFundsRequest.eligibleByValue_eq (q := q.namedPart) ha.agrees hx] at h
  refine cap_lt_length_of_fewestNotesWorth?_eq_none
    (((v x).pairwise_orderWhere ..).imp fun hbefore => ?_) h hs.nodup
    (fun note hnote => ((v x).orderWhere_perm ..).mem_iff.mpr (hsub note hnote)) hworth
  simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    at hbefore
  omega

/-! ## The second selection without fixed inputs -/

/-- Without fixed inputs, there is no exact class, no note of an exact class, and no eligible input
of a class with `everything`. The notes come from a list of each exact class. -/
theorem of_not_hasFixed {list : Pool → List Note} (hnotes : q.exactNotes? list = some notes)
    {mode : ChangeMode} (h : ¬ (q.secondSelection lists notes mode).HasFixed) :
    (∀ x, q.exactAmount x = 0) ∧ (∀ x, notes x = []) ∧
      ∀ k, q.everythingPart.eligibleCounts lists k = 0 := by
  have hzero : ∀ k, q.everythingPart.eligibleCounts lists k +
      (Candidate.ofNotes notes []).counts k = 0 := fun k =>
    Nat.eq_zero_of_not_pos fun hpos => h ⟨k, hpos⟩
  have hnil : ∀ x, notes x = [] := fun x =>
    List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_add_eq_zero_left (hzero (.notes x)))
  refine ⟨fun x => ?_, hnil, fun k => Nat.eq_zero_of_add_eq_zero_right (hzero k)⟩
  have hle := exactAmount_le_valueSum hnotes x
  rw [hnil x] at hle
  exact Nat.eq_zero_of_le_zero hle

/-- Without an exact class, the transaction can have no change output. -/
theorem changePool?_eq_none (h : ∀ x, q.exactAmount x = 0) : q.changePool? = none :=
  ite_eq_right fun hchange => by
    obtain ⟨x, hx⟩ := hchange.1
    exact Nat.ne_of_gt hx (h x)

/-- The second selection without fixed inputs is the selection of the all-funds request over the
classes with `maxSpendable`. The notes `notes` come from a list of each exact class, and `use` is
the use of their excess. The equality is one of selections of counts. So the taken choices, the
prices and the kept choice are those of the all-funds request. -/
theorem secondSelection_eq_selection {list : Pool → List Note}
    (hnotes : q.exactNotes? list = some notes) (huse : q.exactUse? notes = some use)
    (h : ¬ (q.secondSelection lists notes use.mode).HasFixed) :
    q.secondSelection lists notes use.mode = q.maxSpendablePart.selection lists := by
  obtain ⟨hamount, hnil, hcounts⟩ := of_not_hasFixed hnotes h
  have hchange := changePool?_eq_none hamount
  have hnotes : notes = fun _ => [] := funext hnil
  subst hnotes
  have hexcess : q.excess (fun _ => []) = 0 := by
    unfold excess
    exact ListSum.sum_map_eq_zero (fun x => Nat.zero_sub (q.exactAmount x)) _
  have hmode : use.mode = .noChangeOutput none := by
    unfold exactUse? at huse
    rw [hexcess, hchange, excessUse?_zero] at huse
    rw [← Option.some.inj huse]
    rfl
  have hrules : q.rules 0 = q.maxSpendablePart.rules 0 := by
    unfold rules contextWith
    rw [hchange]
    rfl
  have hfixed : (q.everythingPart.candidateOf lists (q.everythingPart.eligibleCounts lists)).add
      (Candidate.ofNotes (fun _ => []) []) = .empty := by
    rw [show q.everythingPart.eligibleCounts lists = fun _ => 0 from funext hcounts]
    show Candidate.mk _ _ = Candidate.mk _ _
    rw [Candidate.mk.injEq]
    constructor <;> funext k
    · exact InputClass.of_notes_of_transparent
        (P := fun k => 0 + 0 + (Candidate.ofNotes (fun _ => []) []).counts k = 0)
        (fun _ => rfl) (fun _ => rfl) k
    · exact InputClass.of_notes_of_transparent
        (P := fun k => ((q.everythingPart.values lists k).take 0).sum + 0 +
          (Candidate.ofNotes (fun _ => []) []).totals k = 0) (fun _ => rfl) (fun _ => rfl) k
  unfold secondSelection residualContext
  rw [hexcess, hmode, hrules, hfixed]
  rfl

/-! ## The greatest value of the second selection -/

/-- The second selection is over the lists of the all-funds request over the classes with
`maxSpendable`. -/
theorem secondSelection_isOver (q : ClassRequest) (lists : SearchLists) (notes : Pool → List Note)
    (mode : ChangeMode) :
    (q.secondSelection lists notes mode).IsOver q.maxSpendablePart lists where
  layout_eq := rfl
  limits_eq := rfl
  closures_eq := rfl
  feeRule_eq := rfl
  classes_eq := rfl
  values_eq := rfl

/-- The kept choice of the second selection leaves the output of the request with the greatest
value.

Hypotheses: the assumptions hold (`ClassRequest.Assumptions`), among them that the lists agree with
the view and that the size estimate covers every spend and every transparent input; the second
selection ends without an error of the fee rule, with the value `kept`; `inputs` and `outputs` are a
selection of eligible inputs of the view in the classes with `maxSpendable`; and these inputs and
the fixed inputs together have at least one input and are within the limits.

Conclusion: the wallet keeps a choice, and the value of the output with the selected and the fixed
inputs is at most its value with the kept choice. The theorem compares selections with the same
notes of the exact classes and the same change mode. It says nothing of the first selection. -/
theorem secondSelection_greatest (ha : q.Assumptions lists v) {mode : ChangeMode}
    {kept : Option PricedChoice} (h : (q.secondSelection lists notes mode).select = .ok kept)
    {inputs : Pool → List Note} {outputs : List SpendableOutput}
    (hs : q.maxSpendablePart.EligibleSelection v inputs outputs)
    (hsome : ∃ k, 0 < ((Candidate.ofNotes inputs outputs).add
      (q.secondSelection lists notes mode).fixed).counts k)
    (hwithin : (q.secondSelection lists notes mode).withinLimits
      ((Candidate.ofNotes inputs outputs).add
        (q.secondSelection lists notes mode).fixed).counts = true) :
    ∃ c, kept = some c ∧ (q.secondSelection lists notes mode).residualOf
      ((Candidate.ofNotes inputs outputs).add (q.secondSelection lists notes mode).fixed) ≤
        c.residual :=
  have hpart := ha.maxSpendablePart
  (q.secondSelection_isOver lists notes mode).le_residual_of_select hpart.agrees
    hpart.validEstimate hpart.coversTransparentInputs hpart.classSize_pos h hs hsome hwithin

/-! ## The candidate of the selected inputs -/

/-- The candidate of selected inputs is that of the first inputs of the classes with "all" together
with the notes of the exact classes. The counts are of classes with "all" alone, and at most the
lengths of the lists. -/
theorem candidateOf_eq_firstSelection {s : SelectedInputs}
    (hclasses : ∀ k, 0 < s.counts k → k ∈ q.allPart.classes)
    (hlen : ∀ k, s.counts k ≤ q.allPart.lengths lists k) (mode : ChangeMode) :
    q.candidateOf lists s =
      (q.firstSelection lists s.exactNotes mode).candidateOf s.counts := by
  show _ = (q.allPart.candidateOf lists s.counts).add (Candidate.ofNotes s.exactNotes [])
  rw [← AllFundsRequest.ofNotes_first_eq_candidateOf hclasses hlen]
  let c := (Candidate.ofNotes (q.allPart.firstNotes lists s.counts)
    (q.allPart.firstOutputs lists s.counts)).add (Candidate.ofNotes s.exactNotes [])
  show Candidate.mk _ _ = Candidate.mk _ _
  rw [Candidate.mk.injEq]
  constructor <;> funext k
  · exact InputClass.of_notes_of_transparent
      (P := fun k => (q.candidateOf lists s).counts k = c.counts k)
      (fun _ => List.length_append) (fun _ => rfl) k
  · exact InputClass.of_notes_of_transparent
      (P := fun k => (q.candidateOf lists s).totals k = c.totals k)
      (fun _ => Note.valueSum_append _ _) (fun _ => rfl) k

/-- The candidate of a choice of the second selection. Let `counts` have inputs of the classes with
`maxSpendable` alone. Then its candidate is that of the first selection for the counts `counts` and
the full numbers of eligible inputs of the classes with `everything`, with the same notes of the
exact classes. So each input of a class with `everything` counts once. -/
theorem candidateOf_eq_secondSelection {counts : SpendCounts}
    (hclasses : ∀ k, 0 < counts k → k ∈ q.maxSpendablePart.classes) (mode : ChangeMode) :
    (q.secondSelection lists notes mode).candidateOf counts =
      (q.firstSelection lists notes mode).candidateOf
        fun k => counts k + q.everythingPart.eligibleCounts lists k := by
  show Candidate.mk _ _ = Candidate.mk _ _
  rw [Candidate.mk.injEq]
  constructor <;> funext k
  · exact (Nat.add_assoc ..).symm
  · show ((q.allPart.values lists k).take (counts k)).sum +
        (((q.allPart.values lists k).take (q.everythingPart.eligibleCounts lists k)).sum + _) =
      ((q.allPart.values lists k).take
        (counts k + q.everythingPart.eligibleCounts lists k)).sum + _
    by_cases hk : 0 < counts k
    · rw [show q.everythingPart.eligibleCounts lists k = 0 from
        ite_eq_right (not_mem_everything_of_mem_maxSpendable k (hclasses k hk)), List.take_zero,
        List.sum_nil, Nat.zero_add, Nat.add_zero]
      rfl
    · rw [Nat.eq_zero_of_not_pos hk, List.take_zero, List.sum_nil, Nat.zero_add, Nat.zero_add]
      rfl

end ClassRequest

end InputSelection
