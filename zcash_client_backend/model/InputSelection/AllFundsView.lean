import InputSelection.AllFundsLists
import InputSelection.Cap

/-!
# The lists of an all-funds request and the view of the wallet

This module relates the lists that the wallet reads for an all-funds request to the view of the
wallet. The hypothesis is that the lists agree with the view for the lock classes of the policy
together (`SearchLists.AgreesFor` with the one element `AllFundsRequest.locks` as its list of lock
classes). The module defines a selection of eligible inputs of the view in the named input classes
(`AllFundsRequest.EligibleSelection`). Such a selection can hold inputs that are in no list.

The module holds these theorems:

* the eligible notes of the list of a named value pool are the first eligible notes of the view in
  the order by value, up to the cap (`AllFundsRequest.eligibleByValue_eq`), and the same for the
  outputs of a source class (`AllFundsRequest.eligibleOutputsIn_eq`);
* the first inputs of a class have the greatest value: a selection of eligible inputs with at most
  as many inputs of a class as its cap has at most as many as the list, and they are worth at most
  as many first inputs of the list (`AllFundsRequest.EligibleSelection.le_first`);
* spend counts within the limits are at most the caps (`AllFundsRequest.counts_le_caps`), and so the
  residual of a selection within the limits is at most the residual of the choice with its counts
  (`AllFundsRequest.EligibleSelection.residualOf_le`).

The last two theorems are cases of theorems with fixed inputs, about a selection of counts over the
lists of the request (`CountSelection.IsOver`):

* spend counts within the limits of a residual context with the limits of the request are at most
  the caps (`ResidualContext.HasLimitsOf`, `ResidualContext.HasLimitsOf.counts_le_caps`);
* the residual of a selection of eligible inputs with the fixed inputs is at most that of the choice
  with its counts (`CountSelection.IsOver.residualOf_le`);
* the kept choice has the greatest residual of all selections of eligible inputs of the view with
  the same fixed inputs that are within the limits (`CountSelection.IsOver.le_residual_of_select`).
  The claim is about a selection of counts that ends without an error of the fee rule.

The theorems on selections within the limits have two hypotheses on the size estimate: it does not
fall as a layout grows, and it covers the spends and the transparent inputs. They also have the
hypothesis that an input of each transparent source class has a positive size. No theorem of this
module depends on the preconditions of the request. No definition or theorem of this module names a
particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- A selection of eligible inputs of the view in the named input classes. The argument `q` is the
request, `v` is the view, `notes` is the selected notes of each value pool, and `outputs` is the
selected transparent outputs. The selection can hold no input at all. -/
structure EligibleSelection (q : AllFundsRequest) (v : WalletView) (notes : Pool → List Note)
    (outputs : List SpendableOutput) : Prop where
  /-- No two notes of one value pool have the same position. -/
  distinctPositions : ∀ x, Note.DistinctPositions (notes x)
  /-- Each note is an eligible note of a named value pool, in a lock class of the policy. -/
  mem_notes : ∀ x, ∀ note ∈ notes x,
    q.namedPool x = true ∧ note ∈ (v x).eligibleFor q.locks q.params.floor
  /-- No two outputs have the same outpoint. -/
  outpoints_nodup : (outputs.map SpendableOutput.outpoint).Nodup
  /-- Each output has a source class of the request, is an output of the view in a lock class of the
  policy, and is worth more than the floor of its class. -/
  mem_outputs : ∀ o ∈ outputs, q.params.sourceClasses o.cls = true ∧
    o ∈ q.locks.classes.flatMap v.outputs ∧ q.params.outputFloor o.cls < o.value

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-! ## The lists -/

/-- The eligible notes of the list of a named value pool `x`: the eligible notes of the view in the
lock classes of the policy, most valuable first, up to the cap of `x`. -/
theorem eligibleByValue_eq (hagree : lists.AgreesFor v q.params [q.locks]) {x : Pool}
    (hx : q.namedPool x = true) :
    lists.eligibleByValue q.params q.locks x =
      ((v x).orderWhere .mostValuableFirst q.locks fun note =>
        decide (q.params.floor < note.value)).take (q.params.cap x) := by
  rw [SearchLists.eligibleByValue_congr hagree.notes hx (List.mem_singleton_self _),
    WalletView.eligibleByValue_searchLists_eq_orderWhere]

/-- The eligible outputs of the list of a source class `t`: the eligible outputs of the view in the
lock classes of the policy, most valuable first, up to the cap of `t`. -/
theorem eligibleOutputsIn_eq (hagree : lists.AgreesFor v q.params [q.locks]) {t : TransparentClass}
    (ht : q.params.sourceClasses t = true) :
    (q.contextWith 0).eligibleOutputsIn lists q.locks t =
      ((v.outputsFor q.locks t).filter fun o => decide (q.params.outputFloor t < o.value)).take
        (q.params.outputCap t) := by
  have hcls : ∀ o ∈ v.outputsFor q.locks t, o.cls = t := fun o ho =>
    of_decide_eq_true (List.mem_filter.mp ((v.outputsFor_perm q.locks t).mem_iff.mp ho)).2
  have hfilter : ∀ l : List SpendableOutput, (∀ o ∈ l, o.cls = t) →
      l.filter (fun o => decide (o.cls = t ∧ q.params.outputFloor t < o.value)) =
        l.filter fun o => decide (q.params.outputFloor t < o.value) := fun l hl =>
    List.filter_congr fun o ho => decide_eq_decide.mpr (and_iff_right (hl o ho))
  show (lists.outputs q.locks t).filter
    (fun o => decide (o.cls = t ∧ q.params.outputFloor t < o.value)) = _
  rw [hagree.outputs _ (List.mem_singleton_self _) t ht]
  show ((v.outputsFor q.locks t).take (q.params.outputCap t)).filter _ = _
  rw [hfilter _ fun o ho => hcls o (List.mem_of_mem_take ho)]
  exact ListFilter.filter_take_of_pairwise ((v.outputsFor_pairwise_value q.locks t).imp
    fun hle h => decide_eq_true (Nat.lt_of_lt_of_le (of_decide_eq_true h) hle)) _

/-! ## The first inputs have the greatest value -/

/-- The first inputs of a list have the greatest value. Let the lists agree with the view, and let a
selection of eligible inputs of the view have at most as many inputs of each value pool and of each
transparent input class as the cap. Then in every input class `k`, the selection has at most as many
inputs as the list, and its input total is at most the value of the first inputs of the list, as
many as the selection has. -/
theorem EligibleSelection.le_first {notes : Pool → List Note} {outputs : List SpendableOutput}
    (hs : q.EligibleSelection v notes outputs) (hagree : lists.AgreesFor v q.params [q.locks])
    (hcap : ∀ x, (notes x).length ≤ q.params.cap x)
    (houtputCap : ∀ t, SpendableOutput.countIn outputs t ≤ q.params.outputCap t) (k : InputClass) :
    (Candidate.ofNotes notes outputs).counts k ≤ q.lengths lists k ∧
      (Candidate.ofNotes notes outputs).totals k ≤
        (q.candidateOf lists (Candidate.ofNotes notes outputs).counts).totals k := by
  refine InputClass.of_notes_of_transparent (P := fun k =>
    (Candidate.ofNotes notes outputs).counts k ≤ q.lengths lists k ∧
      (Candidate.ofNotes notes outputs).totals k ≤
        (q.candidateOf lists (Candidate.ofNotes notes outputs).counts).totals k)
    (fun x => ?_) (fun t => ?_) k
  · show (notes x).length ≤ ((lists.eligibleByValue q.params q.locks x).map Note.value).length ∧
      ((notes x).map Note.value).sum ≤
        (((lists.eligibleByValue q.params q.locks x).map Note.value).take (notes x).length).sum
    by_cases hx : q.namedPool x = true
    · rw [eligibleByValue_eq hagree hx]
      refine ListSum.length_le_and_sum_map_le_take ?_ (hs.distinctPositions x).nodup
        (fun note hnote => ((v x).orderWhere_perm ..).mem_iff.mpr (hs.mem_notes x note hnote).2)
        (hcap x)
      refine ((v x).pairwise_orderWhere .mostValuableFirst q.locks _).imp fun h => ?_
      simp only [NoteOrder.listsBefore, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at h
      omega
    · rw [List.eq_nil_iff_forall_not_mem.mpr fun note hnote => hx (hs.mem_notes x note hnote).1]
      exact ⟨Nat.zero_le _, Nat.zero_le _⟩
  · let mine := outputs.filter fun o => decide (o.cls = t)
    show mine.length ≤ (((q.contextWith 0).eligibleOutputsIn lists q.locks t).map
        SpendableOutput.value).length ∧
      (mine.map SpendableOutput.value).sum ≤ ((((q.contextWith 0).eligibleOutputsIn lists q.locks
        t).map SpendableOutput.value).take mine.length).sum
    by_cases ht : q.params.sourceClasses t = true
    · rw [eligibleOutputsIn_eq hagree ht]
      have hnd : outputs.Nodup := (List.pairwise_map.mp hs.outpoints_nodup).imp
        fun hne heq => hne (congrArg _ heq)
      refine ListSum.length_le_and_sum_map_le_take
        ((v.outputsFor_pairwise_value q.locks t).sublist List.filter_sublist)
        (hnd.filter _) (fun o ho => ?_) (houtputCap t)
      obtain ⟨ho, hcls⟩ := List.mem_filter.mp ho
      obtain ⟨_, hview, hvalue⟩ := hs.mem_outputs o ho
      exact List.mem_filter.mpr ⟨(v.outputsFor_perm q.locks t).mem_iff.mpr
        (List.mem_filter.mpr ⟨hview, hcls⟩),
        decide_eq_true (of_decide_eq_true hcls ▸ hvalue)⟩
    · have hnil : mine = [] := List.filter_eq_nil_iff.mpr fun o ho hcls =>
        ht (of_decide_eq_true hcls ▸ (hs.mem_outputs o ho).1)
      rw [hnil]
      exact ⟨Nat.zero_le _, Nat.zero_le _⟩

/-! ## Selections within the limits -/

/-- Every input class with an input of a selection is a named input class. -/
theorem EligibleSelection.mem_classes {notes : Pool → List Note} {outputs : List SpendableOutput}
    (hs : q.EligibleSelection v notes outputs) (k : InputClass) :
    0 < (Candidate.ofNotes notes outputs).counts k → k ∈ q.classes := by
  refine InputClass.of_notes_of_transparent
    (P := fun k => 0 < (Candidate.ofNotes notes outputs).counts k → k ∈ q.classes)
    (fun x hpos => ?_) (fun t hpos => ?_) k
  · obtain ⟨note, hnote⟩ := List.exists_mem_of_length_pos hpos
    exact (q.notes_mem_classes_iff x).mpr (hs.mem_notes x note hnote).1
  · obtain ⟨o, ho, hcls⟩ := (SpendableOutput.countIn_pos_iff outputs t).mp hpos
    exact (q.transparent_mem_classes_iff t).mpr (hcls ▸ (hs.mem_outputs o ho).1)

end AllFundsRequest

/-- A residual context with the limits of an all-funds request. The argument `s` is the residual
context, and `q` is the request. The two have the same layout context, the same limits and the same
closure states, so the caps of the request apply to `s`. The payouts, the change mode and the bound
can differ. -/
structure ResidualContext.HasLimitsOf (s : ResidualContext) (q : AllFundsRequest) : Prop where
  /-- The layout context is that of the request. -/
  layout_eq : s.layout = q.context.layout
  /-- The limits are those of the request. -/
  limits_eq : s.limits = q.context.limits
  /-- The closure states are those of the request. -/
  closures_eq : s.rules.closures = q.context.closures

/-- Spend counts within the limits are at most the caps of the request. The residual context `s` has
the limits of the request `q`, and the size estimate covers the spends and the transparent inputs.
The bound of a transparent input class holds when an input of the class has a positive size. -/
theorem ResidualContext.HasLimitsOf.counts_le_caps {s : ResidualContext} {q : AllFundsRequest}
    (h : s.HasLimitsOf q) (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs) {counts : SpendCounts}
    (hwithin : s.withinLimits counts = true) :
    (∀ x, counts (.notes x) ≤ q.params.cap x) ∧
      ∀ t, 0 < q.context.layout.classSize t →
        counts (.transparent t) ≤ q.params.outputCap t := by
  have hlimits := ((s.withinLimits_eq_true_iff counts).mp hwithin).1
  unfold ResidualContext.layoutOf at hlimits
  rw [h.layout_eq, h.limits_eq] at hlimits
  refine ⟨fun x => ?_, fun t hsize => Limits.counts_le_transparentCap hcover hsize hlimits⟩
  have hle := Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hlimits
  rw [h.closures_eq] at hle
  exact hle

namespace CountSelection

/-- A selection of counts over the lists of an all-funds request. The argument `s` is the selection,
`q` is the request, and `lists` is the lists. The selection has the named input classes of the
request, the values of their lists, the fee rule of the request, and its limits
(`ResidualContext.HasLimitsOf`). The fixed inputs are any candidate. The selection of the request
itself has none. The proposition is about the values of the lists alone. It does not say that the
lists agree with a view, which is `SearchLists.AgreesFor`, or that no fixed input is in a list. -/
structure IsOver (s : CountSelection) (q : AllFundsRequest) (lists : SearchLists) : Prop
    extends s.toResidualContext.HasLimitsOf q where
  /-- The fee rule is that of the request. -/
  feeRule_eq : s.feeRule = q.context.feeRule
  /-- The classes of the choices are the named input classes of the request. -/
  classes_eq : s.classes = q.classes
  /-- The values are those of the lists of the request. -/
  values_eq : s.values = q.values lists

variable {s : CountSelection} {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-- A selection of eligible inputs beside the fixed inputs, against the choice with its counts.

Hypotheses: the selection of counts `s` is over the lists of the request `q`; the lists agree with
the view; the size estimate covers the spends and the transparent inputs; the inputs of the source
classes have a positive size; `notes` and `outputs` are a selection of eligible inputs of the view;
and these inputs and the fixed inputs together are within the limits.

Conclusion: the selection has at most as many inputs of each class as the list. The residual with
the fixed inputs is at most that of the candidate of the choice with the same counts, which has the
first inputs of each list and the fixed inputs. -/
theorem IsOver.residualOf_le (h : s.IsOver q lists) {notes : Pool → List Note}
    {outputs : List SpendableOutput} (hs : q.EligibleSelection v notes outputs)
    (hagree : lists.AgreesFor v q.params [q.locks]) (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    (hwithin : s.withinLimits ((Candidate.ofNotes notes outputs).add s.fixed).counts = true) :
    (∀ k, (Candidate.ofNotes notes outputs).counts k ≤ s.lengths k) ∧
      s.residualOf ((Candidate.ofNotes notes outputs).add s.fixed) ≤
        s.residualOf (s.candidateOf (Candidate.ofNotes notes outputs).counts) := by
  obtain ⟨hcap, houtputCap⟩ := h.counts_le_caps hvalid hcover hwithin
  have hfirst := hs.le_first hagree (fun x => Nat.le_trans (Nat.le_add_right ..) (hcap x))
    fun t => by
      cases Nat.eq_zero_or_pos (SpendableOutput.countIn outputs t) with
      | inl hzero =>
        rw [hzero]
        exact Nat.zero_le _
      | inr hpos =>
        exact Nat.le_trans (Nat.le_add_right ..) (houtputCap t
          (hsize t ((q.transparent_mem_classes_iff t).mp (hs.mem_classes _ hpos))))
  refine ⟨fun k => ?_, s.residualOf_le_of_totalsLe ⟨rfl, fun k => ?_⟩⟩
  · rw [lengths, h.values_eq]
    exact (hfirst k).1
  · unfold candidateOf
    rw [h.values_eq]
    exact Nat.add_le_add_right (hfirst k).2 _

/-- The kept choice has the greatest residual of all selections of eligible inputs with the fixed
inputs.

Hypotheses: the selection of counts `s` is over the lists of the request `q`; the lists agree with
the view; the size estimate covers the spends and the transparent inputs; the inputs of the source
classes have a positive size; the selection of counts ends without an error, so without an error of
the fee rule, with the value `kept`; `notes` and `outputs` are a selection of eligible inputs of the
view in the named input classes; these inputs and the fixed inputs together have at least one input
and are within the limits. The selection of eligible inputs can be empty when some input is fixed,
and it can hold inputs that are in no list.

Conclusion: the wallet keeps a choice, and the residual of the selected and the fixed inputs
together is at most that of the kept choice. The theorem compares selections with the same fixed
inputs, those of `s`. -/
theorem IsOver.le_residual_of_select (h : s.IsOver q lists)
    (hagree : lists.AgreesFor v q.params [q.locks]) (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    {kept : Option PricedChoice} (hselect : s.select = .ok kept) {notes : Pool → List Note}
    {outputs : List SpendableOutput} (hs : q.EligibleSelection v notes outputs)
    (hsome : ∃ k, 0 < ((Candidate.ofNotes notes outputs).add s.fixed).counts k)
    (hwithin : s.withinLimits ((Candidate.ofNotes notes outputs).add s.fixed).counts = true) :
    ∃ c, kept = some c ∧
      s.residualOf ((Candidate.ofNotes notes outputs).add s.fixed) ≤ c.residual := by
  obtain ⟨hlen, hle⟩ := h.residualOf_le hs hagree hvalid hcover hsize hwithin
  obtain ⟨c, hc, hgreatest⟩ := select_greatest (h.classes_eq ▸ q.nodup_classes)
    (by
      rw [h.values_eq, h.layout_eq, h.feeRule_eq]
      exact q.classFloor_lt_of_mem_values lists)
    hselect hsome (h.classes_eq ▸ hs.mem_classes) hlen hwithin
  exact ⟨c, hc, Int.le_trans hle hgreatest⟩

end CountSelection

namespace AllFundsRequest

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-- The selection of counts of a request is over the lists of the request. -/
theorem selection_isOver (q : AllFundsRequest) (lists : SearchLists) :
    (q.selection lists).IsOver q lists where
  layout_eq := rfl
  limits_eq := rfl
  closures_eq := rfl
  feeRule_eq := rfl
  classes_eq := rfl
  values_eq := rfl

/-- Spend counts within the limits of the request are at most the caps. The size estimate covers the
spends and the transparent inputs. An input of a transparent input class with a positive count has a
positive size. -/
theorem counts_le_caps (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs) {counts : SpendCounts}
    (hsize : ∀ t, 0 < counts (.transparent t) → 0 < q.context.layout.classSize t)
    (hwithin : q.withinLimits counts = true) :
    (∀ x, counts (.notes x) ≤ q.params.cap x) ∧
      ∀ t, counts (.transparent t) ≤ q.params.outputCap t := by
  have h : q.residualContext.HasLimitsOf q := ⟨rfl, rfl, rfl⟩
  obtain ⟨hcap, houtputCap⟩ := h.counts_le_caps hvalid hcover hwithin
  refine ⟨hcap, fun t => ?_⟩
  cases Nat.eq_zero_or_pos (counts (.transparent t)) with
  | inl hzero =>
    rw [hzero]
    exact Nat.zero_le _
  | inr hpos => exact houtputCap t (hsize t hpos)

/-- A selection within the limits, against the choice with its counts. Let the lists agree with the
view, let the size estimate cover the spends and the transparent inputs, and let the inputs of the
source classes have a positive size. Let a selection of eligible inputs of the view be within the
limits of the request. Then it has at most as many inputs of each class as the list, and its
residual is at most the residual of the candidate of its counts, which has the first inputs of each
list. -/
theorem EligibleSelection.residualOf_le {notes : Pool → List Note} {outputs : List SpendableOutput}
    (hs : q.EligibleSelection v notes outputs) (hagree : lists.AgreesFor v q.params [q.locks])
    (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    (hwithin : q.withinLimits (Candidate.ofNotes notes outputs).counts = true) :
    (∀ k, (Candidate.ofNotes notes outputs).counts k ≤ q.lengths lists k) ∧
      q.residualOf (Candidate.ofNotes notes outputs) ≤
        q.residualOf (q.candidateOf lists (Candidate.ofNotes notes outputs).counts) :=
  (q.selection_isOver lists).residualOf_le hs hagree hvalid hcover hsize hwithin

end AllFundsRequest

end InputSelection
