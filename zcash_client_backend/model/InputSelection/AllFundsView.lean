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

/-- Spend counts within the limits of the request are at most the caps. The size estimate covers the
spends and the transparent inputs. An input of a transparent input class with a positive count has a
positive size. -/
theorem counts_le_caps (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs) {counts : SpendCounts}
    (hsize : ∀ t, 0 < counts (.transparent t) → 0 < q.context.layout.classSize t)
    (hwithin : q.withinLimits counts = true) :
    (∀ x, counts (.notes x) ≤ q.params.cap x) ∧
      ∀ t, counts (.transparent t) ≤ q.params.outputCap t := by
  have hlimits := ((q.withinLimits_eq_true_iff counts).mp hwithin).1
  refine ⟨fun x => Limits.counts_le_cap hvalid.coversSpends (hvalid.spendSize_pos x) hlimits,
    fun t => ?_⟩
  cases Nat.eq_zero_or_pos (counts (.transparent t)) with
  | inl hzero =>
    rw [hzero]
    exact Nat.zero_le _
  | inr hpos => exact Limits.counts_le_transparentCap hcover (hsize t hpos) hlimits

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
        q.residualOf (q.candidateOf lists (Candidate.ofNotes notes outputs).counts) := by
  obtain ⟨hcap, houtputCap⟩ := counts_le_caps hvalid hcover (fun t hpos =>
    hsize t ((q.transparent_mem_classes_iff t).mp (hs.mem_classes _ hpos))) hwithin
  have hfirst := hs.le_first hagree hcap houtputCap
  exact ⟨fun k => (hfirst k).1, q.residualOf_le_of_totalsLe ⟨rfl, fun k => (hfirst k).2⟩⟩

end AllFundsRequest

end InputSelection
