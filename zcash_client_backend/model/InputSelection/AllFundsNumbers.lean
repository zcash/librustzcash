import InputSelection.AllFundsView

/-!
# The numbers of eligible inputs of an all-funds request

A list of an all-funds request has at most as many inputs as the cap of its class. The wallet also
has the number of all eligible inputs of each named input class, in all lock classes of the policy
together (`AllFundsRequest.eligibleCounts`): the number of the notes of a value pool
(`SearchLists.eligibleCount`), and the number of the outputs of a transparent input class
(`SearchLists.outputCount`). A named class with the cap 0 can have a positive number and an empty
list.

The module holds these theorems, for lists that agree with the view:

* the number of a named input class is the number of its eligible inputs in the view
  (`AllFundsRequest.eligibleCounts_notes`, `AllFundsRequest.length_orderWhere_eq_eligibleCounts`,
  `AllFundsRequest.eligibleCounts_transparent`). An input class with an input of a selection of
  eligible inputs has a positive number (`AllFundsRequest.EligibleSelection.eligibleCounts_pos`);
* spend counts within the limits that are at most the numbers of eligible inputs are at most the
  lengths of the lists (`AllFundsRequest.le_lengths_of_withinLimits`). So the lists have enough
  inputs for every choice within the limits. The same holds for a part of spend counts within the
  limits, such as the further inputs beside fixed ones
  (`AllFundsRequest.le_lengths_of_hasLimitsOf`).

No theorem of this module depends on the preconditions of the request. No definition or theorem of
this module names a particular value pool, a particular input class or a kind of transparent output.
-/

namespace InputSelection

namespace AllFundsRequest

/-- The number of eligible inputs of each input class, in all lock classes of the policy together.
The argument `q` is the request, and `lists` is the lists. The result is the number that the wallet
has for a named input class, also for a class with the cap 0, and 0 for every other input class. -/
def eligibleCounts (q : AllFundsRequest) (lists : SearchLists) : SpendCounts := fun k =>
  if k ∈ q.classes then InputClass.ofParts (lists.eligibleCount q.locks) lists.outputCount k else 0

variable {q : AllFundsRequest} {lists : SearchLists} {v : WalletView}

/-- An input class with a positive number of eligible inputs is a named input class. -/
theorem mem_classes_of_eligibleCounts_pos {k : InputClass} (h : 0 < q.eligibleCounts lists k) :
    k ∈ q.classes := by
  by_cases hk : k ∈ q.classes
  · exact hk
  · rw [eligibleCounts, ite_eq_right hk] at h
    exact absurd h (Nat.lt_irrefl 0)

/-- The number of a named value pool `x` is the number of its eligible notes in the view, in the
lock classes of the policy. -/
theorem eligibleCounts_notes (hagree : lists.AgreesFor v q.params [q.locks]) {x : Pool}
    (hx : q.namedPool x = true) :
    q.eligibleCounts lists (.notes x) = ((v x).eligibleFor q.locks q.params.floor).length := by
  refine (ite_eq_left ((q.notes_mem_classes_iff x).mpr hx)).trans ?_
  show lists.eligibleCount q.locks x = _
  rw [SearchLists.eligibleCount_congr hagree.notes hx (List.mem_singleton_self _),
    WalletView.eligibleCount_searchLists (U := q.namedPool) hx, WalletView.attemptEligible_notes,
    WalletView.attemptNotes_of_source (U := q.namedPool) hx]

/-- The eligible notes of a named value pool `x` in the order by value are as many as its number of
eligible inputs. -/
theorem length_orderWhere_eq_eligibleCounts (hagree : lists.AgreesFor v q.params [q.locks])
    {x : Pool} (hx : q.namedPool x = true) :
    ((v x).orderWhere .mostValuableFirst q.locks fun note =>
      decide (q.params.floor < note.value)).length = q.eligibleCounts lists (.notes x) :=
  (((v x).orderWhere_perm ..).length_eq).trans (eligibleCounts_notes hagree hx).symm

/-- The number of a source class `t` is the number of its eligible outputs in the view, in the lock
classes of the policy. -/
theorem eligibleCounts_transparent (hagree : lists.AgreesFor v q.params [q.locks])
    {t : TransparentClass} (ht : q.params.sourceClasses t = true) :
    q.eligibleCounts lists (.transparent t) =
      ((v.outputsFor q.locks t).filter fun o => decide (q.params.outputFloor t < o.value)).length :=
  (ite_eq_left ((q.transparent_mem_classes_iff t).mpr ht)).trans (hagree.counts t ht)

/-- An input class of which a selection of eligible inputs of the view has an input has a positive
number of eligible inputs. -/
theorem EligibleSelection.eligibleCounts_pos {notes : Pool → List Note}
    {outputs : List SpendableOutput} (hs : q.EligibleSelection v notes outputs)
    (hagree : lists.AgreesFor v q.params [q.locks]) (k : InputClass) :
    0 < (Candidate.ofNotes notes outputs).counts k → 0 < q.eligibleCounts lists k := by
  refine InputClass.of_notes_of_transparent (P := fun k =>
    0 < (Candidate.ofNotes notes outputs).counts k → 0 < q.eligibleCounts lists k)
    (fun x hpos => ?_) (fun t hpos => ?_) k
  · obtain ⟨note, hnote⟩ := List.exists_mem_of_length_pos hpos
    obtain ⟨hx, hmem⟩ := hs.mem_notes x note hnote
    rw [eligibleCounts_notes hagree hx]
    exact List.length_pos_of_mem hmem
  · obtain ⟨o, ho, hcls⟩ := (SpendableOutput.countIn_pos_iff outputs t).mp hpos
    obtain ⟨ht, hview, hvalue⟩ := hs.mem_outputs o ho
    rw [hcls] at ht hvalue
    rw [eligibleCounts_transparent hagree ht]
    exact List.length_pos_of_mem (List.mem_filter.mpr ⟨(v.outputsFor_perm q.locks t).mem_iff.mpr
      (List.mem_filter.mpr ⟨hview, decide_eq_true hcls⟩), decide_eq_true hvalue⟩)

/-- The lists have enough inputs for every part of spend counts within the limits.

Hypotheses: the lists agree with the view; the size estimate covers the spends and the transparent
inputs; the inputs of the source classes have a positive size; `counts` has at most as many inputs
of each class as are eligible; and `counts` is at most `counts'` in every input class, where
`counts'` is within the limits of a residual context `s` with the limits of the request
(`ResidualContext.HasLimitsOf`). The other inputs of `counts'` can be of any class.

Conclusion: `counts` has at most as many inputs of each class as its list. -/
theorem le_lengths_of_hasLimitsOf {s : ResidualContext} (h : s.HasLimitsOf q)
    (hagree : lists.AgreesFor v q.params [q.locks]) (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    {counts counts' : SpendCounts} (hle : ∀ k, counts k ≤ q.eligibleCounts lists k)
    (hcounts : ∀ k, counts k ≤ counts' k) (hwithin : s.withinLimits counts' = true)
    (k : InputClass) : counts k ≤ q.lengths lists k := by
  obtain ⟨hcap, houtputCap⟩ := h.counts_le_caps hvalid hcover hwithin
  have hzero : ∀ j, j ∉ q.classes → counts j ≤ q.lengths lists j := fun j hj => by
    have h := hle j
    rw [eligibleCounts, ite_eq_right hj] at h
    exact Nat.le_trans h (Nat.zero_le _)
  refine InputClass.of_notes_of_transparent (P := fun k => counts k ≤ q.lengths lists k)
    (fun x => ?_) (fun t => ?_) k
  · by_cases hx : q.namedPool x = true
    · show _ ≤ ((lists.eligibleByValue q.params q.locks x).map Note.value).length
      rw [List.length_map, eligibleByValue_eq hagree hx, List.length_take,
        length_orderWhere_eq_eligibleCounts hagree hx]
      exact Nat.le_min.mpr ⟨Nat.le_trans (hcounts _) (hcap x), hle _⟩
    · exact hzero _ fun hmem => hx ((q.notes_mem_classes_iff x).mp hmem)
  · by_cases ht : q.params.sourceClasses t = true
    · have h := hle (.transparent t)
      rw [eligibleCounts_transparent hagree ht] at h
      show _ ≤ (((q.contextWith 0).eligibleOutputsIn lists q.locks t).map
        SpendableOutput.value).length
      rw [List.length_map, eligibleOutputsIn_eq hagree ht, List.length_take]
      exact Nat.le_min.mpr ⟨Nat.le_trans (hcounts _) (houtputCap t (hsize t ht)), h⟩
    · exact hzero _ fun hmem => ht ((q.transparent_mem_classes_iff t).mp hmem)

/-- The lists have enough inputs for every choice within the limits. Let the lists agree with the
view, let the size estimate cover the spends and the transparent inputs, and let the inputs of the
source classes have a positive size. Let `counts` have at most as many inputs of each class as are
eligible, and let `counts` be within the limits of the request. Then `counts` has at most as many
inputs of each class as its list. -/
theorem le_lengths_of_withinLimits (hagree : lists.AgreesFor v q.params [q.locks])
    (hvalid : q.context.layout.ValidEstimate)
    (hcover : q.context.layout.EstimateCoversTransparentInputs)
    (hsize : ∀ t, q.params.sourceClasses t = true → 0 < q.context.layout.classSize t)
    {counts : SpendCounts} (hle : ∀ k, counts k ≤ q.eligibleCounts lists k)
    (hwithin : q.withinLimits counts = true) (k : InputClass) :
    counts k ≤ q.lengths lists k :=
  le_lengths_of_hasLimitsOf (s := q.residualContext) ⟨rfl, rfl, rfl⟩ hagree hvalid hcover hsize hle
    (fun _ => Nat.le_refl _) hwithin k

end AllFundsRequest

end InputSelection
