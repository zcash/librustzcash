import InputSelection.FreeInputs

/-!
# The free inputs of a proposal in the view

This module holds the facts about the inputs of a proposal with free inputs that do not depend on
the kind of the request or on the test of a new candidate (`SearchContext.FreeInputsInView`). The
proposal is one of the procedure that adds free inputs (`SearchContext.FreeInputsFold`):

* its attempt has the source value pools of its candidate, the given lock classes and the kind
  `general`;
* the inputs of the proposal before the free inputs come first;
* its notes in each value pool have distinct positions, and its transparent inputs have distinct
  outpoints;
* the free inputs are dust notes and uneconomic outputs of the view, in value pools with queries and
  in source classes of the parameters of the lists.

A proposal of the procedure has these facts, when the lists agree with the view and the inputs
before the free inputs are distinct eligible inputs of the view
(`SearchContext.FreeInputsFold.freeInputsInView`). An all-funds request and a request by class both
use the theorem.

No definition or theorem of this module names a particular value pool, a particular input class or a
kind of transparent output.
-/

namespace InputSelection

namespace SearchContext

/-- The facts about the inputs of a proposal with free inputs. The argument `sc` is the fixed
context, `lists` is the lists, `v` is the view, `params` is the parameters of the call for the
lists, `L` is the lock classes, `a` and `notes` are the attempt and the notes of the proposal before
the free inputs, `m` is its change mode, and `Q` is the proposal with free inputs. The structure
says nothing of the balance, the mode fee, the limits or the range. -/
structure FreeInputsInView (sc : SearchContext) (lists : SearchLists) (v : WalletView)
    (params : SearchParams) (L : AttemptLocks) (a : Attempt) (notes : Pool → List Note)
    (m : ChangeMode) (Q : Proposal) : Prop where
  /-- The source value pools of the attempt are those of the candidate. -/
  sources_eq : Q.attempt.sources = Q.candidate.sources
  /-- The lock classes of the attempt are `L`. -/
  locks_eq : Q.attempt.locks = L
  /-- The attempt has the kind `general`. -/
  kind_eq : Q.attempt.kind = .general
  /-- The notes of each value pool are those before the free inputs, followed by first dust notes of
  the list from storage, when the wallet looks for free inputs in the value pool. -/
  extendsNotes : Q.ExtendsNotes notes (sc.freeNoteLists lists a m)
  /-- The transparent inputs are those before the free inputs, followed by first free outputs of
  each source class of the request. -/
  extendsOutputs : Q.ExtendsOutputs a.outputs sc.orderedSourceClasses
    (sc.freeOutputsIn lists a)
  /-- No two notes of one value pool have the same position. -/
  distinctPositions : ∀ x, Note.DistinctPositions (Q.notes x)
  /-- No two transparent inputs have the same outpoint. -/
  outpoints_nodup : (Q.attempt.outputs.map SpendableOutput.outpoint).Nodup
  /-- Each free note is of a value pool with queries, and is a dust note of the view in a lock class
  of `L`: it is worth more than 0 and at most the floor. -/
  mem_furtherNotes : ∀ x, ∀ note ∈ Q.furtherNotes notes x, params.queried x = true ∧
    ∃ c ∈ L.classes, note ∈ (v x).dust c params.floor
  /-- Each free transparent input is of a source class, is an output of the view in a lock class of
  `L`, and is worth at most the floor of its class. Every output is worth more than 0. -/
  mem_furtherOutputs : ∀ o ∈ Q.furtherOutputs a, params.sourceClasses o.cls = true ∧
    o ∈ L.classes.flatMap v.outputs ∧ o.value ≤ params.outputFloor o.cls

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView} {params : SearchParams}
  {L : AttemptLocks} {test : CandidateTest} {a : Attempt} {notes : Pool → List Note}
  {m : ChangeMode} {b : TransactionBalance} {Q : Proposal}

/-- A proposal of the procedure has the facts about its inputs.

Hypotheses: `Q` is a proposal of the procedure, after all classes, for any test and any balance; the
lists agree with the view for the parameters `params` and the lock classes `L`; the floors of
`params` are those of the fixed context; every value pool in which the wallet looks for free inputs
has queries in `params`, and the source classes of `params` are those of the fixed context. The
attempt before the free inputs has the kind `general`, the lock classes `L`, and the source value
pools of its candidate. Its notes have distinct positions and are eligible notes of the view. Its
transparent inputs have distinct outpoints, and are outputs of the view in the lock classes `L`,
worth more than the floors of their classes.

Conclusion: `Q` has the facts of `SearchContext.FreeInputsInView`. -/
theorem FreeInputsFold.freeInputsInView
    (hk : sc.FreeInputsFold lists test a notes m b sc.orderedSourceClasses Q)
    (hagree : lists.AgreesFor v params [L]) (hfloor : params.floor = sc.params.floor)
    (houtputFloor : params.outputFloor = sc.params.outputFloor)
    (hqueried : ∀ x, sc.searchesFreeNotes a m x = true → params.queried x = true)
    (hclasses : params.sourceClasses = sc.isSourceClass)
    (hkind : a.kind = .general) (hlocks : a.locks = L)
    (hsources : a.sources = (Candidate.ofNotes notes a.outputs).sources)
    (hpositions : ∀ x, Note.DistinctPositions (notes x))
    (hnotes : ∀ x, ∀ note ∈ notes x, ∃ c, note ∈ (v x).eligible c params.floor)
    (houtpoints : (a.outputs.map SpendableOutput.outpoint).Nodup)
    (houtputs : ∀ o ∈ a.outputs, o ∈ L.classes.flatMap v.outputs ∧
      params.outputFloor o.cls < o.value) :
    sc.FreeInputsInView lists v params L a notes m Q := by
  subst hlocks
  have hL : a.locks ∈ [a.locks] := List.mem_singleton_self _
  have hsource : ∀ t ∈ sc.orderedSourceClasses, params.sourceClasses t = true :=
    fun t ht => by
      rw [hclasses]
      exact (sc.mem_orderedClasses_iff _ t).mp ht
  have hsub : ∀ t ∈ sc.orderedSourceClasses,
      (lists.outputs a.locks t).Sublist (v.outputsFor a.locks t) := fun _ ht =>
    outputs_sublist_of_agreesWith hagree hL (hsource _ ht)
  rw [hfloor] at hnotes
  rw [houtputFloor] at houtputs
  have hattempt : Q.attempt.sources = Q.candidate.sources ∧ Q.attempt.locks = a.locks ∧
      Q.attempt.kind = .general := by
    rcases hk.unswept_or_tested with heq | ⟨_, hattempt, _⟩
    · rw [heq]
      exact ⟨hsources, rfl, hkind⟩
    · rw [hattempt]
      refine ⟨rfl, rfl, ?_⟩
      unfold Attempt.withSources
      dsimp only
      rw [hkind]
      exact ite_self _
  exact
    { sources_eq := hattempt.1
      locks_eq := hattempt.2.1
      kind_eq := hattempt.2.2
      extendsNotes := hk.extendsNotes
      extendsOutputs := hk.extendsOutputs
      distinctPositions := fun x => by
        obtain ⟨j, hx⟩ := hk.extendsNotes x
        rw [hx]
        exact distinctPositions_append_take_freeNoteLists hagree hfloor hL (hqueried x)
          (hpositions x) (hnotes x) j
      outpoints_nodup := by
        obtain ⟨j, hj⟩ := hk.extendsOutputs
        rw [hj]
        exact outpoints_nodup_append_freeOutputs_of_sublist (orderedClasses_nodup ..) hsub
          houtpoints houtputs j
      mem_furtherNotes := fun x note hnote => by
        obtain ⟨j, hx⟩ := hk.extendsNotes x
        rw [Proposal.furtherNotes_eq_of_append hx] at hnote
        have hmem := List.mem_of_mem_take hnote
        rw [hfloor]
        exact ⟨hqueried x (mem_freeNoteLists hmem).1,
          mem_dust_of_mem_freeNoteLists hagree hfloor hL (hqueried x) hmem⟩
      mem_furtherOutputs := fun o ho => by
        obtain ⟨hclass, hmem⟩ := mem_freeOutputsIn_of_mem_furtherOutputs hk.extendsOutputs ho
        rw [houtputFloor]
        exact ⟨hsource _ hclass, mem_view_of_mem_freeOutputsIn (hsub _ hclass).subset hmem,
          (mem_freeOutputsIn_iff.mp hmem).2.2.1⟩ }

end SearchContext

end InputSelection
