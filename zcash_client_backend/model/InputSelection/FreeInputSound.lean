import InputSelection.FreeInputs
import InputSelection.FurtherSound

/-!
# Soundness of the proposal with free inputs

This module holds the facts of the proposal with free inputs (`SearchContext.addFreeInputs`) of the
unswept proposal of a result of the function for a request. It defines a sound proposal with free
inputs (`SearchContext.FreeInputsSound`) in three parts:

* a sound proposal with further inputs (`SearchContext.FurtherInputsSound`), whose further notes in
  each value pool are first notes of the list of the free inputs of that value pool
  (`SearchContext.freeNoteLists`);
* the facts of the free inputs (`SearchContext.FreeInputsKept`): the change mode and the mode fee of
  the unswept proposal, and a fee that is at most the fee of the unswept proposal;
* the transparent outputs (`Proposal.ExtendsOutputs`): those of the result, followed by first
  uneconomic outputs of each transparent input class among whose outputs the wallet looks for free
  inputs.

The facts that every sound proposal with further inputs has are in the module `FurtherSound`. A
proof uses them through the first part.

The module holds these theorems:

* every note of a list of free inputs is in a usable value pool, under the guarantees, for an
  attempt of the list (`SearchContext.usable_of_mem_freeNoteLists_of_mem_attempts`) and for a
  sound proposal with free inputs (`SearchContext.FreeInputsSound.usable_of_mem_freeNoteLists`);
* every free note is a dust note of the view (`SearchContext.FreeInputsSound.mem_dust`);
* the proposal with free inputs of a result is a sound proposal with free inputs
  (`SearchContext.runRequest_addFreeInputs_sound`), and its layout has no bundle in a value pool
  that is not usable (`SearchContext.runRequest_addFreeInputs_noBundle_of_notUsable`);
* the proposal with free inputs exists and is sound
  (`SearchContext.runRequest_addFreeInputs_exists`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-! ## A sound proposal with free inputs -/

/-- A sound proposal with free inputs. The argument `sc` is the fixed context, `v` is the view,
`lists` is the note lists of the search, `splits?` is the optional lists with splits, `a` and
`notes` are the attempt and the notes of the result, `m` and `b` are the change mode and the balance
of the unswept proposal, and `P` is the proposal. The structure holds three parts:

* `P` is a sound proposal with further inputs (`SearchContext.FurtherInputsSound`), with `splits?`
  for the unswept proposal and for the tests of `P`, whose further notes in each value pool `x` are
  first notes of `sc.freeNoteLists lists a m x`: the dust notes of `x` when the wallet looks for
  free inputs in `x`, and no note otherwise;
* the change mode and the mode fee are those of the unswept proposal, and the transaction pays at
  most the fee of the unswept proposal (`SearchContext.FreeInputsKept`);
* the transparent outputs of `P` are those that every candidate of `a` spends, followed by first
  outputs of `sc.uneconomicOutputsIn lists a t` for each class `t` of `sc.freeOutputClasses a m`, in
  order (`Proposal.ExtendsOutputs`). -/
structure FreeInputsSound (sc : SearchContext) (v : WalletView) (lists : SearchLists)
    (splits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance) (P : Proposal) :
    Prop where
  /-- The proposal is a sound proposal with further inputs from the lists of free inputs. -/
  further : sc.FurtherInputsSound v lists splits? splits? a notes m b (sc.freeNoteLists lists a m) P
  /-- The change mode and the mode fee are those of the unswept proposal, and the fee is at most
  the fee of the unswept proposal. -/
  kept : sc.FreeInputsKept a notes m b P
  /-- The transparent outputs are those of the result followed by first uneconomic outputs of each
  class among whose outputs the wallet looks for free inputs. -/
  extendsOutputs : P.ExtendsOutputs a.outputs (sc.freeOutputClasses a m)
    (sc.uneconomicOutputsIn lists a)

/-- Every value pool whose list of free inputs has a note is usable. Let the fixed context have the
guarantees, let `a` be an attempt of the list, and let rule V3 hold for a candidate `c` and the
change mode `m` in the rule context of `a`. Then every value pool whose list of free inputs for `a`
and `m` has a note is usable. -/
theorem usable_of_mem_freeNoteLists_of_mem_attempts (hg : sc.Guarantees)
    (ha : a ∈ sc.attempts lists) {c : Candidate} (hv3 : RuleV3 (sc.attemptContext a) c m) :
    ∀ x, ∀ note ∈ sc.freeNoteLists lists a m x, sc.usable x = true := by
  intro x _ hmem
  have hsrc : ∀ y, a.sources y = true → sc.usable y = true := fun y hy => by
    obtain ⟨hu, _⟩ := (sc.queried_eq_true_iff y).mp (sc.queried_of_mem_attempts ha y hy)
    exact hu
  obtain ⟨hu, _⟩ := (sc.queried_eq_true_iff x).mp
    (queried_of_searchesFreeNotes hg hsrc hv3 (mem_freeNoteLists hmem).1)
  exact hu

namespace FreeInputsSound

variable {P : Proposal}

/-- Every value pool whose list of free inputs has a note is usable, under the guarantees. -/
theorem usable_of_mem_freeNoteLists (hs : sc.FreeInputsSound v lists splits? a notes m b P)
    (hg : sc.Guarantees) : ∀ x, ∀ note ∈ sc.freeNoteLists lists a m x, sc.usable x = true :=
  usable_of_mem_freeNoteLists_of_mem_attempts hg hs.further.memAttempts
    hs.further.unswept.admissible.v3

/-- Every free note is a dust note of the view. Let the fixed context have the guarantees, and let
the lists agree with the view. Then every further note of the proposal in the value pool `x`
(`P.furtherNotes notes x`) is a dust note of a lock class of the attempt of the result in the
spendable notes `v x`. -/
theorem mem_dust (hs : sc.FreeInputsSound v lists splits? a notes m b P) (hg : sc.Guarantees)
    (hagree : lists.AgreesWith v sc.params) {x : Pool} {note : Note}
    (hmem : note ∈ P.furtherNotes notes x) :
    ∃ c, c ∈ a.locks.classes ∧ note ∈ (v x).dust c sc.params.floor := by
  have hsrc : ∀ y, a.sources y = true → sc.usable y = true := fun y hy => by
    obtain ⟨hu, _⟩ := (sc.queried_eq_true_iff y).mp
      (sc.queried_of_mem_attempts hs.further.memAttempts y hy)
    exact hu
  obtain ⟨hsearch, hdust⟩ := mem_freeNoteLists (hs.further.mem_extra hmem)
  exact WalletView.mem_dust_of_mem_dustNotes hagree
    (queried_of_searchesFreeNotes hg hsrc hs.further.unswept.admissible.v3 hsearch)
    (locks_mem_of_mem_attempts hs.further.memAttempts) hdust

end FreeInputsSound

/-! ## The proposal with free inputs of a result -/

/-- Soundness of the proposal with free inputs.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the function for a
request returns the value `r` of a search; the outcome of `r` is `.result a notes m₀ b₀`; and the
unswept proposal for the list `splits?.map fun f => f a.kind a.sourceSummary` is `.passes m b`.

Conclusion: the proposal with free inputs `sc.addFreeInputs lists splits? a notes m b` is a sound
proposal with free inputs (`SearchContext.FreeInputsSound`). -/
theorem runRequest_addFreeInputs_sound {r : SearchRun} {m₀ : ChangeMode}
    {b₀ : TransactionBalance} (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m₀ b₀)
    (hp : sc.unsweptProposal a notes m₀ b₀ (splits?.map fun f => f a.kind a.sourceSummary) =
      .passes m b) :
    sc.FreeInputsSound v lists splits? a notes m b
      (sc.addFreeInputs lists splits? a notes m b) := by
  obtain ⟨_, _, ha, hs, _⟩ := runRequest_unsweptProposal_sound hagree h hr hp
  rw [getD_map_eq_modesFor] at hs
  have hk := sc.addFreeInputs_fold lists splits? a notes m b
  have hsrc : ∀ y, a.sources y = true → sc.usable y = true := fun y hy => by
    obtain ⟨hu, _⟩ := (sc.queried_eq_true_iff y).mp (sc.queried_of_mem_attempts ha y hy)
    exact hu
  have htested : sc.TestedProposal splits? a (sc.addFreeInputs lists splits? a notes m b) := by
    rcases hk.unswept_or_tested with heq | ⟨_, ht⟩
    · rw [heq]
      exact testedProposal_of_proposalSound hs
    · exact ht
  refine
    { further :=
        { memAttempts := ha
          unswept := hs
          extendsNotes := hk.extendsNotes
          distinctPositions := fun x => ?_
          tested := htested
          positive := fun _ _ hmem => value_pos_of_mem_freeNoteLists hmem
          usable := usable_of_mem_freeNoteLists_of_mem_attempts hg ha hs.admissible.v3 }
      kept := hk.kept
      extendsOutputs := hk.extendsOutputs }
  obtain ⟨j, hx⟩ := hk.extendsNotes x
  obtain ⟨s, hsel⟩ := hs.selection
  have hnotes : Note.DistinctPositions (notes x) := by
    rw [← hsel]
    exact s.distinctPositions x
  rw [hx]
  cases hsearch : sc.searchesFreeNotes a m x with
  | false =>
    rw [freeNoteLists_of_not_searches hsearch, List.take_nil, List.append_nil]
    exact hnotes
  | true =>
    rw [freeNoteLists_of_searches hsearch]
    have hq : sc.params.queried x = true :=
      queried_of_searchesFreeNotes hg hsrc hs.admissible.v3 hsearch
    have hL := locks_mem_of_mem_attempts ha
    have hdust := (WalletView.distinctPositions_dustNotes hagree hq hL).sublist
      (List.take_sublist j _)
    refine hnotes.append hdust fun d hd hpos => ?_
    obtain ⟨e, he, hep⟩ := List.mem_map.mp hpos
    have he' := s.mem_eligible x e (by rw [hsel]; exact he)
    obtain ⟨_, c, _, hec⟩ := (v.mem_attemptEligible_iff _ _ _ x e).mp he'
    obtain ⟨c', _, hdc⟩ :=
      WalletView.mem_dust_of_mem_dustNotes hagree hq hL (List.mem_of_mem_take hd)
    exact SpendableNotes.position_ne_of_mem_eligible_of_mem_dust hec hdc hep

/-- No bundle in a value pool that is not usable, for the proposal with free inputs of a result.
Under the hypotheses of `SearchContext.runRequest_addFreeInputs_sound`, for every value pool `x`
that is not usable, the bundle of `x` in the layout of the proposal with free inputs is
`BundleLayout.empty`. The checks of the request pass, so every value pool whose bundle the padding
of the caller requires is usable. -/
theorem runRequest_addFreeInputs_noBundle_of_notUsable {r : SearchRun} {m₀ : ChangeMode}
    {b₀ : TransactionBalance} (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m₀ b₀)
    (hp : sc.unsweptProposal a notes m₀ b₀ (splits?.map fun f => f a.kind a.sourceSummary) =
      .passes m b) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext (sc.addFreeInputs lists splits? a notes m b).attempt)
        (sc.addFreeInputs lists splits? a notes m b).changeMode
        (sc.addFreeInputs lists splits? a notes m b).candidate.counts).shielded x =
        BundleLayout.empty := by
  obtain ⟨hc, _, _, _, _⟩ := runRequest_unsweptProposal_sound hagree h hr hp
  have hs := runRequest_addFreeInputs_sound hg hagree h hr hp
  exact hs.further.noBundle_of_notUsable hg hc.requiredBundlesUsable

/-- The proposal with free inputs exists and is sound.

Hypotheses: the fixed context has the guarantees; the lists agree with the view; the function for a
request returns the value `r` of a search; the outcome of `r` is `.result a notes m₀ b₀`; and
`splits?` holds lists with splits.

Conclusion: the unswept proposal for the list `splits?.map fun f => f a.kind a.sourceSummary` is
`.passes m b` for a change mode `m` and a balance `b`, and the proposal with free inputs is a sound
proposal with free inputs (`SearchContext.FreeInputsSound`). -/
theorem runRequest_addFreeInputs_exists {r : SearchRun} {m₀ : ChangeMode}
    {b₀ : TransactionBalance} (hg : sc.Guarantees) (hagree : lists.AgreesWith v sc.params)
    (h : sc.runRequest lists = .ok r) (hr : r.outcome = .result a notes m₀ b₀)
    (hsplits : sc.SplitsFor splits?) :
    ∃ m b, sc.unsweptProposal a notes m₀ b₀ (splits?.map fun f => f a.kind a.sourceSummary) =
        .passes m b ∧
      sc.FreeInputsSound v lists splits? a notes m b
        (sc.addFreeInputs lists splits? a notes m b) := by
  have hmodes : ∀ modes ∈ splits?.map (fun f => f a.kind a.sourceSummary),
      ListWithSplits (sc.listedModes a.kind a.sourceSummary) modes := by
    intro modes hmem
    obtain ⟨f, hf, hfm⟩ := Option.map_eq_some_iff.mp (Option.mem_def.mp hmem)
    rw [← hfm]
    exact hsplits f hf a.kind a.sourceSummary
  obtain ⟨m, b, hp, _⟩ := runRequest_unsweptProposal_passes h hr hmodes
  exact ⟨m, b, hp, runRequest_addFreeInputs_sound hg hagree h hr hp⟩

end SearchContext

end InputSelection
