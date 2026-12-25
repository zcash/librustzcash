import InputSelection.FurtherTests
import InputSelection.ProposalSound

/-!
# Soundness of a proposal with further inputs

After the search has a result and the wallet has chosen the change mode of the unswept proposal, the
wallet can add further inputs to the candidate of the result: free inputs, or the notes of a sweep.
A further input need not be an eligible note or an eligible output, so a proposal with further
inputs is not a sound proposal in the sense of `SearchContext.ProposalSound`, whose notes are a
selection of eligible notes of the attempt. This module defines the facts of a sound proposal with
further inputs (`SearchContext.FurtherInputsSound`), for further notes from given lists and any
further transparent outputs, and holds the facts that follow from them once for every kind of
further inputs. The structure takes two optional lists with splits: the lists of the unswept
proposal, and the lists of the tests of the proposal. The module also defines the total value of the
further inputs of a proposal (`Proposal.freeValue`): its further notes and its further transparent
outputs.

The module holds these theorems:

* the unswept proposal passes the tests of a candidate with further inputs
  (`SearchContext.furtherBalance?_of_proposalSound`,
  `SearchContext.testedProposal_of_proposalSound`);
* the facts of a sound proposal with further inputs (`SearchContext.FurtherInputsSound.balance` and
  the theorems after it): the limit test, admissibility, the balance call, conservation, the change
  and the fee against those of the unswept proposal, rules V1 and V2, the facts of the fee, the list
  of change modes for the attempt of the proposal and rule V3 from it, every further note is a note
  of the given list of its value pool, the agreement of the spend counts and the input totals, the
  usable source value pools, the facts of the closure states, and no bundle in a value pool that is
  not usable.
* for a proposal whose notes are the notes of the result followed by first notes of given lists, and
  whose transparent outputs start with those of the result: the input totals sum to those of the
  result plus the total value of the further inputs (`Proposal.ExtendsNotes.sumClasses_totals`), and
  the proposal spends the inputs of the result and no other when that value is 0 and every further
  note is worth more than 0 (`Proposal.ExtendsNotes.sameInputs_of_freeValue_eq_zero`);
* the further notes of a proposal in one value pool are worth at most the total value of its further
  inputs (`Proposal.valueSum_furtherNotes_le_freeValue`).

No definition or theorem of this module names a particular value pool.
-/

namespace InputSelection

/-! ## The total value of the further inputs -/

/-- The total value of the further inputs of a proposal. The argument `a` is the attempt of the
result, `notes` holds the notes of the result in each value pool, and `P` is the proposal. The
result is the sum, over the value pools `x`, of the total value of the further notes of `P` in `x`
(`P.furtherNotes notes x`), plus the total value of the further transparent outputs of `P`
(`P.furtherOutputs a`). -/
def Proposal.freeValue (a : Attempt) (notes : Pool → List Note) (P : Proposal) : Nat :=
  (sumPools fun x => Note.valueSum (P.furtherNotes notes x)) +
    SpendableOutput.valueSum (P.furtherOutputs a)

/-- The further notes of a proposal in one value pool are worth at most all its further inputs: for
every value pool `x`, the total value of `P.furtherNotes notes x` is at most `P.freeValue a notes`.
-/
theorem Proposal.valueSum_furtherNotes_le_freeValue (a : Attempt) (notes : Pool → List Note)
    (P : Proposal) (x : Pool) :
    Note.valueSum (P.furtherNotes notes x) ≤ P.freeValue a notes :=
  Nat.le_trans (le_sumPools (fun y => Note.valueSum (P.furtherNotes notes y)) x)
    (Nat.le_add_right _ _)

namespace Proposal.ExtendsNotes

variable {notes extra : Pool → List Note} {P : Proposal} {a : Attempt}

/-- The input totals of a proposal with further inputs sum to the input totals of the result plus
the total value of the further inputs. The hypotheses are that the notes of `P` are the notes of the
result followed by first notes of given lists, and that the transparent outputs that every candidate
of `a` spends are the first ones of `P`. -/
theorem sumClasses_totals (h : P.ExtendsNotes notes extra)
    (houtputs : a.outputs <+: P.attempt.outputs) :
    sumClasses P.candidate.totals =
      sumClasses (Candidate.ofNotes notes a.outputs).totals + P.freeValue a notes := by
  have hnotes : (sumPools fun x => Note.valueSum (P.notes x)) =
      (sumPools fun x => Note.valueSum (notes x)) +
        sumPools fun x => Note.valueSum (P.furtherNotes notes x) := by
    rw [← sumPools_add]
    refine congrArg sumPools (funext fun x => ?_)
    obtain ⟨j, hx⟩ := h x
    rw [Proposal.furtherNotes_eq_of_append hx, hx, Note.valueSum_append]
  rw [Proposal.candidate, Candidate.sumClasses_ofNotes_totals, Candidate.sumClasses_ofNotes_totals,
    Proposal.freeValue, hnotes, Proposal.outputs_eq_append houtputs,
    SpendableOutput.valueSum_append]
  omega

/-- With further inputs worth 0 in all, the proposal spends the inputs of the result and no other
input (`Proposal.SameInputs`), when every note of the given lists is worth more than 0. Every
transparent output is worth more than 0. The hypotheses on `P` are those of
`Proposal.ExtendsNotes.sumClasses_totals`. -/
theorem sameInputs_of_freeValue_eq_zero (h : P.ExtendsNotes notes extra)
    (houtputs : a.outputs <+: P.attempt.outputs)
    (hpos : ∀ x, ∀ note ∈ extra x, 0 < note.value) (hzero : P.freeValue a notes = 0) :
    P.SameInputs a notes := by
  constructor
  · funext x
    obtain ⟨j, hx⟩ := h x
    have hle := P.valueSum_furtherNotes_le_freeValue a notes x
    have hsum : Note.valueSum ((extra x).take j) = 0 := by
      rw [← Proposal.furtherNotes_eq_of_append hx]
      omega
    have hnil : (extra x).take j = [] := by
      cases hl : (extra x).take j with
      | nil => rfl
      | cons note rest =>
        have hpos' := hpos x note
          (List.mem_of_mem_take (hl ▸ List.mem_cons_self : note ∈ _))
        rw [hl, Note.valueSum, List.map_cons, List.sum_cons] at hsum
        omega
    rw [hx, hnil, List.append_nil]
  · have hsum : SpendableOutput.valueSum (P.furtherOutputs a) = 0 := by
      unfold Proposal.freeValue at hzero
      omega
    have hnil : P.furtherOutputs a = [] :=
      (ListSum.sum_map_eq_zero_iff fun o _ => o.value_pos).mp hsum
    rw [Proposal.outputs_eq_append houtputs, hnil, List.append_nil]

end Proposal.ExtendsNotes

namespace SearchContext

variable {sc : SearchContext} {lists : SearchLists} {v : WalletView}
  {splits? testSplits? : Option (AttemptKind → SourceSummary → List ChangeMode)} {a : Attempt}
  {notes : Pool → List Note} {m : ChangeMode} {b : TransactionBalance}

/-! ## The unswept proposal passes the tests -/

/-- The unswept proposal passes the tests of a candidate with further inputs. If
`sc.ProposalSound v a modes notes m b` holds and `modes` is
`sc.modesFor splits? a.kind a.sourceSummary`, then `sc.furtherBalance? splits? a m notes` is
`some b`. -/
theorem furtherBalance?_of_proposalSound
    (hs : sc.ProposalSound v a (sc.modesFor splits? a.kind a.sourceSummary) notes m b) :
    sc.furtherBalance? splits? a m notes = some b := by
  have ha : a.withSources (Candidate.ofNotes notes a.outputs).sources = a := by
    rw [hs.sources]
    exact a.withSources_self
  refine (furtherBalance?_eq_some_iff ..).mpr
    { listsChangeMode := ?_, limitTest := ?_, balance := ?_ }
  · show m ∈ sc.modesFor splits? (a.withSources (Candidate.ofNotes notes a.outputs).sources).kind
      (a.withSources (Candidate.ofNotes notes a.outputs).sources).sourceSummary
    rw [ha]
    exact hs.listed
  · rw [ha]
    exact hs.limitTest
  · rw [ha]
    exact hs.balance

/-- The unswept proposal is a proposal that passes the tests of a candidate with further inputs,
with the attempt `a`. -/
theorem testedProposal_of_proposalSound
    (hs : sc.ProposalSound v a (sc.modesFor splits? a.kind a.sourceSummary) notes m b) :
    sc.TestedProposal splits? a { attempt := a, notes := notes, changeMode := m, balance := b } :=
  { attempt_eq := by
      show a = a.withSources (Candidate.ofNotes notes a.outputs).sources
      rw [hs.sources, a.withSources_self]
    outputs_prefix := List.prefix_rfl
    tests := (furtherBalance?_eq_some_iff ..).mp (furtherBalance?_of_proposalSound hs) }

/-! ## A sound proposal with further inputs -/

/-- A sound proposal with further inputs. The argument `sc` is the fixed context, `v` is the view,
`lists` is the note lists of the search, `splits?` is the optional lists with splits of the unswept
proposal, `testSplits?` is the optional lists with splits of the tests of `P`, `a` and `notes` are
the attempt and the notes of the result, `m` and `b` are the change mode and the balance of the
unswept proposal, `extra` holds the list of the further notes of each value pool, and `P` is the
proposal. The structure holds seven facts:

* `a` is an attempt of the list;
* the unswept proposal is sound for the list `sc.modesFor splits? a.kind a.sourceSummary`;
* for each value pool `x`, the notes of `P` in `x` are `notes x` followed by first notes of
  `extra x` (`Proposal.ExtendsNotes`);
* the notes of `P` in each value pool have distinct positions: the further notes are distinct, and
  none of them is a note of the result;
* `P` passes the tests of a candidate with further inputs for `testSplits?`, and its first
  transparent outputs are those that every candidate of `a` spends (`SearchContext.TestedProposal`);
* every note of the lists `extra` is worth more than 0;
* every value pool whose list in `extra` has a note is usable. -/
structure FurtherInputsSound (sc : SearchContext) (v : WalletView) (lists : SearchLists)
    (splits? testSplits? : Option (AttemptKind → SourceSummary → List ChangeMode)) (a : Attempt)
    (notes : Pool → List Note) (m : ChangeMode) (b : TransactionBalance)
    (extra : Pool → List Note) (P : Proposal) : Prop where
  /-- The attempt of the result is an attempt of the list. -/
  memAttempts : a ∈ sc.attempts lists
  /-- The unswept proposal is sound. -/
  unswept : sc.ProposalSound v a (sc.modesFor splits? a.kind a.sourceSummary) notes m b
  /-- The notes of each value pool are the notes of the result followed by first further notes. -/
  extendsNotes : P.ExtendsNotes notes extra
  /-- The notes of each value pool have distinct positions. -/
  distinctPositions : ∀ x, Note.DistinctPositions (P.notes x)
  /-- The proposal passes the tests of a candidate with further inputs. -/
  tested : sc.TestedProposal testSplits? a P
  /-- Every note of the lists of further notes is worth more than 0. -/
  positive : ∀ x, ∀ note ∈ extra x, 0 < note.value
  /-- Every value pool whose list of further notes has a note is usable. -/
  usable : ∀ x, ∀ note ∈ extra x, sc.usable x = true

namespace FurtherInputsSound

variable {extra : Pool → List Note} {P : Proposal}

/-- The call of the balance function for the candidate of the proposal, in its change mode and the
rule context of its attempt, returns its balance. -/
theorem balance (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    sc.balanceCall P.attempt P.candidate P.changeMode = .ok P.balance :=
  hs.tested.balanceCall_eq

/-- The candidate of the proposal passes the limit test in its change mode. -/
theorem limitTest (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    sc.PassesLimitTest P.attempt P.candidate P.changeMode := by
  rw [hs.tested.attempt_eq]
  exact hs.tested.tests.limitTest

/-- The candidate of the proposal is admissible in its change mode, in the rule context of its
attempt. -/
theorem admissible (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    Admissible (sc.attemptContext P.attempt) P.candidate P.changeMode :=
  (Candidate.balanceCall_isOk_iff (sc.ruleContext_hasModeFee P.attempt.kind) _ _).mp
    ⟨_, hs.balance⟩

/-- Conservation: the input totals of the candidate of the proposal sum to the payouts with the
ZIP 233 amount, the fee of its balance, and the values of its change outputs. -/
theorem conservation (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    sumClasses P.candidate.totals =
      sc.payouts.total + P.balance.feePaid.val + (P.balance.changeValues.map Zatoshis.val).sum :=
  conservation_of_balanceCall hs.balance

/-- The change and the fee of the proposal against those of the unswept proposal. The values of the
change outputs of `P` and the fee that `P` pays sum to the values of the change outputs of `b`, the
fee of `b`, and the total value of the further inputs of `P` (`Proposal.freeValue`). -/
theorem change_add_feePaid
    (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    (P.balance.changeValues.map Zatoshis.val).sum + P.balance.feePaid.val =
      (b.changeValues.map Zatoshis.val).sum + b.feePaid.val + P.freeValue a notes := by
  have hcons := hs.conservation
  have hcons₀ := hs.unswept.conservation
  have htot := hs.extendsNotes.sumClasses_totals hs.tested.outputs_prefix
  omega

/-- Rule V2 holds for the candidate of the proposal and the change of its balance. -/
theorem ruleV2 (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    RuleV2 sc.closures P.candidate.counts
      P.candidate.totals
      sc.payouts P.changeMode.destination (P.balance.changeValues.map Zatoshis.val).sum :=
  ruleV2_of_balanceCall hs.balance

/-- Rule V1 for the mode fee and the surplus of the candidate of the proposal, in the rule context
of its attempt, returns the change values and the fee of its balance. -/
theorem ruleV1 (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    (sc.attemptContext P.attempt).ruleV1Result? P.candidate P.changeMode =
      some
        { changeValues := P.balance.changeValues.map Zatoshis.val
          feePaid := P.balance.feePaid.val } :=
  ruleV1Result?_of_balanceCall hs.balance

/-- The facts of the fee hold for the proposal (`SearchContext.FeeFacts`). -/
theorem fee (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    sc.FeeFacts P.attempt P.candidate P.changeMode P.balance :=
  feeFacts_of_balanceCall hs.balance

/-- The change mode of the proposal is in the list of change modes for the kind and the source
summary of the attempt of the proposal:
`sc.modesFor testSplits? P.attempt.kind P.attempt.sourceSummary`. -/
theorem listed (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    P.changeMode ∈ sc.modesFor testSplits? P.attempt.kind P.attempt.sourceSummary := by
  rw [hs.tested.attempt_eq]
  exact hs.tested.tests.listsChangeMode

/-- Rule V3 by the test of the list. Let the fixed context have the guarantees, and let
`testSplits?` hold lists with splits. Then rule V3 holds for the candidate of the proposal and its
change mode, in the rule context of its attempt, because the change mode is in the list of change
modes for the attempt of the proposal (`SearchContext.FurtherInputsSound.listed`). -/
theorem ruleV3_of_listed
    (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P)
    (hg : sc.Guarantees) (hsplits : sc.SplitsFor testSplits?) :
    RuleV3 (sc.attemptContext P.attempt) P.candidate P.changeMode := by
  have hsrc : P.candidate.sources = P.attempt.sources :=
    (congrArg Attempt.sources hs.tested.attempt_eq).symm
  exact ruleV3_of_mem_listWithSplits
    (listWithSplits_modesFor hg hsplits P.attempt.kind P.attempt.sourceSummary)
    (Attempt.sourceSummary_ofNotes hsrc) hs.listed

/-- Every further note of the proposal in the value pool `x` (`P.furtherNotes notes x`) is a note of
`extra x`. -/
theorem mem_extra (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P)
    {x : Pool} {note : Note} (hmem : note ∈ P.furtherNotes notes x) :
    note ∈ extra x := by
  obtain ⟨j, hx⟩ := hs.extendsNotes x
  rw [Proposal.furtherNotes_eq_of_append hx] at hmem
  exact List.mem_of_mem_take hmem

/-- Every note of the proposal in the value pool `x` is a note of the result or a note of
`extra x`. -/
theorem mem_notes_or_mem_extra
    (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) {x : Pool}
    {note : Note} (hmem : note ∈ P.notes x) : note ∈ notes x ∨ note ∈ extra x := by
  obtain ⟨j, hx⟩ := hs.extendsNotes x
  rw [hx] at hmem
  rcases List.mem_append.mp hmem with h | h
  · exact Or.inl h
  · exact Or.inr (List.mem_of_mem_take h)

/-- The spend counts and the input totals of the candidate of the proposal agree: the notes of the
result are eligible notes, and the further notes are worth more than 0. -/
theorem countsAgree (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    P.candidate.CountsAgree := by
  obtain ⟨s, hsel⟩ := hs.unswept.selection
  refine Candidate.countsAgree_ofNotes (fun x note hmem => ?_) _
  rcases hs.mem_notes_or_mem_extra hmem with he | hd
  · exact EligibleNotes.value_pos (s.mem_eligible x note (by rw [hsel]; exact he))
  · exact hs.positive x note hd

/-- Every source value pool of the candidate of the proposal is usable. -/
theorem sourcesUsable (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P) :
    (sc.attemptContext P.attempt).SourcesUsable P.candidate := by
  obtain ⟨s, hsel⟩ := hs.unswept.selection
  intro x hpos
  rw [Proposal.candidate, Candidate.ofNotes_counts] at hpos
  obtain ⟨note, hmem⟩ := List.exists_mem_of_length_pos hpos
  rcases hs.mem_notes_or_mem_extra hmem with he | hd
  · have he' := s.mem_eligible x note (by rw [hsel]; exact he)
    obtain ⟨hax, _⟩ := (v.mem_attemptEligible_iff _ _ _ x note).mp he'
    obtain ⟨hu, _⟩ :=
      (sc.queried_eq_true_iff x).mp (sc.queried_of_mem_attempts hs.memAttempts x hax)
    exact hu
  · exact hs.usable x note hd

/-- The facts of the closure states hold for the proposal (`SearchContext.ClosureRuleFacts`), under
the guarantees. -/
theorem closureRules (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P)
    (hg : sc.Guarantees) :
    sc.ClosureRuleFacts P.attempt P.candidate P.changeMode P.balance :=
  closureRuleFacts_of_balanceCall hg hs.countsAgree hs.sourcesUsable hs.balance

/-- No bundle in a value pool that is not usable. Let the fixed context have the guarantees, and
let every value pool whose bundle the padding of the caller requires be usable. Then for every value
pool `x` that is not usable, the bundle of `x` in the layout of the proposal is
`BundleLayout.empty`. -/
theorem noBundle_of_notUsable
    (hs : sc.FurtherInputsSound v lists splits? testSplits? a notes m b extra P)
    (hg : sc.Guarantees) (hreq : sc.RequiredBundlesUsable) :
    ∀ x, sc.usable x = false →
      (sc.layout.layout (sc.attemptContext P.attempt) P.changeMode
        P.candidate.counts).shielded x = BundleLayout.empty :=
  noBundle_of_ruleV3 hg hreq hs.sourcesUsable hs.admissible.v3

end FurtherInputsSound

end SearchContext

end InputSelection
